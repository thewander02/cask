use crate::error::Result;
use dashmap::DashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

/// Zero-dependency embedded UDP DNS server resolving tenant service names
/// (e.g. `db.internal`, `api.project-1.cask`) to private Box IPs in microseconds.
#[derive(Debug)]
pub struct TenantDnsServer {
    local_addr: SocketAddr,
    records: Arc<DashMap<String, Ipv4Addr>>,
    queries_served: Arc<AtomicU64>,
    shutdown: Arc<Notify>,
}

impl TenantDnsServer {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = socket.local_addr()?;
        let records: Arc<DashMap<String, Ipv4Addr>> = Arc::new(DashMap::new());
        let queries_served = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(Notify::new());

        let sock_loop = Arc::clone(&socket);
        let rec_loop = Arc::clone(&records);
        let q_loop = Arc::clone(&queries_served);
        let stop = Arc::clone(&shutdown);

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    () = stop.notified() => break,
                    res = sock_loop.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {
                            continue;
                        };
                        if let Some(reply) = build_dns_reply(&buf[..n], &rec_loop) {
                            q_loop.fetch_add(1, Ordering::Relaxed);
                            let _ = sock_loop.send_to(&reply, peer).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            records,
            queries_served,
            shutdown,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn register(&self, hostname: impl Into<String>, ip: Ipv4Addr) {
        let key = normalize_dns_name(&hostname.into());
        self.records.insert(key, ip);
    }

    pub fn unregister(&self, hostname: &str) {
        self.records.remove(&normalize_dns_name(hostname));
    }

    pub fn resolve(&self, hostname: &str) -> Option<Ipv4Addr> {
        self.records.get(&normalize_dns_name(hostname)).map(|r| *r)
    }

    pub fn queries_served(&self) -> u64 {
        self.queries_served.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for TenantDnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parses a standard RFC 1035 DNS query and returns an `A` record response (or `NXDOMAIN`).
fn build_dns_reply(req: &[u8], records: &DashMap<String, Ipv4Addr>) -> Option<Vec<u8>> {
    if req.len() < 12 {
        return None;
    }
    let tx_id = [req[0], req[1]];
    let rd_flag = req[2] & 0x01;

    // Parse QNAME labels starting at offset 12.
    let mut pos = 12usize;
    let mut labels: Vec<&str> = Vec::new();
    while pos < req.len() {
        let len = req[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if pos + len > req.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&req[pos..pos + len]).ok()?);
        pos += len;
    }
    if pos + 4 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
    let qclass = u16::from_be_bytes([req[pos + 2], req[pos + 3]]);
    let q_end = pos + 4;
    let qname = labels.join(".").to_ascii_lowercase();

    let answer_ip = if qtype == 1 && qclass == 1 {
        records.get(&qname).map(|r| *r)
    } else {
        None
    };

    let mut out = Vec::with_capacity(q_end + 16);
    out.extend_from_slice(&tx_id);
    // QR=1 (response), AA=1 (authoritative), RD copied
    out.push(0x84 | rd_flag);
    // RA=1; RCODE=0 (NOERROR) if found else 3 (NXDOMAIN)
    out.push(if answer_ip.is_some() { 0x80 } else { 0x83 });
    // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes());
    // ANCOUNT = 1 or 0
    out.extend_from_slice(&(u16::from(answer_ip.is_some())).to_be_bytes());
    // NSCOUNT = 0, ARCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // Copy original Question section verbatim
    out.extend_from_slice(&req[12..q_end]);

    if let Some(ip) = answer_ip {
        // Name pointer to offset 12 (0xC00C)
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        // TYPE = A (1), CLASS = IN (1)
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        // TTL = 5s (fast blue/green cutover)
        out.extend_from_slice(&5u32.to_be_bytes());
        // RDLENGTH = 4
        out.extend_from_slice(&4u16.to_be_bytes());
        // RDATA = IPv4 octets
        out.extend_from_slice(&ip.octets());
    }

    Some(out)
}
