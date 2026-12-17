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

    // Parse QNAME labels starting at offset 12, enforcing RFC 1035 label (<= 63) and total
    // wire-name (<= 255) bounds and safely following any compression pointers without loops.
    let (qname, q_after_name) = parse_dns_qname(req, 12)?;
    if q_after_name + 4 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[q_after_name], req[q_after_name + 1]]);
    let qclass = u16::from_be_bytes([req[q_after_name + 2], req[q_after_name + 3]]);
    let q_end = q_after_name + 4;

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

/// Parses an RFC 1035 domain name starting at `start_offset`.
///
/// Enforces label length `<= 63`, total wire name length `<= 255`, rejects reserved label types
/// (`01`/`10` high bits), and follows compression pointers (`11` high bits) with a strict hop
/// bound to prevent pointer loops. Returns `(lowercase_fqdn, offset_after_question_name)`.
fn parse_dns_qname(packet: &[u8], start_offset: usize) -> Option<(String, usize)> {
    const MAX_LABEL_LEN: usize = 63;
    const MAX_NAME_WIRE_LEN: usize = 255;
    const MAX_POINTER_HOPS: usize = 16;

    let mut pos = start_offset;
    let mut end_offset: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 0usize;
    let mut labels: Vec<&str> = Vec::new();

    while pos < packet.len() {
        let len_byte = packet[pos];
        if len_byte == 0 {
            wire_len += 1;
            if wire_len > MAX_NAME_WIRE_LEN {
                return None;
            }
            let after = end_offset.unwrap_or(pos + 1);
            return Some((labels.join(".").to_ascii_lowercase(), after));
        }
        match len_byte & 0xC0 {
            0x00 => {
                let len = len_byte as usize;
                if len > MAX_LABEL_LEN || pos + 1 + len > packet.len() {
                    return None;
                }
                wire_len += 1 + len;
                if wire_len > MAX_NAME_WIRE_LEN {
                    return None;
                }
                let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + len]).ok()?;
                labels.push(label);
                pos += 1 + len;
            }
            0xC0 => {
                if pos + 2 > packet.len() {
                    return None;
                }
                hops += 1;
                if hops > MAX_POINTER_HOPS {
                    return None;
                }
                let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(packet[pos + 1]);
                if ptr >= pos || ptr < 12 {
                    return None;
                }
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                pos = ptr;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // tx id
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in labels {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label);
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn resolves_a_record_and_nxdomain() {
        let records = DashMap::new();
        records.insert("api.cask.internal".to_owned(), Ipv4Addr::new(10, 220, 0, 7));

        let req = build_query(&[b"API", b"cask", b"internal"], 1);
        let reply = build_dns_reply(&req, &records).expect("valid reply");
        assert_eq!(reply[0..2], [0x12, 0x34]);
        assert_eq!(reply[3] & 0x0F, 0); // NOERROR
        assert_eq!(&reply[reply.len() - 4..], &[10, 220, 0, 7]);

        let miss = build_query(&[b"missing", b"internal"], 1);
        let nx = build_dns_reply(&miss, &records).expect("nxdomain reply");
        assert_eq!(nx[3] & 0x0F, 3); // NXDOMAIN
    }

    #[test]
    fn rejects_invalid_label_lengths_and_pointer_loops() {
        // Reserved label type bits (0x40 / 0x80) must be rejected.
        let mut bad_label = vec![0u8; 12];
        bad_label.push(0x41);
        bad_label.extend_from_slice(&[b'a'; 65]);
        bad_label.push(0);
        bad_label.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_dns_qname(&bad_label, 12).is_none());

        // Self-referential compression pointer (points to offset 12) must be rejected.
        let mut self_ptr = vec![0u8; 12];
        self_ptr.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert!(parse_dns_qname(&self_ptr, 12).is_none());

        // Forward pointer must be rejected.
        let mut fwd_ptr = vec![0u8; 12];
        fwd_ptr.extend_from_slice(&[0xC0, 20, 0, 1, 0, 1, 0, 0, 0, 0]);
        assert!(parse_dns_qname(&fwd_ptr, 12).is_none());
    }

    #[test]
    fn follows_valid_compression_pointer() {
        // Put "internal\0" at offset 12, then "db.<ptr to 12>" at offset 22.
        let mut pkt = vec![0u8; 12];
        pkt.push(8);
        pkt.extend_from_slice(b"internal");
        pkt.push(0);
        assert_eq!(pkt.len(), 22);
        pkt.push(2);
        pkt.extend_from_slice(b"db");
        pkt.extend_from_slice(&[0xC0, 12]);
        let (name, after) = parse_dns_qname(&pkt, 22).expect("valid compressed name");
        assert_eq!(name, "db.internal");
        assert_eq!(after, 27);
    }
}
