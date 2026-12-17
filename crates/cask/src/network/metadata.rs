use crate::error::Result;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Per-instance cloud-init NoCloud & runtime metadata record served over HTTP (`169.254.169.254`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceMetadata {
    pub instance_id: String,
    pub hostname: String,
    /// Required bearer token for authenticating metadata requests (empty disables token requirement).
    pub bearer_token: String,
    /// Optional cloud-init `user-data` script (e.g., `#cloud-config` or shell script).
    pub user_data: String,
    /// Optional SSH authorized public keys injected into `meta-data`.
    #[serde(default)]
    pub ssh_authorized_keys: Vec<String>,
    /// Key-value environment variables served at `/cask/v1/env`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Service-discovery host entries (`hostname -> ip`) served at `/cask/v1/hosts`.
    #[serde(default)]
    pub hosts: BTreeMap<String, String>,
}

/// Zero-dependency HTTP/1.1 instance metadata service (IMDS / NoCloud compatible).
///
/// Serves per-guest metadata keyed by either source IP or `X-Cask-Instance` / `Authorization: Bearer <token>`:
/// - `GET /nocloud/meta-data` (YAML instance-id, local-hostname, public-keys)
/// - `GET /nocloud/user-data` (raw cloud-init user-data)
/// - `GET /nocloud/vendor-data` (empty YAML marker)
/// - `GET /cask/v1/env` (JSON environment map)
/// - `GET /cask/v1/hosts` (JSON service-discovery hosts map)
/// - `GET /healthz` (unauthenticated health probe)
#[derive(Debug)]
pub struct MetadataService {
    /// Source guest IP -> metadata record.
    by_ip: Arc<DashMap<IpAddr, InstanceMetadata>>,
    /// Bearer token -> metadata record (also allows lookup over localhost / proxied connections).
    by_token: Arc<DashMap<String, InstanceMetadata>>,
}

impl Default for MetadataService {
    fn default() -> Self {
        Self::new()
    }
}

impl MetadataService {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_ip: Arc::new(DashMap::new()),
            by_token: Arc::new(DashMap::new()),
        }
    }

    /// Registers or updates metadata for a guest IP (and its bearer token if non-empty).
    pub fn register(&self, guest_ip: IpAddr, meta: InstanceMetadata) {
        if !meta.bearer_token.is_empty() {
            self.by_token
                .insert(meta.bearer_token.clone(), meta.clone());
        }
        self.by_ip.insert(guest_ip, meta);
    }

    /// Removes metadata for a destroyed guest.
    pub fn unregister(&self, guest_ip: IpAddr) {
        if let Some((_, old)) = self.by_ip.remove(&guest_ip) {
            if !old.bearer_token.is_empty() {
                self.by_token.remove(&old.bearer_token);
            }
        }
    }

    /// Starts the embedded HTTP/1.1 metadata listener (e.g. `169.254.169.254:80` or `127.0.0.1:0`).
    pub async fn start(&self, bind_addr: SocketAddr) -> Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let by_ip = Arc::clone(&self.by_ip);
        let by_token = Arc::clone(&self.by_token);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let by_ip = Arc::clone(&by_ip);
                let by_token = Arc::clone(&by_token);
                tokio::spawn(async move {
                    let _ = handle_metadata_conn(stream, peer, &by_ip, &by_token).await;
                });
            }
        });

        Ok((local_addr, handle))
    }
}

async fn handle_metadata_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    by_ip: &DashMap<IpAddr, InstanceMetadata>,
    by_token: &DashMap<String, InstanceMetadata>,
) -> std::io::Result<()> {
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let read_res = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "metadata HTTP header exceeds 16 KiB limit",
                ));
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    match read_res {
        Ok(Ok(())) if !buf.is_empty() => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
            return write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "text/plain",
                b"header too large\n",
            )
            .await;
        }
        _ => return Ok(()),
    }
    let req = String::from_utf8_lossy(&buf);
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let path_only = path.split('?').next().unwrap_or(path);

    if method != "GET" && method != "HEAD" {
        return write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"method not allowed\n",
        )
        .await;
    }

    if path_only == "/healthz" {
        return write_http_response(&mut stream, 200, "OK", "text/plain", b"ok\n").await;
    }

    let mut auth_token: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                let trimmed = v.trim();
                if let Some(tok) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                {
                    auth_token = Some(tok.trim());
                }
            }
        }
    }

    // Resolve instance metadata: check source IP first, then token lookup.
    let meta_opt = by_ip
        .get(&peer.ip())
        .map(|r| r.value().clone())
        .or_else(|| auth_token.and_then(|t| by_token.get(t).map(|r| r.value().clone())));

    let Some(meta) = meta_opt else {
        return write_http_response(
            &mut stream,
            404,
            "Not Found",
            "text/plain",
            b"unknown instance\n",
        )
        .await;
    };

    if !meta.bearer_token.is_empty() {
        let authorized = auth_token.is_some_and(|provided| {
            constant_time_eq(provided.as_bytes(), meta.bearer_token.as_bytes())
        });
        if !authorized {
            return write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                "text/plain",
                b"invalid or missing bearer token\n",
            )
            .await;
        }
    }

    let (content_type, body): (&str, Vec<u8>) = match path_only {
        "/nocloud/meta-data" | "/meta-data" => {
            use std::fmt::Write as _;
            let mut yaml = format!(
                "instance-id: {}\nlocal-hostname: {}\n",
                yaml_quote(&meta.instance_id),
                yaml_quote(&meta.hostname),
            );
            if !meta.ssh_authorized_keys.is_empty() {
                yaml.push_str("public-keys:\n");
                for key in &meta.ssh_authorized_keys {
                    let _ = writeln!(yaml, "  - {}", yaml_quote(key));
                }
            }
            ("text/yaml; charset=utf-8", yaml.into_bytes())
        }
        "/nocloud/user-data" | "/user-data" => {
            ("text/plain; charset=utf-8", meta.user_data.into_bytes())
        }
        "/nocloud/vendor-data" | "/vendor-data" => {
            ("text/yaml; charset=utf-8", b"#cloud-config\n{}\n".to_vec())
        }
        "/cask/v1/env" => (
            "application/json",
            serde_json::to_vec(&meta.env).unwrap_or_else(|_| b"{}".to_vec()),
        ),
        "/cask/v1/hosts" => (
            "application/json",
            serde_json::to_vec(&meta.hosts).unwrap_or_else(|_| b"{}".to_vec()),
        ),
        _ => {
            return write_http_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"not found\n",
            )
            .await;
        }
    };

    if method == "HEAD" {
        write_http_response(&mut stream, 200, "OK", content_type, &[]).await
    } else {
        write_http_response(&mut stream, 200, "OK", content_type, &body).await
    }
}

/// Escapes an arbitrary string as a safe double-quoted YAML scalar, preventing newline/key injection.
fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut resp = Vec::with_capacity(128 + body.len());
    let _ = write!(
        resp,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    resp.extend_from_slice(body);
    stream.write_all(&resp).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn yaml_quote_prevents_newline_and_quote_injection() {
        let evil = "box-1\npublic-keys:\n  - ssh-rsa \"injected\"\\x";
        let quoted = yaml_quote(evil);
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert!(!quoted.contains('\n'));
        assert!(quoted.contains("\\n"));
        assert!(quoted.contains("\\\"injected\\\""));
        assert!(quoted.contains("\\\\x"));
    }

    #[tokio::test]
    async fn handles_fragmented_http_headers_and_bearer_auth() {
        let svc = MetadataService::new();
        svc.register(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            InstanceMetadata {
                instance_id: "box-1\ninjected: true".to_owned(),
                hostname: "web-1".to_owned(),
                bearer_token: "secret-tok-123".to_owned(),
                user_data: "#!/bin/sh\necho hi\n".to_owned(),
                ssh_authorized_keys: vec!["ssh-ed25519 AAAA\nfoo: bar".to_owned()],
                env: BTreeMap::new(),
                hosts: BTreeMap::new(),
            },
        );
        let (addr, handle) = svc.start("127.0.0.1:0".parse().unwrap()).await.unwrap();

        // 1. Missing token -> 401
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /nocloud/meta-data HTTP/1.1\r\nHost: meta\r\n\r\n")
            .await
            .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 401 Unauthorized"));

        // 2. Fragmented request with valid token -> 200 with escaped YAML
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /nocloud/meta-data HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        s2.write_all(b"Authorization: Bearer secret-tok-123\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"));
        let (_, body) = resp2.split_once("\r\n\r\n").unwrap();
        assert!(body.contains("instance-id: \"box-1\\ninjected: true\""));
        assert!(!body.lines().any(|l| l.starts_with("injected:")));

        handle.abort();
    }
}
