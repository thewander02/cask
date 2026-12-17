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
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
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
                meta.instance_id, meta.hostname
            );
            if !meta.ssh_authorized_keys.is_empty() {
                yaml.push_str("public-keys:\n");
                for key in &meta.ssh_authorized_keys {
                    let _ = writeln!(yaml, "  - {key}");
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
