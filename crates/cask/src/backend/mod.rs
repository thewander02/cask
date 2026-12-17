pub mod cloud_hypervisor;
pub mod firecracker;
pub mod linux_ns;
pub mod native;
pub mod qemu;
pub mod virtiofs;

use crate::error::{CaskError, Result};
use crate::network::TapDeviceSpec;
use crate::spec::{BackendKind, BoxId, BoxSpec, ExecRequest, ExecResult};
use crate::telemetry::LogRingBuffer;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Context provided to a backend when materializing and starting a Box.
#[derive(Clone, Debug)]
pub struct LaunchContext {
    pub spec: BoxSpec,
    pub box_dir: PathBuf,
    pub rootfs_path: PathBuf,
    pub control_socket: PathBuf,
    pub tap: Option<TapDeviceSpec>,
    pub log_ring: Arc<LogRingBuffer>,
    pub cask_init_bin: Option<PathBuf>,
}

/// Metadata returned when a backend successfully starts a Box.
#[derive(Clone, Debug)]
pub struct StartedBox {
    pub backend: BackendKind,
    pub pid: Option<u32>,
    pub boot_latency_us: u64,
}

/// Unified pluggable backend trait implemented by Cloud Hypervisor, Firecracker, Linux Namespaces, and Native Sandbox.
#[async_trait]
pub trait BoxBackend: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> BackendKind;
    fn is_available(&self) -> bool;

    async fn start(&self, ctx: LaunchContext) -> Result<StartedBox>;
    async fn exec(&self, id: &BoxId, req: ExecRequest) -> Result<ExecResult>;
    async fn inject_secrets(&self, id: &BoxId, secrets: BTreeMap<String, String>) -> Result<()>;
    async fn pause(&self, id: &BoxId) -> Result<()>;
    async fn resume(&self, id: &BoxId) -> Result<()>;
    async fn resize_memory(&self, id: &BoxId, memory_mb: u64) -> Result<()>;
    async fn stop(&self, id: &BoxId) -> Result<Option<i32>>;
    async fn destroy(&self, id: &BoxId) -> Result<()>;
}

/// Minimal, zero-bloat HTTP/1.1-over-Unix-Domain-Socket client used by Cloud Hypervisor & Firecracker drivers.
pub(crate) async fn uds_http_request(
    vmm: &'static str,
    socket_path: &Path,
    method: &str,
    endpoint: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String)> {
    let mut stream =
        UnixStream::connect(socket_path)
            .await
            .map_err(|e| CaskError::BackendUnavailable {
                backend: vmm.to_owned(),
                reason: format!("failed to connect to {}: {e}", socket_path.display()),
            })?;

    let payload = body.unwrap_or(&[]);
    let request = if payload.is_empty() {
        format!(
            "{method} {endpoint} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{method} {endpoint} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
    };

    stream.write_all(request.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);

    let (headers, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);

    if !(200..300).contains(&status) {
        return Err(CaskError::HypervisorApi {
            vmm,
            endpoint: endpoint.to_owned(),
            status,
            body: resp_body.trim().to_owned(),
        });
    }

    Ok((status, resp_body.to_owned()))
}
