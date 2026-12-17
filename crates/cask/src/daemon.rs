use crate::error::{CaskError, Result};
use crate::protocol::transport::{WireClient, WireServer, WireStream};
use crate::protocol::wire::{Frame, OpCode};
use crate::runtime::{BoxResourceStats, CaskRuntime};
use crate::spec::{BoxId, BoxSpec, BoxStatus, ExecRequest, ExecResult, Profile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::Notify;

/// Typed JSON-encoded RPC requests framed inside Cask's 20-byte binary wire header (`AF_UNIX`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    List,
    Status {
        id: BoxId,
    },
    CreateAndStart {
        spec: Box<BoxSpec>,
    },
    Exec {
        id: BoxId,
        request: ExecRequest,
    },
    InjectSecrets {
        id: BoxId,
        secrets: BTreeMap<String, String>,
    },
    Branch {
        source_id: BoxId,
        new_id: BoxId,
    },
    Stop {
        id: BoxId,
    },
    Destroy {
        id: BoxId,
    },
    Prewarm {
        profile: Profile,
        count: usize,
    },
    Stats,
    Logs {
        id: BoxId,
        tail: usize,
    },
}

/// Typed RPC responses returned by `CaskDaemon`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong,
    BoxList { boxes: Vec<BoxStatus> },
    Stats { stats: Vec<BoxResourceStats> },
    Logs { lines: Vec<String> },
    Status { status: BoxStatus },
    ExecResult { result: ExecResult },
    Branched { status: BoxStatus, cow_us: u64 },
    Stopped { exit_code: Option<i32> },
    Prewarmed { count: usize },
    Ok,
    Error { message: String },
}

/// Optional resident Cask daemon keeping `WarmPool`, `IpamManager`, and `OciStore` hot in memory.
///
/// Serves concurrent `DaemonClient` connections over `AF_UNIX` using Cask's 20-byte binary framing.
#[derive(Debug)]
pub struct CaskDaemon {
    socket_path: PathBuf,
    runtime: Arc<CaskRuntime>,
    shutdown: Arc<Notify>,
}

impl CaskDaemon {
    pub fn start(socket_path: impl Into<PathBuf>, runtime: Arc<CaskRuntime>) -> Result<Self> {
        let socket_path = socket_path.into();
        let server = WireServer::bind(&socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
        }
        let shutdown = Arc::new(Notify::new());

        let rt = Arc::clone(&runtime);
        let stop = Arc::clone(&shutdown);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.notified() => break,
                    conn = server.accept() => {
                        let Ok(stream) = conn else {
                            continue;
                        };
                        let rt = Arc::clone(&rt);
                        tokio::spawn(async move {
                            let _ = handle_client(stream, rt).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            runtime,
            shutdown,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn runtime(&self) -> &Arc<CaskRuntime> {
        &self.runtime
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for CaskDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_client(mut stream: WireStream<UnixStream>, rt: Arc<CaskRuntime>) -> Result<()> {
    while let Some(frame) = stream.recv_frame().await? {
        if frame.op == OpCode::Ping {
            stream
                .send_frame(&Frame::new(OpCode::Pong, frame.stream_id, frame.payload))
                .await?;
            continue;
        }
        let req: DaemonRequest = match frame.parse_json() {
            Ok(r) => r,
            Err(e) => {
                let err_resp = DaemonResponse::Error {
                    message: e.to_string(),
                };
                stream
                    .send_frame(&Frame::json(OpCode::Error, frame.stream_id, &err_resp)?)
                    .await?;
                continue;
            }
        };

        let resp = dispatch_request(&rt, req).await;
        let op = if matches!(resp, DaemonResponse::Error { .. }) {
            OpCode::Error
        } else {
            OpCode::Ready
        };
        stream
            .send_frame(&Frame::json(op, frame.stream_id, &resp)?)
            .await?;
    }
    Ok(())
}

async fn dispatch_request(rt: &CaskRuntime, req: DaemonRequest) -> DaemonResponse {
    match req {
        DaemonRequest::Ping => DaemonResponse::Pong,
        DaemonRequest::List => DaemonResponse::BoxList { boxes: rt.list() },
        DaemonRequest::Status { id } => match rt.status(&id) {
            Ok(status) => DaemonResponse::Status { status },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::CreateAndStart { spec } => match rt.create_and_start(*spec).await {
            Ok(status) => DaemonResponse::Status { status },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::Exec { id, request } => match rt.exec(&id, request).await {
            Ok(result) => DaemonResponse::ExecResult { result },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::InjectSecrets { id, secrets } => {
            match rt.inject_secrets(&id, secrets).await {
                Ok(()) => DaemonResponse::Ok,
                Err(e) => DaemonResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        DaemonRequest::Branch { source_id, new_id } => match rt.branch(&source_id, new_id).await {
            Ok((status, cow)) => DaemonResponse::Branched {
                status,
                cow_us: cow.duration_us,
            },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::Stop { id } => match rt.stop(&id).await {
            Ok(exit_code) => DaemonResponse::Stopped { exit_code },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::Destroy { id } => match rt.destroy(&id).await {
            Ok(()) => DaemonResponse::Ok,
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::Prewarm { profile, count } => match rt.prewarm(profile, count, None) {
            Ok(created) => DaemonResponse::Prewarmed { count: created },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
        DaemonRequest::Stats => DaemonResponse::Stats {
            stats: rt.all_stats(),
        },
        DaemonRequest::Logs { id, tail } => match rt.logs(&id, tail) {
            Ok(entries) => DaemonResponse::Logs {
                lines: entries
                    .into_iter()
                    .map(|e| String::from_utf8_lossy(&e.message).into_owned())
                    .collect(),
            },
            Err(e) => DaemonResponse::Error {
                message: e.to_string(),
            },
        },
    }
}

/// Persistent binary RPC client connected to a running `CaskDaemon`.
#[derive(Debug)]
pub struct DaemonClient {
    stream: WireStream<UnixStream>,
    next_id: u32,
}

impl DaemonClient {
    pub async fn connect(socket_path: &Path) -> Result<Self> {
        let stream = WireClient::connect_uds(socket_path).await?;
        Ok(Self { stream, next_id: 1 })
    }

    pub async fn call(&mut self, req: &DaemonRequest) -> Result<DaemonResponse> {
        let sid = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.stream
            .send_frame(&Frame::json(OpCode::Start, sid, req)?)
            .await?;
        let resp_frame = self
            .stream
            .recv_frame()
            .await?
            .ok_or_else(|| CaskError::Protocol("caskd closed connection".to_owned()))?;
        let resp: DaemonResponse = resp_frame.parse_json()?;
        if let DaemonResponse::Error { message } = resp {
            return Err(CaskError::Process(message));
        }
        Ok(resp)
    }

    pub async fn create_and_start(&mut self, spec: BoxSpec) -> Result<BoxStatus> {
        match self
            .call(&DaemonRequest::CreateAndStart {
                spec: Box::new(spec),
            })
            .await?
        {
            DaemonResponse::Status { status } => Ok(status),
            other => Err(CaskError::Protocol(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    pub async fn destroy(&mut self, id: BoxId) -> Result<()> {
        let _ = self.call(&DaemonRequest::Destroy { id }).await?;
        Ok(())
    }

    pub async fn list(&mut self) -> Result<Vec<BoxStatus>> {
        match self.call(&DaemonRequest::List).await? {
            DaemonResponse::BoxList { boxes } => Ok(boxes),
            other => Err(CaskError::Protocol(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    pub async fn stats(&mut self) -> Result<Vec<BoxResourceStats>> {
        match self.call(&DaemonRequest::Stats).await? {
            DaemonResponse::Stats { stats } => Ok(stats),
            other => Err(CaskError::Protocol(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }
}
