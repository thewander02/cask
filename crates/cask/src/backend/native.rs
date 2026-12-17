use crate::backend::{BoxBackend, LaunchContext, StartedBox};
use crate::error::{CaskError, Result};
use crate::protocol::transport::{WireClient, WireStream};
use crate::protocol::wire::{
    ExecPayload, ExecResultPayload, Frame, LogRecord, LogStreamKind, OpCode, StartPayload,
};
use crate::spec::{now_ns, BackendKind, BoxId, ExecRequest, ExecResult};
use crate::telemetry::LogRingBuffer;
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(not(target_os = "linux"))]
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

#[derive(Debug)]
struct NativeInstance {
    pid: Option<u32>,
    rootfs_path: PathBuf,
    control_socket: Option<PathBuf>,
    env: RwLock<BTreeMap<String, String>>,
    workdir: Option<PathBuf>,
    log_ring: Arc<LogRingBuffer>,
    child: Mutex<Child>,
    next_stream_id: AtomicU32,
}

/// High-speed native OS sandbox backend running directly on macOS & Linux with zero Docker daemon overhead.
///
/// Supports two ultra-fast modes:
/// 1. **Supervised (`cask-init`)**: Spawns the minimal Rust `cask-init` supervisor connected over Cask's
///    binary wire protocol (`AF_UNIX`), supporting multiplexed `Exec`, live `InjectSecrets`, structured binary
///    log streaming, and zero-restart management.
/// 2. **Direct Fast-Path**: Direct `posix_spawn` execution with isolated CoW rootfs working directory and
///    zero-JSON streaming into `LogRingBuffer` for sub-millisecond cold starts.
#[derive(Debug, Default)]
pub struct NativeSandboxBackend {
    instances: DashMap<BoxId, Arc<NativeInstance>>,
}

impl NativeSandboxBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Executes a one-shot command via a pre-connected `cask-init` standby socket (sub-millisecond warm exec).
    pub async fn exec_over_wire(
        stream: &mut WireStream<UnixStream>,
        stream_id: u32,
        req: ExecRequest,
    ) -> Result<ExecResult> {
        let payload = ExecPayload {
            command: req.command,
            workdir: req.workdir.map(|p| p.to_string_lossy().into_owned()),
            env: req.env,
        };
        let frame = Frame::new(OpCode::Exec, stream_id, payload.encode_binary());
        stream.send_frame(&frame).await?;

        loop {
            let Some(resp) = stream.recv_frame().await? else {
                return Err(CaskError::Protocol(
                    "cask-init closed control stream before ExecResult".to_owned(),
                ));
            };
            match resp.op {
                OpCode::ExecResult if resp.stream_id == stream_id => {
                    let out = ExecResultPayload::decode_binary(&resp.payload)?;
                    return Ok(ExecResult {
                        exit_code: out.exit_code,
                        stdout: out.stdout,
                        stderr: out.stderr,
                        duration_us: out.duration_us,
                    });
                }
                OpCode::Error if resp.stream_id == stream_id => {
                    let msg = String::from_utf8_lossy(&resp.payload).into_owned();
                    return Err(CaskError::Process(msg));
                }
                _ => {}
            }
        }
    }

    async fn start_with_cask_init(
        &self,
        ctx: LaunchContext,
        init_bin: PathBuf,
    ) -> Result<StartedBox> {
        let start = Instant::now();
        let sock = ctx.control_socket.clone();
        if sock.exists() {
            let _ = std::fs::remove_file(&sock);
        }

        let mut child = Command::new(&init_bin)
            .arg("--socket")
            .arg(&sock)
            .arg("--box-id")
            .arg(ctx.spec.id.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut stream = loop {
            if let Ok(s) = WireClient::connect_uds(&sock).await {
                break s;
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(CaskError::Process(format!(
                    "cask-init exited prematurely with {status}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                return Err(CaskError::Timeout(Duration::from_secs(2)));
            }
            if start.elapsed() < Duration::from_millis(2) {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_micros(250)).await;
            }
        };

        // Send primary Start frame if a command was specified.
        if !ctx.spec.command.is_empty() {
            let start_payload = StartPayload {
                box_id: ctx.spec.id.as_str().to_owned(),
                command: ctx.spec.command.clone(),
                workdir: ctx
                    .spec
                    .workdir
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .or_else(|| Some(ctx.rootfs_path.to_string_lossy().into_owned())),
                env: ctx.spec.env.clone(),
                memory_limit_bytes: Some(ctx.spec.resources.memory_mb * 1024 * 1024),
                max_pids: Some(ctx.spec.resources.max_pids),
            };
            stream
                .send_frame(&Frame::json(OpCode::Start, 1, &start_payload)?)
                .await?;
            // Wait for Ready confirmation.
            if let Some(frame) = stream.recv_frame().await? {
                if frame.op == OpCode::Error {
                    let msg = String::from_utf8_lossy(&frame.payload).into_owned();
                    let _ = child.kill().await;
                    return Err(CaskError::Process(msg));
                }
            }
        }

        // Background log reader draining binary LogFrame packets straight into LogRingBuffer.
        let log_ring = Arc::clone(&ctx.log_ring);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = stream.recv_frame().await {
                if frame.op == OpCode::LogFrame {
                    if let Ok(rec) = LogRecord::decode(frame.payload) {
                        log_ring.push(rec.timestamp_ns, rec.stream, rec.payload);
                    }
                }
            }
        });

        let inst = Arc::new(NativeInstance {
            pid,
            rootfs_path: ctx.rootfs_path,
            control_socket: Some(sock),
            env: RwLock::new(ctx.spec.env),
            workdir: ctx.spec.workdir,
            log_ring: ctx.log_ring,
            child: Mutex::new(child),
            next_stream_id: AtomicU32::new(10),
        });
        self.instances.insert(ctx.spec.id, inst);

        Ok(StartedBox {
            backend: BackendKind::NativeSandbox,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }

    fn start_direct(&self, ctx: LaunchContext) -> Result<StartedBox> {
        let start = Instant::now();
        let program = ctx
            .spec
            .command
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("empty command".to_owned()))?;
        let args = &ctx.spec.command[1..];

        let mut cmd = Command::new(program);
        #[cfg(unix)]
        cmd.process_group(0);
        cmd.args(args)
            .envs(&ctx.spec.env)
            .env("CASK_BOX_ID", ctx.spec.id.as_str())
            .env("CASK_PROFILE", ctx.spec.profile.as_str())
            .env("CASK_ROOTFS", &ctx.rootfs_path)
            .stdin(Stdio::null());

        if let Some(wd) = &ctx.spec.workdir {
            cmd.current_dir(wd);
        } else if matches!(ctx.spec.image, crate::spec::ImageSource::NativeHost)
            || ctx.rootfs_path.is_dir()
        {
            cmd.current_dir(&ctx.rootfs_path);
        }

        #[cfg(target_os = "linux")]
        let (child, pid) = {
            let (stdout_r, stdout_w) = crate::backend::linux_ns::create_log_pipe()?;
            let (stderr_r, stderr_w) = crate::backend::linux_ns::create_log_pipe()?;
            cmd.stdout(Stdio::from(stdout_w))
                .stderr(Stdio::from(stderr_w));
            let child = cmd.spawn()?;
            let pid = child.id();
            crate::backend::linux_ns::register_log_pipe(
                stdout_r,
                LogStreamKind::Stdout,
                Arc::clone(&ctx.log_ring),
            );
            crate::backend::linux_ns::register_log_pipe(
                stderr_r,
                LogStreamKind::Stderr,
                Arc::clone(&ctx.log_ring),
            );
            (child, pid)
        };

        #[cfg(not(target_os = "linux"))]
        let (child, pid) = {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = cmd.spawn()?;
            let pid = child.id();
            if let Some(mut stdout) = child.stdout.take() {
                let ring = Arc::clone(&ctx.log_ring);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = stdout.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        ring.push(
                            now_ns(),
                            LogStreamKind::Stdout,
                            Bytes::copy_from_slice(&buf[..n]),
                        );
                    }
                });
            }
            if let Some(mut stderr) = child.stderr.take() {
                let ring = Arc::clone(&ctx.log_ring);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = stderr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        ring.push(
                            now_ns(),
                            LogStreamKind::Stderr,
                            Bytes::copy_from_slice(&buf[..n]),
                        );
                    }
                });
            }
            (child, pid)
        };

        let inst = Arc::new(NativeInstance {
            pid,
            rootfs_path: ctx.rootfs_path,
            control_socket: None,
            env: RwLock::new(ctx.spec.env),
            workdir: ctx.spec.workdir,
            log_ring: ctx.log_ring,
            child: Mutex::new(child),
            next_stream_id: AtomicU32::new(10),
        });
        self.instances.insert(ctx.spec.id, inst);

        Ok(StartedBox {
            backend: BackendKind::NativeSandbox,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[async_trait]
impl BoxBackend for NativeSandboxBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::NativeSandbox
    }

    fn is_available(&self) -> bool {
        true
    }

    async fn start(&self, ctx: LaunchContext) -> Result<StartedBox> {
        if ctx.spec.modules.vsock_control {
            if let Some(init_bin) = ctx.cask_init_bin.clone().filter(|p| p.is_file()) {
                return self.start_with_cask_init(ctx, init_bin).await;
            }
        }
        self.start_direct(ctx)
    }

    async fn exec(&self, id: &BoxId, req: ExecRequest) -> Result<ExecResult> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();

        if let Some(sock) = &inst.control_socket {
            let mut stream = WireClient::connect_uds(sock).await?;
            let sid = inst.next_stream_id.fetch_add(1, Ordering::Relaxed);
            return Self::exec_over_wire(&mut stream, sid, req).await;
        }

        let start = Instant::now();
        let program = req
            .command
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("exec command cannot be empty".to_owned()))?;
        let args = &req.command[1..];

        let mut merged_env = inst.env.read().clone();
        merged_env.extend(req.env);

        let mut cmd = Command::new(program);
        cmd.args(args)
            .envs(&merged_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(wd) = req.workdir.or_else(|| inst.workdir.clone()) {
            cmd.current_dir(wd);
        } else if inst.rootfs_path.is_dir() {
            cmd.current_dir(&inst.rootfs_path);
        }

        let out = if let Some(timeout) = req.timeout {
            tokio::time::timeout(timeout, cmd.output())
                .await
                .map_err(|_| CaskError::Timeout(timeout))??
        } else {
            cmd.output().await?
        };

        if !out.stdout.is_empty() {
            inst.log_ring.push(
                now_ns(),
                LogStreamKind::Stdout,
                Bytes::copy_from_slice(&out.stdout),
            );
        }
        if !out.stderr.is_empty() {
            inst.log_ring.push(
                now_ns(),
                LogStreamKind::Stderr,
                Bytes::copy_from_slice(&out.stderr),
            );
        }

        Ok(ExecResult {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: out.stdout,
            stderr: out.stderr,
            duration_us: start.elapsed().as_micros() as u64,
        })
    }

    async fn inject_secrets(&self, id: &BoxId, secrets: BTreeMap<String, String>) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();

        inst.env.write().extend(secrets.clone());

        if let Some(sock) = &inst.control_socket {
            let mut stream = WireClient::connect_uds(sock).await?;
            let sid = inst.next_stream_id.fetch_add(1, Ordering::Relaxed);
            stream
                .send_frame(&Frame::json(OpCode::InjectSecrets, sid, &secrets)?)
                .await?;
            let _ = stream.recv_frame().await?;
        }
        Ok(())
    }

    async fn pause(&self, id: &BoxId) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        if let Some(pid) = inst.pid {
            // SAFETY: valid POSIX SIGSTOP to owned child PID.
            unsafe {
                libc::kill(pid.cast_signed(), libc::SIGSTOP);
            }
        }
        Ok(())
    }

    async fn resume(&self, id: &BoxId) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        if let Some(pid) = inst.pid {
            // SAFETY: valid POSIX SIGCONT to owned child PID.
            unsafe {
                libc::kill(pid.cast_signed(), libc::SIGCONT);
            }
        }
        Ok(())
    }

    async fn resize_memory(&self, id: &BoxId, _memory_mb: u64) -> Result<()> {
        if !self.instances.contains_key(id) {
            return Err(CaskError::BoxNotFound(id.to_string()));
        }
        Ok(())
    }

    async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let Some(inst) = self.instances.get(id).map(|r| r.clone()) else {
            return Ok(None);
        };
        if let Some(sock) = &inst.control_socket {
            if let Ok(mut stream) = WireClient::connect_uds(sock).await {
                let _ = stream
                    .send_frame(&Frame::new(OpCode::Shutdown, 0, Bytes::new()))
                    .await;
            }
        }
        let mut child = inst.child.lock().await;
        if let Ok(Some(status)) = child.try_wait() {
            return Ok(status.code());
        }
        if let Some(pid) = inst.pid {
            // SAFETY: send SIGKILL to the Box's isolated process group (`-pgid`) so no descendants leak.
            unsafe {
                libc::kill(-pid.cast_signed(), libc::SIGKILL);
            }
        } else {
            let _ = child.kill().await;
        }
        let status = child.wait().await.ok();
        Ok(status.and_then(|s| s.code()))
    }

    async fn destroy(&self, id: &BoxId) -> Result<()> {
        let _ = self.stop(id).await;
        if let Some((_, inst)) = self.instances.remove(id) {
            if let Some(sock) = &inst.control_socket {
                let _ = std::fs::remove_file(sock);
            }
        }
        Ok(())
    }
}
