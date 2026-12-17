use bytes::{Bytes, BytesMut};
use cask::now_ns;
#[cfg(target_os = "linux")]
use cask::protocol::transport::{VsockListener, DEFAULT_VSOCK_PORT};
use cask::protocol::transport::{WireServer, WireStream};
use cask::protocol::wire::{
    ConfigureNetPayload, ExecPayload, ExecResultPayload, Frame, FrameHeader, LogStreamKind,
    MetricsPayload, OpCode, StartPayload, HEADER_LEN,
};
use std::collections::BTreeMap;
use std::io::{IoSlice, Read as _, Write as _};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::process::Command;
use tokio::sync::{mpsc, Notify};

struct SupervisorState {
    started_at: Instant,
    env: RwLock<Arc<BTreeMap<String, String>>>,
    active_children: AtomicU32,
    shutdown_flag: AtomicBool,
    shutdown_notify: Notify,
}

fn main() {
    #[cfg(target_os = "linux")]
    let is_pid1 = bootstrap_pid1_if_needed();
    #[cfg(not(target_os = "linux"))]
    let is_pid1 = false;

    let mut args = std::env::args().skip(1);
    let mut socket_path = PathBuf::from("/run/cask-init.sock");
    let mut _box_id = String::from("guest");
    #[cfg(unix)]
    let mut control_fd: Option<libc::c_int> = None;
    #[cfg(target_os = "linux")]
    let mut vsock_port: u32 = DEFAULT_VSOCK_PORT;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(val) = args.next() {
                    socket_path = PathBuf::from(val);
                }
            }
            "--box-id" => {
                if let Some(val) = args.next() {
                    _box_id = val;
                }
            }
            #[cfg(unix)]
            "--control-fd" => {
                if let Some(val) = args.next() {
                    if let Ok(fd) = val.parse::<libc::c_int>() {
                        control_fd = Some(fd);
                    }
                }
            }
            #[cfg(target_os = "linux")]
            "--vsock-port" => {
                if let Some(val) = args.next() {
                    if let Ok(p) = val.parse::<u32>() {
                        vsock_port = p;
                    }
                }
            }
            _ => {}
        }
    }

    // Ultra-low-latency zero-Tokio fast path for pre-connected socketpair standby workers:
    // eliminates epoll_wait, EAGAIN, tokio::select!, and tokio::process SIGCHLD/epoll_ctl churn.
    #[cfg(unix)]
    if let Some(fd) = control_fd {
        run_blocking_control_fd(fd);
        return;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to build cask-init runtime");
    rt.block_on(async_main(
        is_pid1,
        socket_path,
        #[cfg(target_os = "linux")]
        vsock_port,
    ));
}

#[cfg(unix)]
fn run_blocking_control_fd(fd: libc::c_int) {
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;

    // SAFETY: parent passed an owned connected AF_UNIX socketpair descriptor via `--control-fd`.
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    let started_at = Instant::now();
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    let mut hdr_buf = [0u8; HEADER_LEN];
    let mut payload_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        if stream.read_exact(&mut hdr_buf).is_err() {
            break;
        }
        let Ok(hdr) = FrameHeader::decode(&hdr_buf) else {
            break;
        };
        let plen = hdr.payload_len as usize;
        payload_buf.clear();
        if plen > 0 {
            payload_buf.resize(plen, 0);
            if stream.read_exact(&mut payload_buf).is_err() {
                break;
            }
        }
        match hdr.op {
            OpCode::Ping => {
                let mut resp_hdr = [0u8; HEADER_LEN];
                FrameHeader {
                    op: OpCode::Pong,
                    flags: 0,
                    stream_id: hdr.stream_id,
                    payload_len: plen as u32,
                    checksum: 0,
                }
                .encode_into(&mut resp_hdr);
                let ok = if plen == 0 {
                    stream.write_all(&resp_hdr).is_ok()
                } else {
                    write_all_pair_blocking(&mut stream, &resp_hdr, &payload_buf).is_ok()
                };
                if !ok {
                    break;
                }
            }
            OpCode::Exec => {
                let start = Instant::now();
                let res = match ExecPayload::decode_binary(&payload_buf) {
                    Ok(payload) => run_exec_blocking(&payload, &env_map, start),
                    Err(e) => Err(e),
                };
                match res {
                    Ok(exec_res) => {
                        let encoded = exec_res.encode_binary();
                        let mut resp_hdr = [0u8; HEADER_LEN];
                        FrameHeader {
                            op: OpCode::ExecResult,
                            flags: 0,
                            stream_id: hdr.stream_id,
                            payload_len: encoded.len() as u32,
                            checksum: 0,
                        }
                        .encode_into(&mut resp_hdr);
                        if write_all_pair_blocking(&mut stream, &resp_hdr, &encoded).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let mut resp_hdr = [0u8; HEADER_LEN];
                        FrameHeader {
                            op: OpCode::Error,
                            flags: 0,
                            stream_id: hdr.stream_id,
                            payload_len: msg.len() as u32,
                            checksum: 0,
                        }
                        .encode_into(&mut resp_hdr);
                        if write_all_pair_blocking(&mut stream, &resp_hdr, msg.as_bytes()).is_err()
                        {
                            break;
                        }
                    }
                }
            }
            OpCode::InjectSecrets => {
                if let Ok(secrets) =
                    serde_json::from_slice::<BTreeMap<String, String>>(&payload_buf)
                {
                    env_map.extend(secrets);
                }
                let mut resp_hdr = [0u8; HEADER_LEN];
                FrameHeader {
                    op: OpCode::Ready,
                    flags: 0,
                    stream_id: hdr.stream_id,
                    payload_len: 0,
                    checksum: 0,
                }
                .encode_into(&mut resp_hdr);
                if stream.write_all(&resp_hdr).is_err() {
                    break;
                }
            }
            OpCode::MetricsReq => {
                let metrics = MetricsPayload {
                    uptime_ms: started_at.elapsed().as_millis() as u64,
                    rss_bytes: read_self_rss_bytes(),
                    cpu_user_us: 0,
                    cpu_sys_us: 0,
                    active_children: 0,
                };
                if let Ok(body) = serde_json::to_vec(&metrics) {
                    let mut resp_hdr = [0u8; HEADER_LEN];
                    FrameHeader {
                        op: OpCode::MetricsResp,
                        flags: 0,
                        stream_id: hdr.stream_id,
                        payload_len: body.len() as u32,
                        checksum: 0,
                    }
                    .encode_into(&mut resp_hdr);
                    if write_all_pair_blocking(&mut stream, &resp_hdr, &body).is_err() {
                        break;
                    }
                }
            }
            OpCode::Shutdown => break,
            _ => {}
        }
    }
}

#[cfg(unix)]
fn write_all_pair_blocking<W: std::io::Write>(
    w: &mut W,
    a: &[u8],
    b: &[u8],
) -> std::io::Result<()> {
    let mut a_off = 0usize;
    let mut b_off = 0usize;
    while a_off < a.len() || b_off < b.len() {
        let n = if a_off < a.len() && b_off < b.len() {
            w.write_vectored(&[IoSlice::new(&a[a_off..]), IoSlice::new(&b[b_off..])])?
        } else if a_off < a.len() {
            w.write(&a[a_off..])?
        } else {
            w.write(&b[b_off..])?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored returned 0",
            ));
        }
        let a_rem = a.len() - a_off;
        if n <= a_rem {
            a_off += n;
        } else {
            a_off = a.len();
            b_off += n - a_rem;
        }
    }
    Ok(())
}

fn run_exec_blocking(
    payload: &ExecPayload,
    base_env: &BTreeMap<String, String>,
    start: Instant,
) -> cask::Result<ExecResultPayload> {
    let Some(program) = payload.command.first() else {
        return Err(cask::CaskError::InvalidSpec(
            "empty exec command".to_owned(),
        ));
    };
    let mut cmd = std::process::Command::new(program);
    cmd.args(&payload.command[1..])
        .envs(base_env.iter())
        .envs(&payload.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(wd) = &payload.workdir {
        cmd.current_dir(wd);
    }
    let out = cmd.output()?;
    Ok(ExecResultPayload {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: out.stdout,
        stderr: out.stderr,
        duration_us: start.elapsed().as_micros() as u64,
    })
}

async fn async_main(
    is_pid1: bool,
    socket_path: PathBuf,
    #[cfg(target_os = "linux")] vsock_port: u32,
) {
    let state = Arc::new(SupervisorState {
        started_at: Instant::now(),
        env: RwLock::new(Arc::new(BTreeMap::new())),
        active_children: AtomicU32::new(0),
        shutdown_flag: AtomicBool::new(false),
        shutdown_notify: Notify::new(),
    });

    // Bind AF_UNIX control socket (always active for local/sandbox/in-guest control).
    let unix_server = match WireServer::bind(&socket_path) {
        Ok(s) => Some(s),
        Err(e) => {
            if !is_pid1 {
                eprintln!("cask-init: failed to bind {}: {e}", socket_path.display());
                std::process::exit(1);
            }
            eprintln!(
                "cask-init: warning: failed to bind unix {}: {e}",
                socket_path.display()
            );
            None
        }
    };

    // On Linux, also bind AF_VSOCK (VMADDR_CID_ANY, port 5000) for KVM microVM control
    // (Cloud Hypervisor, Firecracker, QEMU vhost-vsock).
    #[cfg(target_os = "linux")]
    let vsock_listener = if is_pid1 || std::env::var_os("CASK_ENABLE_VSOCK").is_some() {
        match VsockListener::bind(libc::VMADDR_CID_ANY, vsock_port) {
            Ok(l) => Some(l),
            Err(e) => {
                if is_pid1 {
                    eprintln!("cask-init: vsock port {vsock_port} unavailable ({e})");
                }
                None
            }
        }
    } else {
        None
    };

    // Spawn zombie child reaper when running as Linux PID 1.
    #[cfg(target_os = "linux")]
    if is_pid1 {
        spawn_pid1_reaper();
        spawn_virtio_serial_listener(Arc::clone(&state));
        // Auto-start guest workload if specified in `/proc/cmdline` (`cask.cmd=...`) or `/etc/cask/spec.json`.
        autostart_guest_workload(&state);
    }

    #[cfg(target_os = "linux")]
    if let Some(vsock) = vsock_listener {
        let state_vsock = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = state_vsock.shutdown_notify.notified() => break,
                    conn = vsock.accept() => {
                        let Ok((stream, _peer_cid)) = conn else {
                            continue;
                        };
                        let st = Arc::clone(&state_vsock);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, st).await;
                        });
                    }
                }
            }
        });
    }

    if let Some(server) = unix_server {
        loop {
            tokio::select! {
                () = state.shutdown_notify.notified() => {
                    break;
                }
                conn = server.accept() => {
                    let Ok(stream) = conn else {
                        continue;
                    };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, state).await;
                    });
                }
            }
        }
    } else {
        state.shutdown_notify.notified().await;
    }

    #[cfg(target_os = "linux")]
    if is_pid1 {
        // SAFETY: clean guest VM poweroff on explicit Shutdown frame when running as PID 1.
        unsafe {
            libc::sync();
            libc::reboot(libc::RB_POWER_OFF);
        }
    }
}

async fn handle_connection<S>(
    mut stream: WireStream<S>,
    state: Arc<SupervisorState>,
) -> cask::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (log_tx, mut log_rx) = mpsc::channel::<Frame>(256);

    loop {
        tokio::select! {
            maybe_log = log_rx.recv() => {
                if let Some(log_frame) = maybe_log {
                    if stream.send_frame(&log_frame).await.is_err() {
                        break;
                    }
                }
            }
            frame_res = stream.recv_frame() => {
                let Some(frame) = frame_res? else {
                    break;
                };
                match frame.op {
                    OpCode::Ping => {
                        stream
                            .send_frame(&Frame::new(OpCode::Pong, frame.stream_id, frame.payload))
                            .await?;
                    }
                    OpCode::ConfigureNet => {
                        let cfg = ConfigureNetPayload::decode_binary(&frame.payload)?;
                        match configure_guest_network(&cfg) {
                            Ok(()) => {
                                stream
                                    .send_frame(&Frame::new(OpCode::Ready, frame.stream_id, Bytes::new()))
                                    .await?;
                            }
                            Err(e) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Error,
                                        frame.stream_id,
                                        Bytes::from(e),
                                    ))
                                    .await?;
                            }
                        }
                    }
                    OpCode::InjectSecrets => {
                        let secrets: BTreeMap<String, String> = frame.parse_json()?;
                        if let Ok(mut guard) = state.env.write() {
                            let mut next = (**guard).clone();
                            next.extend(secrets);
                            *guard = Arc::new(next);
                        }
                        stream
                            .send_frame(&Frame::new(OpCode::Ready, frame.stream_id, Bytes::new()))
                            .await?;
                    }
                    OpCode::MetricsReq => {
                        let metrics = MetricsPayload {
                            uptime_ms: state.started_at.elapsed().as_millis() as u64,
                            rss_bytes: read_self_rss_bytes(),
                            cpu_user_us: 0,
                            cpu_sys_us: 0,
                            active_children: state.active_children.load(Ordering::Relaxed),
                        };
                        stream
                            .send_frame(&Frame::json(OpCode::MetricsResp, frame.stream_id, &metrics)?)
                            .await?;
                    }
                    OpCode::Start => {
                        let payload: StartPayload = frame.parse_json()?;
                        if let Ok(mut guard) = state.env.write() {
                            let mut next = (**guard).clone();
                            next.extend(payload.env.clone());
                            *guard = Arc::new(next);
                        }
                        match spawn_primary_workload(&payload, Arc::clone(&state), log_tx.clone()) {
                            Ok(()) => {
                                stream
                                    .send_frame(&Frame::new(OpCode::Ready, frame.stream_id, Bytes::new()))
                                    .await?;
                            }
                            Err(e) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Error,
                                        frame.stream_id,
                                        Bytes::from(e.to_string()),
                                    ))
                                    .await?;
                            }
                        }
                    }
                    OpCode::Exec => {
                        let payload = ExecPayload::decode_binary(&frame.payload)?;
                        match run_exec(&payload, &state) {
                            Ok(res) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::ExecResult,
                                        frame.stream_id,
                                        res.encode_binary(),
                                    ))
                                    .await?;
                            }
                            Err(e) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Error,
                                        frame.stream_id,
                                        Bytes::from(e.to_string()),
                                    ))
                                    .await?;
                            }
                        }
                    }
                    OpCode::FsFreeze => {
                        let mount_path = if frame.payload.is_empty() {
                            "/"
                        } else {
                            std::str::from_utf8(&frame.payload).unwrap_or("/")
                        };
                        match guest_fsfreeze(mount_path) {
                            Ok(note) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Ready,
                                        frame.stream_id,
                                        Bytes::from(note),
                                    ))
                                    .await?;
                            }
                            Err(e) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Error,
                                        frame.stream_id,
                                        Bytes::from(e),
                                    ))
                                    .await?;
                            }
                        }
                    }
                    OpCode::FsThaw => {
                        let mount_path = if frame.payload.is_empty() {
                            "/"
                        } else {
                            std::str::from_utf8(&frame.payload).unwrap_or("/")
                        };
                        match guest_fsthaw(mount_path) {
                            Ok(note) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Ready,
                                        frame.stream_id,
                                        Bytes::from(note),
                                    ))
                                    .await?;
                            }
                            Err(e) => {
                                stream
                                    .send_frame(&Frame::new(
                                        OpCode::Error,
                                        frame.stream_id,
                                        Bytes::from(e),
                                    ))
                                    .await?;
                            }
                        }
                    }
                    OpCode::Shutdown => {
                        state.shutdown_flag.store(true, Ordering::SeqCst);
                        state.shutdown_notify.notify_waiters();
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn spawn_primary_workload(
    payload: &StartPayload,
    state: Arc<SupervisorState>,
    log_tx: mpsc::Sender<Frame>,
) -> cask::Result<()> {
    let Some(program) = payload.command.first() else {
        return Err(cask::CaskError::InvalidSpec(
            "StartPayload command is empty".to_owned(),
        ));
    };
    let args = &payload.command[1..];
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(&payload.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(wd) = &payload.workdir {
        cmd.current_dir(wd);
    }

    let mut child = cmd.spawn()?;
    state.active_children.fetch_add(1, Ordering::Relaxed);

    if let Some(stdout) = child.stdout.take() {
        pump_log_stream(stdout, LogStreamKind::Stdout, log_tx.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        pump_log_stream(stderr, LogStreamKind::Stderr, log_tx);
    }

    tokio::spawn(async move {
        let _ = child.wait().await;
        state.active_children.fetch_sub(1, Ordering::Relaxed);
    });
    Ok(())
}

fn pump_log_stream<R>(mut reader: R, kind: LogStreamKind, tx: mpsc::Sender<Frame>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let mut payload = BytesMut::with_capacity(9 + n);
            payload.extend_from_slice(&now_ns().to_le_bytes());
            payload.extend_from_slice(&[kind as u8]);
            payload.extend_from_slice(&buf[..n]);
            let frame = Frame::new(OpCode::LogFrame, 0, payload.freeze());
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });
}

fn run_exec(payload: &ExecPayload, state: &SupervisorState) -> cask::Result<ExecResultPayload> {
    let start = Instant::now();
    let base_env = state
        .env
        .read()
        .map_or_else(|_| Arc::new(BTreeMap::new()), |g| Arc::clone(&g));
    // Direct synchronous posix_spawn/output avoids tokio::process epoll_ctl + SIGCHLD self-pipe tail latency.
    run_exec_blocking(payload, &base_env, start)
}

fn read_self_rss_bytes() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: standard POSIX getrusage(RUSAGE_SELF).
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) };
    if rc != 0 {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        (usage.ru_maxrss as u64) * 1024
    }
}

#[cfg(not(target_os = "linux"))]
fn guest_fsfreeze(_mount_path: &str) -> Result<String, String> {
    Err("FIFREEZE ioctl requires Linux".to_owned())
}

#[cfg(not(target_os = "linux"))]
fn guest_fsthaw(_mount_path: &str) -> Result<String, String> {
    Err("FITHAW ioctl requires Linux".to_owned())
}

#[cfg(target_os = "linux")]
fn guest_fsfreeze(mount_path: &str) -> Result<String, String> {
    use std::os::fd::AsRawFd;

    // `_IOWR('X', 119, int)` = 0xC004_5877
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    const FIFREEZE: libc::Ioctl = 0xC004_5877_u32 as libc::Ioctl;

    // SAFETY: POSIX `sync()` flushes all dirty buffers prior to filesystem freeze.
    unsafe {
        libc::sync();
    }
    let dir =
        std::fs::File::open(mount_path).map_err(|e| format!("open({mount_path}) failed: {e}"))?;
    let mut arg: libc::c_int = 0;
    // SAFETY: valid file descriptor opened on mountpoint, standard Linux FIFREEZE ioctl.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), FIFREEZE, &raw mut arg) };
    if rc == 0 {
        return Ok(format!("frozen:{mount_path}"));
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) {
        return Ok(format!("synced:{mount_path}"));
    }
    Err(format!("FIFREEZE({mount_path}) failed: {err}"))
}

#[cfg(target_os = "linux")]
fn guest_fsthaw(mount_path: &str) -> Result<String, String> {
    use std::os::fd::AsRawFd;

    // `_IOWR('X', 120, int)` = 0xC004_5878
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    const FITHAW: libc::Ioctl = 0xC004_5878_u32 as libc::Ioctl;

    let dir =
        std::fs::File::open(mount_path).map_err(|e| format!("open({mount_path}) failed: {e}"))?;
    let mut arg: libc::c_int = 0;
    // SAFETY: valid file descriptor opened on mountpoint, standard Linux FITHAW ioctl.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), FITHAW, &raw mut arg) };
    if rc == 0 {
        return Ok(format!("thawed:{mount_path}"));
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) {
        return Ok(format!("thawed-noop:{mount_path}"));
    }
    Err(format!("FITHAW({mount_path}) failed: {err}"))
}

#[cfg(not(target_os = "linux"))]
fn configure_guest_network(_cfg: &ConfigureNetPayload) -> Result<(), String> {
    Err("guest network ioctl configuration requires Linux".to_owned())
}

#[cfg(target_os = "linux")]
fn configure_guest_network(cfg: &ConfigureNetPayload) -> Result<(), String> {
    // Always ensure loopback is up first.
    let _ = bring_up_ipv4_iface("lo", [127, 0, 0, 1], 8, None, None);
    bring_up_ipv4_iface(&cfg.iface, cfg.ip, cfg.prefix_len, cfg.gateway, cfg.mtu)?;
    if !cfg.dns.is_empty() {
        use std::fmt::Write;
        let mut resolv = String::new();
        for d in &cfg.dns {
            let _ = writeln!(resolv, "nameserver {}.{}.{}.{}", d[0], d[1], d[2], d[3]);
        }
        let _ = std::fs::create_dir_all("/etc");
        let _ = std::fs::write("/etc/resolv.conf", resolv);
    }
    Ok(())
}

/// Brings up a Linux network interface and configures IPv4 address, netmask, MTU, and default route
/// using raw kernel ioctls — zero dependency on `ip` or `ifconfig` inside minimal guest images.
#[cfg(target_os = "linux")]
fn bring_up_ipv4_iface(
    iface: &str,
    ip: [u8; 4],
    prefix_len: u8,
    gateway: Option<[u8; 4]>,
    mtu: Option<u32>,
) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const SIOCSIFADDR: libc::c_ulong = 0x8916;
    const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
    const SIOCSIFMTU: libc::c_ulong = 0x8922;
    const SIOCADDRT: libc::c_ulong = 0x890b;
    const RTF_UP: u16 = 0x0001;
    const RTF_GATEWAY: u16 = 0x0002;

    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
        return Err(format!("invalid interface name '{iface}'"));
    }

    // SAFETY: creating a control AF_INET UDP socket solely for SIOC* network ioctls.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: uniquely owned freshly opened socket fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    let make_ifreq = |name: &str| -> libc::ifreq {
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
            *dst = (*src).cast_signed();
        }
        req
    };

    let make_sockaddr_in = |octets: [u8; 4]| -> libc::sockaddr {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(octets),
        };
        // SAFETY: `sockaddr_in` and `sockaddr` are both 16 bytes with identical family prefix.
        unsafe { std::mem::transmute_copy(&sin) }
    };

    // 1. Set IPv4 address (`SIOCSIFADDR`).
    let mut addr_req = make_ifreq(iface);
    addr_req.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
    // SAFETY: valid initialized ifreq passed to SIOCSIFADDR.
    if unsafe { libc::ioctl(sock.as_raw_fd(), SIOCSIFADDR as _, &raw mut addr_req) } != 0 {
        return Err(format!(
            "SIOCSIFADDR({iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 2. Set IPv4 netmask (`SIOCSIFNETMASK`).
    let mask_u32 = if prefix_len == 0 {
        0u32
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    };
    let mut mask_req = make_ifreq(iface);
    mask_req.ifr_ifru.ifru_addr = make_sockaddr_in(mask_u32.to_be_bytes());
    // SAFETY: valid initialized ifreq passed to SIOCSIFNETMASK.
    if unsafe { libc::ioctl(sock.as_raw_fd(), SIOCSIFNETMASK as _, &raw mut mask_req) } != 0 {
        return Err(format!(
            "SIOCSIFNETMASK({iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 3. Optional MTU (`SIOCSIFMTU`).
    if let Some(mtu_val) = mtu {
        let mut mtu_req = make_ifreq(iface);
        mtu_req.ifr_ifru.ifru_mtu = mtu_val.cast_signed();
        // SAFETY: valid initialized ifreq passed to SIOCSIFMTU.
        let _ = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCSIFMTU as _, &raw mut mtu_req) };
    }

    // 4. Bring interface UP (`SIOCGIFFLAGS` -> set `IFF_UP | IFF_RUNNING` -> `SIOCSIFFLAGS`).
    let mut flags_req = make_ifreq(iface);
    // SAFETY: valid initialized ifreq passed to SIOCGIFFLAGS/SIOCSIFFLAGS.
    if unsafe { libc::ioctl(sock.as_raw_fd(), SIOCGIFFLAGS as _, &raw mut flags_req) } == 0 {
        // SAFETY: reading union field written by SIOCGIFFLAGS.
        let cur = unsafe { flags_req.ifr_ifru.ifru_flags };
        flags_req.ifr_ifru.ifru_flags = cur | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if unsafe { libc::ioctl(sock.as_raw_fd(), SIOCSIFFLAGS as _, &raw mut flags_req) } != 0 {
            return Err(format!(
                "SIOCSIFFLAGS({iface}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    // 5. Default gateway route (`SIOCADDRT`).
    if let Some(gw) = gateway {
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        rt.rt_dst = make_sockaddr_in([0, 0, 0, 0]);
        rt.rt_genmask = make_sockaddr_in([0, 0, 0, 0]);
        rt.rt_gateway = make_sockaddr_in(gw);
        rt.rt_flags = RTF_UP | RTF_GATEWAY;
        if let Ok(c_dev) = std::ffi::CString::new(iface) {
            rt.rt_dev = c_dev.as_ptr().cast_mut();
            // SAFETY: valid initialized rtentry with live `c_dev` pointer for SIOCADDRT.
            let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCADDRT as _, &raw mut rt) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(format!("SIOCADDRT({iface}) failed: {err}"));
                }
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_ipv4(input: &str) -> Option<[u8; 4]> {
    let mut parts = input.split('.');
    let o0 = parts.next()?.parse::<u8>().ok()?;
    let o1 = parts.next()?.parse::<u8>().ok()?;
    let o2 = parts.next()?.parse::<u8>().ok()?;
    let o3 = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([o0, o1, o2, o3])
}

#[cfg(target_os = "linux")]
fn configure_network_from_cmdline(cmdline: &str) {
    // Always bring up loopback `lo`.
    let _ = bring_up_ipv4_iface("lo", [127, 0, 0, 1], 8, None, None);

    // Format 1: `cask.net=10.220.0.2/24,10.220.0.1` (optional `,mtu`)
    for token in cmdline.split_whitespace() {
        if let Some(spec) = token.strip_prefix("cask.net=") {
            let mut parts = spec.split(',');
            if let Some(ip_cidr) = parts.next() {
                if let Some((ip_s, pfx_s)) = ip_cidr.split_once('/') {
                    if let (Some(ip), Ok(pfx)) = (parse_ipv4(ip_s), pfx_s.parse::<u8>()) {
                        let gw = parts.next().and_then(parse_ipv4);
                        let mtu = parts.next().and_then(|m| m.parse::<u32>().ok());
                        let _ = bring_up_ipv4_iface("eth0", ip, pfx, gw, mtu);
                        return;
                    }
                }
            }
        }
        // Format 2: standard kernel `ip=<client-ip>::<gw-ip>:<netmask>:<hostname>:<device>:off`
        if let Some(spec) = token.strip_prefix("ip=") {
            let parts: Vec<&str> = spec.split(':').collect();
            if parts.len() >= 4 {
                if let Some(ip) = parse_ipv4(parts[0]) {
                    let gw = parts.get(2).and_then(|s| parse_ipv4(s));
                    let prefix = parts
                        .get(3)
                        .and_then(|s| parse_ipv4(s))
                        .map_or(24, |m| u32::from_be_bytes(m).count_ones() as u8);
                    let dev = parts
                        .get(5)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("eth0");
                    let _ = bring_up_ipv4_iface(dev, ip, prefix, gw, None);
                    return;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn mount_virtiofs_from_cmdline(cmdline: &str) {
    // Format: `cask.virtiofs=<tag>:<guest_path>` (repeatable)
    for token in cmdline.split_whitespace() {
        if let Some(spec) = token.strip_prefix("cask.virtiofs=") {
            if let Some((tag, target)) = spec.split_once(':') {
                let _ = std::fs::create_dir_all(target);
                if let (Ok(c_src), Ok(c_tgt), Ok(c_fs)) = (
                    std::ffi::CString::new(tag),
                    std::ffi::CString::new(target),
                    std::ffi::CString::new("virtiofs"),
                ) {
                    // SAFETY: valid NUL-terminated virtiofs mount parameters during PID-1 boot.
                    unsafe {
                        let _ = libc::mount(
                            c_src.as_ptr(),
                            c_tgt.as_ptr(),
                            c_fs.as_ptr(),
                            0,
                            std::ptr::null(),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn bootstrap_pid1_if_needed() -> bool {
    // SAFETY: simple POSIX getpid call.
    if unsafe { libc::getpid() } != 1 {
        return false;
    }
    let mounts: [(&str, &str, &str); 6] = [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
        ("devpts", "/dev/pts", "devpts"),
        ("tmpfs", "/tmp", "tmpfs"),
        ("tmpfs", "/run", "tmpfs"),
    ];
    for (src, target, fstype) in mounts {
        let _ = std::fs::create_dir_all(target);
        if let (Ok(c_src), Ok(c_tgt), Ok(c_fs)) = (
            std::ffi::CString::new(src),
            std::ffi::CString::new(target),
            std::ffi::CString::new(fstype),
        ) {
            // SAFETY: valid NUL-terminated mount parameters during PID-1 guest boot.
            unsafe {
                let _ = libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    0,
                    std::ptr::null(),
                );
            }
        }
    }

    // Standard PATH for minimal guest environments.
    if std::env::var_os("PATH").is_none() {
        std::env::set_var(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }

    // Parse `/proc/cmdline` for network and virtiofs configuration.
    if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") {
        configure_network_from_cmdline(&cmdline);
        mount_virtiofs_from_cmdline(&cmdline);
        for token in cmdline.split_whitespace() {
            if let Some(hostname) = token.strip_prefix("cask.hostname=") {
                // SAFETY: sethostname with valid slice length during PID-1 guest boot.
                unsafe {
                    let _ = libc::sethostname(hostname.as_ptr().cast(), hostname.len());
                }
            }
        }
    } else {
        let _ = bring_up_ipv4_iface("lo", [127, 0, 0, 1], 8, None, None);
    }

    true
}

#[cfg(target_os = "linux")]
fn spawn_pid1_reaper() {
    tokio::spawn(async {
        let Ok(mut sigchld) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())
        else {
            return;
        };
        while sigchld.recv().await.is_some() {
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: non-blocking waitpid(-1, WNOHANG) to reap orphaned zombie children as PID 1.
                let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
                if pid <= 0 {
                    break;
                }
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn autostart_guest_workload(state: &Arc<SupervisorState>) {
    let Ok(raw) = std::fs::read("/etc/cask/spec.json") else {
        return;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return;
    };
    let Some(cmd_arr) = val.get("command").and_then(|v| v.as_array()) else {
        return;
    };
    let command: Vec<String> = cmd_arr
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    if command.is_empty() {
        return;
    }
    let mut env = BTreeMap::new();
    if let Some(obj) = val.get("env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_owned());
            }
        }
    }
    if let Ok(mut guard) = state.env.write() {
        let mut next = (**guard).clone();
        next.extend(env.clone());
        *guard = Arc::new(next);
    }
    let workdir = val
        .get("workdir")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let box_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("guest")
        .to_owned();
    let payload = StartPayload {
        box_id,
        command,
        workdir,
        env,
        memory_limit_bytes: None,
        max_pids: None,
    };
    let (tx, mut rx) = mpsc::channel::<Frame>(64);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let _ = spawn_primary_workload(&payload, Arc::clone(state), tx);
}

/// Optional `virtio-serial` (`/dev/vport0p1` named `org.cask.control`) control transport for
/// unprivileged QEMU guests where `vhost-vsock` is unavailable.
#[cfg(target_os = "linux")]
fn spawn_virtio_serial_listener(state: Arc<SupervisorState>) {
    let port_dev = find_cask_virtio_port();
    let Some(dev_path) = port_dev else {
        return;
    };

    tokio::spawn(async move {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        struct VirtioPortStream(tokio::io::unix::AsyncFd<OwnedFd>);

        impl AsyncRead for VirtioPortStream {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                loop {
                    let mut guard = match self.0.poll_read_ready(cx) {
                        std::task::Poll::Ready(Ok(g)) => g,
                        std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                    };
                    // SAFETY: reading directly into uninitialized buffer avoids 64 KiB memset(0) per poll.
                    let unfilled = unsafe { buf.unfilled_mut() };
                    match guard.try_io(|inner| {
                        // SAFETY: reading directly into uninitialized buffer avoids 64 KiB memset(0) per poll.
                        let n = unsafe {
                            libc::read(
                                inner.as_raw_fd(),
                                unfilled.as_mut_ptr().cast::<libc::c_void>(),
                                unfilled.len(),
                            )
                        };
                        if n < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    }) {
                        Ok(Ok(n)) => {
                            // SAFETY: kernel initialized the first `n` bytes of `unfilled`.
                            unsafe {
                                buf.assume_init(n);
                            }
                            buf.advance(n);
                            return std::task::Poll::Ready(Ok(()));
                        }
                        Ok(Err(e)) => return std::task::Poll::Ready(Err(e)),
                        Err(_would_block) => {}
                    }
                }
            }
        }

        impl AsyncWrite for VirtioPortStream {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                loop {
                    let mut guard = match self.0.poll_write_ready(cx) {
                        std::task::Poll::Ready(Ok(g)) => g,
                        std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                    };
                    match guard.try_io(|inner| {
                        // SAFETY: writing to non-blocking virtio-serial character device fd.
                        let n = unsafe {
                            libc::write(
                                inner.as_raw_fd(),
                                buf.as_ptr().cast::<libc::c_void>(),
                                buf.len(),
                            )
                        };
                        if n < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    }) {
                        Ok(Ok(n)) => return std::task::Poll::Ready(Ok(n)),
                        Ok(Err(e)) => return std::task::Poll::Ready(Err(e)),
                        Err(_would_block) => {}
                    }
                }
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        while !state.shutdown_flag.load(Ordering::Relaxed) {
            let Ok(c_path) = std::ffi::CString::new(dev_path.as_str()) else {
                break;
            };
            // SAFETY: opening non-blocking virtio-serial device node inside guest.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
            // SAFETY: uniquely owned opened device fd.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: `owned` is a uniquely owned non-blocking device fd.
            let Ok(afd) = (unsafe { tokio::io::unix::AsyncFd::register(owned) }) else {
                break;
            };
            let stream = WireStream::new(VirtioPortStream(afd));
            let _ = handle_connection(stream, Arc::clone(&state)).await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
}

#[cfg(target_os = "linux")]
fn find_cask_virtio_port() -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/virtio-ports").ok()?;
    for entry in entries.flatten() {
        let name_path = entry.path().join("name");
        if let Ok(name) = std::fs::read_to_string(&name_path) {
            if name.trim() == "org.cask.control" {
                let dev_name = entry.file_name();
                let dev = format!("/dev/{}", dev_name.to_string_lossy());
                if std::path::Path::new(&dev).exists() {
                    return Some(dev);
                }
            }
        }
    }
    None
}
