use crate::backend::virtiofs::{spawn_virtiofs_sidecars, stop_virtiofs_sidecars, VirtioFsMount};
use crate::backend::{BoxBackend, LaunchContext, StartedBox};
use crate::error::{CaskError, Result};
use crate::protocol::transport::{WireClient, WireStream};
use crate::protocol::wire::{ExecPayload, ExecResultPayload, Frame, OpCode};
use crate::spec::{BackendKind, BoxId, ExecRequest, ExecResult, ImageSource};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

#[derive(Debug)]
struct QemuInstance {
    qmp_socket: PathBuf,
    control_socket: Option<PathBuf>,
    control_stream: Mutex<Option<WireStream<UnixStream>>>,
    next_stream_id: AtomicU32,
    virtiofs_mounts: Vec<VirtioFsMount>,
    child: Mutex<Child>,
}

/// Full-featured QEMU/KVM (with automatic TCG fallback) backend for `Profile::FullVm`,
/// `Profile::Web`, and `Profile::Database` guests supporting `virtio-blk`, `virtio-fs`,
/// `virtio-serial` binary `cask-init` control, TAP networking, and live QMP control.
#[derive(Debug)]
pub struct QemuKvmBackend {
    binary: Option<PathBuf>,
    default_kernel: Option<PathBuf>,
    instances: DashMap<BoxId, Arc<QemuInstance>>,
}

impl QemuKvmBackend {
    pub fn new(binary: Option<PathBuf>) -> Self {
        Self::with_kernel(binary, None)
    }

    pub fn with_kernel(binary: Option<PathBuf>, default_kernel: Option<PathBuf>) -> Self {
        Self {
            binary,
            default_kernel,
            instances: DashMap::new(),
        }
    }

    /// Constructs the deterministic QEMU command-line argument vector for a Cask `BoxSpec`.
    pub fn build_qemu_args(&self, ctx: &LaunchContext, qmp_socket: &Path) -> Vec<String> {
        self.build_qemu_args_with_mounts(ctx, qmp_socket, None, &[])
    }

    /// Constructs QEMU arguments including optional `virtio-serial` control socket and `virtiofsd` mounts.
    pub fn build_qemu_args_with_mounts(
        &self,
        ctx: &LaunchContext,
        qmp_socket: &Path,
        control_socket: Option<&Path>,
        fs_mounts: &[VirtioFsMount],
    ) -> Vec<String> {
        let spec = &ctx.spec;
        let machine = if cfg!(target_arch = "aarch64") {
            "virt,accel=kvm:tcg"
        } else {
            "q35,accel=kvm:tcg"
        };

        let mut args = vec![
            "-name".to_owned(),
            spec.id.as_str().to_owned(),
            "-machine".to_owned(),
            machine.to_owned(),
            "-smp".to_owned(),
            spec.resources.vcpus.to_string(),
            "-m".to_owned(),
            format!("{}M", spec.resources.memory_mb),
            "-nographic".to_owned(),
            "-nodefaults".to_owned(),
            "-no-reboot".to_owned(),
            "-qmp".to_owned(),
            format!("unix:{},server,nowait", qmp_socket.display()),
        ];

        if !fs_mounts.is_empty() {
            args.push("-object".to_owned());
            args.push(format!(
                "memory-backend-memfd,id=mem,size={}M,share=on",
                spec.resources.memory_mb
            ));
            args.push("-numa".to_owned());
            args.push("node,memdev=mem".to_owned());
        }

        let (root_disk, kernel_path, initrd_path) = match &spec.image {
            ImageSource::DiskImage {
                path,
                kernel,
                initrd,
            } => (
                path.clone(),
                kernel.clone().or_else(|| self.default_kernel.clone()),
                initrd.clone(),
            ),
            _ => (ctx.rootfs_path.clone(), self.default_kernel.clone(), None),
        };

        if let Some(k) = &kernel_path {
            args.push("-kernel".to_owned());
            args.push(k.to_string_lossy().into_owned());

            let mut cmdline = if spec.modules.full_systemd_init {
                String::from("console=ttyS0 root=/dev/vda rw quiet")
            } else if spec.modules.direct_io_tuning {
                String::from(
                    "console=ttyS0 root=/dev/vda rw init=/sbin/cask-init quiet reboot=k panic=1 elevator=none",
                )
            } else {
                String::from(
                    "console=ttyS0 root=/dev/vda rw init=/sbin/cask-init quiet reboot=k panic=1",
                )
            };
            if let Some(tap) = &ctx.tap {
                cmdline.push(' ');
                cmdline.push_str(&tap.kernel_cmdline_arg());
            }
            for m in fs_mounts {
                cmdline.push(' ');
                cmdline.push_str(&m.kernel_cmdline_arg());
            }
            args.push("-append".to_owned());
            args.push(cmdline);
        }
        if let Some(i) = &initrd_path {
            args.push("-initrd".to_owned());
            args.push(i.to_string_lossy().into_owned());
        }

        let cache = if spec.modules.direct_io_tuning {
            "none"
        } else {
            "writeback"
        };
        args.push("-drive".to_owned());
        args.push(format!(
            "id=root0,file={},if=virtio,format=raw,cache={cache}",
            root_disk.display()
        ));

        for (i, vol) in spec.volumes.iter().enumerate() {
            if vol.direct_block {
                let ro = if vol.read_only { "on" } else { "off" };
                args.push("-drive".to_owned());
                args.push(format!(
                    "id=vol{i},file={},if=virtio,format=raw,readonly={ro},cache={cache}",
                    vol.host_path.display()
                ));
            }
        }

        for (i, m) in fs_mounts.iter().enumerate() {
            args.push("-chardev".to_owned());
            args.push(format!("socket,id=vfs{i},path={}", m.socket_path.display()));
            args.push("-device".to_owned());
            args.push(format!("vhost-user-fs-pci,chardev=vfs{i},tag={}", m.tag));
        }

        if let Some(tap) = &ctx.tap {
            let tap_exists = Path::new(&format!("/sys/class/net/{}", tap.tap_name)).exists();
            if tap_exists {
                args.push("-netdev".to_owned());
                args.push(format!(
                    "tap,id=net0,ifname={},script=no,downscript=no",
                    tap.tap_name
                ));
            } else {
                args.push("-netdev".to_owned());
                args.push("user,id=net0".to_owned());
            }
            args.push("-device".to_owned());
            args.push(format!(
                "virtio-net-pci,netdev=net0,mac={}",
                tap.mac_address
            ));
        }

        if let Some(ctl_sock) = control_socket {
            args.push("-chardev".to_owned());
            args.push(format!(
                "socket,id=caskctl,path={},server=on,wait=off",
                ctl_sock.display()
            ));
            args.push("-device".to_owned());
            args.push("virtio-serial-pci".to_owned());
            args.push("-device".to_owned());
            args.push("virtserialport,chardev=caskctl,name=org.cask.control".to_owned());
        }

        if spec.modules.console {
            let serial_sock = ctx.box_dir.join("serial.sock");
            args.push("-chardev".to_owned());
            args.push(format!(
                "socket,id=char0,path={},server=on,wait=off",
                serial_sock.display()
            ));
            args.push("-serial".to_owned());
            args.push("chardev:char0".to_owned());
        }

        args
    }

    /// Waits for `cask-init` inside the booted QEMU Linux guest to respond to a binary `Ping` frame.
    pub async fn wait_for_guest_ready(&self, id: &BoxId, timeout: Duration) -> Result<u64> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        let ctl_path = inst
            .control_socket
            .as_ref()
            .ok_or_else(|| {
                CaskError::Protocol("QEMU instance has no virtio-serial control socket".to_owned())
            })?
            .clone();

        let start = Instant::now();
        let deadline = start + timeout;
        let mut guard = inst.control_stream.lock().await;

        loop {
            if Instant::now() >= deadline {
                return Err(CaskError::Timeout(timeout));
            }
            if guard.is_none() {
                if let Ok(s) = WireClient::connect_uds(&ctl_path).await {
                    *guard = Some(s);
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            }
            if let Some(stream) = guard.as_mut() {
                let ping = Frame::new(OpCode::Ping, 1, Bytes::from_static(b"ready"));
                if stream.send_frame(&ping).await.is_ok() {
                    if let Ok(Ok(Some(resp))) =
                        tokio::time::timeout(Duration::from_millis(200), stream.recv_frame()).await
                    {
                        if resp.op == OpCode::Pong {
                            return Ok(start.elapsed().as_micros() as u64);
                        }
                    }
                } else {
                    *guard = None;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    /// Freezes the guest filesystem (`FIFREEZE` ioctl + `sync()`) via the virtio-serial control channel
    /// so external storage snapshots (ZFS/Btrfs/qcow2) capture crash-consistent state.
    pub async fn fsfreeze(&self, id: &BoxId, mount_path: &str) -> Result<String> {
        self.send_guest_fs_op(id, OpCode::FsFreeze, mount_path)
            .await
    }

    /// Thaws a previously frozen guest filesystem (`FITHAW` ioctl) via virtio-serial.
    pub async fn fsthaw(&self, id: &BoxId, mount_path: &str) -> Result<String> {
        self.send_guest_fs_op(id, OpCode::FsThaw, mount_path).await
    }

    async fn send_guest_fs_op(&self, id: &BoxId, op: OpCode, mount_path: &str) -> Result<String> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        let ctl_path = inst.control_socket.as_ref().ok_or_else(|| {
            CaskError::Protocol("QEMU instance has no virtio-serial control socket".to_owned())
        })?;
        let mut guard = inst.control_stream.lock().await;
        if guard.is_none() {
            *guard = Some(WireClient::connect_uds(ctl_path).await?);
        }
        let stream = guard.as_mut().unwrap();
        let sid = inst.next_stream_id.fetch_add(1, Ordering::Relaxed);
        if let Err(err) = stream
            .send_frame(&Frame::new(
                op,
                sid,
                Bytes::copy_from_slice(mount_path.as_bytes()),
            ))
            .await
        {
            *guard = None;
            return Err(err);
        }
        loop {
            let resp = match stream.recv_frame().await {
                Ok(Some(resp)) => resp,
                Ok(None) => {
                    *guard = None;
                    return Err(CaskError::Protocol(
                        "QEMU guest closed virtio-serial control channel".to_owned(),
                    ));
                }
                Err(err) => {
                    *guard = None;
                    return Err(err);
                }
            };
            match resp.op {
                OpCode::Ready if resp.stream_id == sid => {
                    return Ok(String::from_utf8_lossy(&resp.payload).into_owned());
                }
                OpCode::Error if resp.stream_id == sid => {
                    return Err(CaskError::Process(
                        String::from_utf8_lossy(&resp.payload).into_owned(),
                    ));
                }
                _ => {}
            }
        }
    }

    /// Live-resizes a QEMU block device (`root0`, `vol0`, ...) via QMP `block_resize`.
    pub async fn block_resize(&self, id: &BoxId, device: &str, size_bytes: u64) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        Self::qmp_command_with_args(
            &inst.qmp_socket,
            "block_resize",
            json!({ "device": device, "size": size_bytes }),
        )
        .await
    }

    async fn qmp_command(qmp_socket: &Path, execute: &str) -> Result<()> {
        Self::qmp_command_with_args(qmp_socket, execute, serde_json::Value::Null).await
    }

    async fn qmp_command_with_args(
        qmp_socket: &Path,
        execute: &str,
        arguments: serde_json::Value,
    ) -> Result<()> {
        let stream = UnixStream::connect(qmp_socket).await?;
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        // Read QMP greeting
        let _ = reader.read_line(&mut line).await?;
        // Enter capabilities mode
        write_half
            .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
            .await?;
        line.clear();
        let _ = reader.read_line(&mut line).await?;
        // Execute command
        let payload = if arguments.is_null() {
            format!("{}\n", json!({ "execute": execute }))
        } else {
            format!(
                "{}\n",
                json!({ "execute": execute, "arguments": arguments })
            )
        };
        write_half.write_all(payload.as_bytes()).await?;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                if let Some(err) = val.get("error") {
                    return Err(CaskError::HypervisorApi {
                        vmm: "qemu-kvm",
                        endpoint: execute.to_owned(),
                        status: 500,
                        body: err.to_string(),
                    });
                }
                if val.get("return").is_some() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BoxBackend for QemuKvmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::QemuKvm
    }

    fn is_available(&self) -> bool {
        self.binary.as_ref().is_some_and(|p| p.is_file())
    }

    async fn start(&self, ctx: LaunchContext) -> Result<StartedBox> {
        let start = Instant::now();
        let bin = self
            .binary
            .as_ref()
            .ok_or_else(|| CaskError::BackendUnavailable {
                backend: "qemu-kvm".to_owned(),
                reason: "qemu-system binary not found in PATH".to_owned(),
            })?;
        let qmp_socket = ctx.box_dir.join("qmp.sock");
        let _ = std::fs::remove_file(&qmp_socket);

        let control_socket = if ctx.spec.modules.vsock_control {
            let sock = ctx.box_dir.join("control.sock");
            let _ = std::fs::remove_file(&sock);
            Some(sock)
        } else {
            None
        };

        let virtiofs_mounts = if ctx.spec.modules.virtio_fs {
            spawn_virtiofs_sidecars(&ctx.box_dir, &ctx.spec.volumes).await?
        } else {
            Vec::new()
        };

        let args = self.build_qemu_args_with_mounts(
            &ctx,
            &qmp_socket,
            control_socket.as_deref(),
            &virtiofs_mounts,
        );

        let mut child = match Command::new(bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                stop_virtiofs_sidecars(&virtiofs_mounts).await;
                return Err(e.into());
            }
        };
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(3);
        while !qmp_socket.exists() {
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                let _ = child.wait().await;
                stop_virtiofs_sidecars(&virtiofs_mounts).await;
                return Err(CaskError::Timeout(Duration::from_secs(3)));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        self.instances.insert(
            ctx.spec.id,
            Arc::new(QemuInstance {
                qmp_socket,
                control_socket,
                control_stream: Mutex::new(None),
                next_stream_id: AtomicU32::new(10),
                virtiofs_mounts,
                child: Mutex::new(child),
            }),
        );

        Ok(StartedBox {
            backend: BackendKind::QemuKvm,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }

    async fn exec(&self, id: &BoxId, req: ExecRequest) -> Result<ExecResult> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        let Some(ctl_path) = inst.control_socket.as_ref() else {
            return Err(CaskError::BackendUnavailable {
                backend: "qemu-kvm".to_owned(),
                reason: "enable ModuleSet.vsock_control for guest binary exec".to_owned(),
            });
        };

        let mut guard = inst.control_stream.lock().await;
        if guard.is_none() {
            *guard = Some(WireClient::connect_uds(ctl_path).await?);
        }
        let stream = guard.as_mut().unwrap();
        let sid = inst.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let payload = ExecPayload {
            command: req.command,
            workdir: req.workdir.map(|p| p.to_string_lossy().into_owned()),
            env: req.env,
        };
        if let Err(err) = stream
            .send_frame(&Frame::new(OpCode::Exec, sid, payload.encode_binary()))
            .await
        {
            *guard = None;
            return Err(err);
        }

        loop {
            let resp = match stream.recv_frame().await {
                Ok(Some(resp)) => resp,
                Ok(None) => {
                    *guard = None;
                    return Err(CaskError::Protocol(
                        "QEMU guest closed virtio-serial control channel".to_owned(),
                    ));
                }
                Err(err) => {
                    *guard = None;
                    return Err(err);
                }
            };
            match resp.op {
                OpCode::ExecResult if resp.stream_id == sid => {
                    let res = ExecResultPayload::decode_binary(&resp.payload)?;
                    return Ok(ExecResult {
                        exit_code: res.exit_code,
                        stdout: res.stdout,
                        stderr: res.stderr,
                        duration_us: res.duration_us,
                    });
                }
                OpCode::Error if resp.stream_id == sid => {
                    return Err(CaskError::Process(
                        String::from_utf8_lossy(&resp.payload).into_owned(),
                    ));
                }
                _ => {}
            }
        }
    }

    async fn inject_secrets(&self, id: &BoxId, secrets: BTreeMap<String, String>) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        let Some(ctl_path) = inst.control_socket.as_ref() else {
            return Ok(());
        };
        let mut guard = inst.control_stream.lock().await;
        if guard.is_none() {
            *guard = Some(WireClient::connect_uds(ctl_path).await?);
        }
        let stream = guard.as_mut().unwrap();
        let sid = inst.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let frame = Frame::json(OpCode::InjectSecrets, sid, &secrets)?;
        if let Err(err) = stream.send_frame(&frame).await {
            *guard = None;
            return Err(err);
        }
        loop {
            let resp = match stream.recv_frame().await {
                Ok(Some(resp)) => resp,
                Ok(None) => {
                    *guard = None;
                    return Err(CaskError::Protocol(
                        "QEMU guest closed virtio-serial control channel".to_owned(),
                    ));
                }
                Err(err) => {
                    *guard = None;
                    return Err(err);
                }
            };
            match resp.op {
                OpCode::Ready if resp.stream_id == sid => return Ok(()),
                OpCode::Error if resp.stream_id == sid => {
                    return Err(CaskError::Process(
                        String::from_utf8_lossy(&resp.payload).into_owned(),
                    ));
                }
                _ => {}
            }
        }
    }

    async fn pause(&self, id: &BoxId) -> Result<()> {
        let sock = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .qmp_socket
            .clone();
        Self::qmp_command(&sock, "stop").await
    }

    async fn resume(&self, id: &BoxId) -> Result<()> {
        let sock = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .qmp_socket
            .clone();
        Self::qmp_command(&sock, "cont").await
    }

    async fn resize_memory(&self, _id: &BoxId, _memory_mb: u64) -> Result<()> {
        Err(CaskError::BackendUnavailable {
            backend: "qemu-kvm".to_owned(),
            reason: "use CloudHypervisor for virtio-mem live RAM resize".to_owned(),
        })
    }

    async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let Some(inst) = self.instances.get(id).map(|r| r.clone()) else {
            return Ok(None);
        };
        let _ = Self::qmp_command(&inst.qmp_socket, "quit").await;
        let mut child = inst.child.lock().await;
        let _ = child.kill().await;
        let status = child.wait().await.ok();
        stop_virtiofs_sidecars(&inst.virtiofs_mounts).await;
        Ok(status.and_then(|s| s.code()))
    }

    async fn destroy(&self, id: &BoxId) -> Result<()> {
        let _ = self.stop(id).await;
        if let Some((_, inst)) = self.instances.remove(id) {
            stop_virtiofs_sidecars(&inst.virtiofs_mounts).await;
            let _ = std::fs::remove_file(&inst.qmp_socket);
            if let Some(ctl) = &inst.control_socket {
                let _ = std::fs::remove_file(ctl);
            }
        }
        Ok(())
    }
}
