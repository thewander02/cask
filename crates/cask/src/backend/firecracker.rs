use crate::backend::{uds_http_request, BoxBackend, LaunchContext, StartedBox};
use crate::error::{CaskError, Result};
use crate::network::{NetworkFabric, TapDeviceSpec};
use crate::protocol::transport::{WireClient, DEFAULT_VSOCK_PORT};
use crate::protocol::wire::{ExecPayload, ExecResultPayload, Frame, OpCode};
use crate::spec::{BackendKind, BoxId, ImageSource};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

#[derive(Debug)]
struct FcInstance {
    api_socket: PathBuf,
    vsock_socket: PathBuf,
    tap: Option<TapDeviceSpec>,
    child: Mutex<Child>,
}

/// Native Rust Firecracker microVM driver for ultra-dense multi-tenant workloads and sub-5ms snapshot resume.
#[derive(Debug)]
pub struct FirecrackerBackend {
    binary: Option<PathBuf>,
    default_kernel: Option<PathBuf>,
    next_cid: AtomicU32,
    instances: DashMap<BoxId, FcInstance>,
}

impl FirecrackerBackend {
    pub fn new(binary: Option<PathBuf>, default_kernel: Option<PathBuf>) -> Self {
        Self {
            binary,
            default_kernel,
            next_cid: AtomicU32::new(500),
            instances: DashMap::new(),
        }
    }

    /// Returns the live vsock UDS path and TAP spec for a running Firecracker VM.
    pub fn instance_endpoints(&self, id: &BoxId) -> Option<(PathBuf, Option<TapDeviceSpec>)> {
        self.instances
            .get(id)
            .map(|inst| (inst.vsock_socket.clone(), inst.tap.clone()))
    }

    /// Pauses and creates a Firecracker full/diff memory snapshot (`/snapshot/create`) for sub-5ms scale-to-zero resume.
    pub async fn create_snapshot(
        &self,
        id: &BoxId,
        snapshot_path: &Path,
        mem_file_path: &Path,
        diff: bool,
    ) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        if let Some(parent) = snapshot_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Firecracker requires pausing vCPUs before snapshot creation.
        let pause_body = serde_json::to_vec(&json!({ "state": "Paused" }))?;
        let _ = uds_http_request(
            "firecracker",
            &api_socket,
            "PATCH",
            "/vm",
            Some(&pause_body),
        )
        .await;

        let body = serde_json::to_vec(&json!({
            "snapshot_type": if diff { "Diff" } else { "Full" },
            "snapshot_path": snapshot_path,
            "mem_file_path": mem_file_path,
        }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/snapshot/create",
            Some(&body),
        )
        .await?;
        Ok(())
    }

    /// Restores a frozen Firecracker microVM via `/snapshot/load` (demand-paged file mmap + `resume_vm: true`),
    /// re-attaching TAP networking and reconnecting the `AF_VSOCK` guest control socket.
    #[allow(clippy::too_many_arguments)]
    pub async fn load_snapshot(
        &self,
        id: &BoxId,
        snapshot_path: &Path,
        mem_file_path: &Path,
        box_dir: &Path,
        tap: Option<TapDeviceSpec>,
        vsock_socket: PathBuf,
        enable_diff: bool,
    ) -> Result<StartedBox> {
        let start = Instant::now();
        let bin = self
            .binary
            .as_ref()
            .ok_or_else(|| CaskError::BackendUnavailable {
                backend: "firecracker".to_owned(),
                reason: "firecracker binary not found in PATH".to_owned(),
            })?;
        if !Path::new("/dev/kvm").exists() {
            return Err(CaskError::BackendUnavailable {
                backend: "firecracker".to_owned(),
                reason: "/dev/kvm not present on this host".to_owned(),
            });
        }

        if let Some(ref tap_spec) = tap {
            let _ = NetworkFabric::create_tap(tap_spec);
        }

        let api_socket = box_dir.join("fc-api.sock");
        let _ = std::fs::remove_file(&api_socket);
        let _ = std::fs::remove_file(&vsock_socket);

        let child = Command::new(bin)
            .arg("--api-sock")
            .arg(&api_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !api_socket.exists() {
            if Instant::now() >= deadline {
                return Err(CaskError::Timeout(Duration::from_secs(2)));
            }
            tokio::time::sleep(Duration::from_micros(500)).await;
        }

        let body = serde_json::to_vec(&json!({
            "snapshot_path": snapshot_path,
            "mem_backend": {
                "backend_path": mem_file_path,
                "backend_type": "File",
            },
            "enable_diff_snapshots": enable_diff,
            "resume_vm": true,
        }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/snapshot/load",
            Some(&body),
        )
        .await?;

        // Best-effort vsock reconnect verification (sub-ms Ping/Pong once guest resumes).
        let vsock_deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < vsock_deadline {
            if let Ok(mut stream) =
                WireClient::connect_vsock_mux(&vsock_socket, DEFAULT_VSOCK_PORT).await
            {
                let ping = Frame::new(OpCode::Ping, 1, Bytes::from_static(b"wake"));
                if stream.send_frame(&ping).await.is_ok() && stream.recv_frame().await.is_ok() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        self.instances.insert(
            id.clone(),
            FcInstance {
                api_socket,
                vsock_socket,
                tap,
                child: Mutex::new(child),
            },
        );

        Ok(StartedBox {
            backend: BackendKind::Firecracker,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[async_trait]
impl BoxBackend for FirecrackerBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Firecracker
    }

    fn is_available(&self) -> bool {
        cfg!(target_os = "linux")
            && Path::new("/dev/kvm").exists()
            && self.binary.as_ref().is_some_and(|p| p.is_file())
    }

    async fn start(&self, ctx: LaunchContext) -> Result<StartedBox> {
        let start = Instant::now();
        let bin = self
            .binary
            .as_ref()
            .ok_or_else(|| CaskError::BackendUnavailable {
                backend: "firecracker".to_owned(),
                reason: "firecracker binary not found in PATH".to_owned(),
            })?;
        if !Path::new("/dev/kvm").exists() {
            return Err(CaskError::BackendUnavailable {
                backend: "firecracker".to_owned(),
                reason: "/dev/kvm not present on this host".to_owned(),
            });
        }

        let (root_drive, kernel) = match &ctx.spec.image {
            ImageSource::DiskImage { path, kernel, .. } => (
                path.clone(),
                kernel.clone().or_else(|| self.default_kernel.clone()),
            ),
            _ => (ctx.rootfs_path.clone(), self.default_kernel.clone()),
        };
        let kernel = kernel.ok_or_else(|| {
            CaskError::InvalidSpec("Firecracker requires a Linux kernel image".to_owned())
        })?;

        let api_socket = ctx.box_dir.join("fc-api.sock");
        let vsock_socket = ctx.box_dir.join("fc-vsock.sock");
        let _ = std::fs::remove_file(&api_socket);
        let _ = std::fs::remove_file(&vsock_socket);

        let child = Command::new(bin)
            .arg("--api-sock")
            .arg(&api_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !api_socket.exists() {
            if Instant::now() >= deadline {
                return Err(CaskError::Timeout(Duration::from_secs(2)));
            }
            tokio::time::sleep(Duration::from_micros(500)).await;
        }

        // 1. Machine config (track_dirty_pages enabled for incremental snapshots)
        let machine = serde_json::to_vec(&json!({
            "vcpu_count": ctx.spec.resources.vcpus,
            "mem_size_mib": ctx.spec.resources.memory_mb,
            "track_dirty_pages": ctx.spec.modules.snapshot_wake,
        }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/machine-config",
            Some(&machine),
        )
        .await?;

        // 2. Boot source (includes automatic guest `cask.net=` configuration when TAP attached)
        let mut boot_args =
            String::from("console=ttyS0 reboot=k panic=1 pci=off init=/sbin/cask-init quiet");
        if let Some(tap) = &ctx.tap {
            boot_args.push(' ');
            boot_args.push_str(&tap.kernel_cmdline_arg());
        }
        let boot = serde_json::to_vec(&json!({
            "kernel_image_path": kernel,
            "boot_args": boot_args,
        }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/boot-source",
            Some(&boot),
        )
        .await?;

        // 3. Root drive
        let drive = serde_json::to_vec(&json!({
            "drive_id": "rootfs",
            "path_on_host": root_drive,
            "is_root_device": true,
            "is_read_only": false,
        }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/drives/rootfs",
            Some(&drive),
        )
        .await?;

        // 4. TAP network interface
        if let Some(tap) = &ctx.tap {
            let net = serde_json::to_vec(&json!({
                "iface_id": "eth0",
                "guest_mac": tap.mac_address,
                "host_dev_name": tap.tap_name,
            }))?;
            uds_http_request(
                "firecracker",
                &api_socket,
                "PUT",
                "/network-interfaces/eth0",
                Some(&net),
            )
            .await?;
        }

        // 5. Vsock control channel
        if ctx.spec.modules.vsock_control {
            let cid = self.next_cid.fetch_add(1, Ordering::Relaxed);
            let vsock = serde_json::to_vec(&json!({
                "guest_cid": cid,
                "uds_path": vsock_socket,
            }))?;
            uds_http_request("firecracker", &api_socket, "PUT", "/vsock", Some(&vsock)).await?;
        }

        // 6. Boot instance
        let start_action = serde_json::to_vec(&json!({ "action_type": "InstanceStart" }))?;
        uds_http_request(
            "firecracker",
            &api_socket,
            "PUT",
            "/actions",
            Some(&start_action),
        )
        .await?;

        self.instances.insert(
            ctx.spec.id.clone(),
            FcInstance {
                api_socket,
                vsock_socket,
                tap: ctx.tap,
                child: Mutex::new(child),
            },
        );

        Ok(StartedBox {
            backend: BackendKind::Firecracker,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }

    async fn exec(
        &self,
        id: &BoxId,
        req: crate::spec::ExecRequest,
    ) -> Result<crate::spec::ExecResult> {
        let vsock_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .vsock_socket
            .clone();
        let mut stream = WireClient::connect_vsock_mux(&vsock_socket, DEFAULT_VSOCK_PORT).await?;
        let payload = ExecPayload {
            command: req.command,
            workdir: req.workdir.map(|p| p.to_string_lossy().into_owned()),
            env: req.env,
        };
        stream
            .send_frame(&Frame::new(OpCode::Exec, 1, payload.encode_binary()))
            .await?;
        let resp = stream
            .recv_frame()
            .await?
            .ok_or_else(|| CaskError::Protocol("firecracker guest closed vsock".to_owned()))?;
        let res = ExecResultPayload::decode_binary(&resp.payload)?;
        Ok(crate::spec::ExecResult {
            exit_code: res.exit_code,
            stdout: res.stdout,
            stderr: res.stderr,
            duration_us: res.duration_us,
        })
    }

    async fn inject_secrets(&self, id: &BoxId, secrets: BTreeMap<String, String>) -> Result<()> {
        let vsock_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .vsock_socket
            .clone();
        let mut stream = WireClient::connect_vsock_mux(&vsock_socket, DEFAULT_VSOCK_PORT).await?;
        stream
            .send_frame(&Frame::json(OpCode::InjectSecrets, 1, &secrets)?)
            .await?;
        let _ = stream.recv_frame().await?;
        Ok(())
    }

    async fn pause(&self, id: &BoxId) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        let body = serde_json::to_vec(&json!({ "state": "Paused" }))?;
        uds_http_request("firecracker", &api_socket, "PATCH", "/vm", Some(&body)).await?;
        Ok(())
    }

    async fn resume(&self, id: &BoxId) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        let body = serde_json::to_vec(&json!({ "state": "Resumed" }))?;
        uds_http_request("firecracker", &api_socket, "PATCH", "/vm", Some(&body)).await?;
        Ok(())
    }

    async fn resize_memory(&self, _id: &BoxId, _memory_mb: u64) -> Result<()> {
        Err(CaskError::BackendUnavailable {
            backend: "firecracker".to_owned(),
            reason: "use CloudHypervisor backend for virtio-mem live RAM resize".to_owned(),
        })
    }

    async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let Some(inst) = self.instances.get(id) else {
            return Ok(None);
        };
        let mut child = inst.child.lock().await;
        let _ = child.kill().await;
        let status = child.wait().await.ok();
        Ok(status.and_then(|s| s.code()))
    }

    async fn destroy(&self, id: &BoxId) -> Result<()> {
        let _ = self.stop(id).await;
        if let Some((_, inst)) = self.instances.remove(id) {
            let _ = std::fs::remove_file(&inst.api_socket);
            let _ = std::fs::remove_file(&inst.vsock_socket);
        }
        Ok(())
    }
}
