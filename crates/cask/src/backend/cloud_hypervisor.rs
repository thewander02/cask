use crate::backend::virtiofs::{spawn_virtiofs_sidecars, stop_virtiofs_sidecars, VirtioFsMount};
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
struct VmInstance {
    api_socket: PathBuf,
    vsock_socket: PathBuf,
    tap: Option<TapDeviceSpec>,
    virtiofs_mounts: Vec<VirtioFsMount>,
    child: Mutex<Child>,
}

/// Native Rust Cloud Hypervisor VMM driver supporting both ultra-fast microVMs (`Web`/`Database`)
/// and full Linux VMs (`FullVm`) over KVM with `virtio-blk`, `virtio-fs`, `virtio-vsock`, and `virtio-mem`.
#[derive(Debug)]
pub struct CloudHypervisorBackend {
    binary: Option<PathBuf>,
    default_kernel: Option<PathBuf>,
    next_cid: AtomicU32,
    instances: DashMap<BoxId, VmInstance>,
}

impl CloudHypervisorBackend {
    pub fn new(binary: Option<PathBuf>, default_kernel: Option<PathBuf>) -> Self {
        Self {
            binary,
            default_kernel,
            next_cid: AtomicU32::new(100),
            instances: DashMap::new(),
        }
    }

    /// Generates the exact Cloud Hypervisor `/api/v1/vm.create` JSON payload for any Cask `BoxSpec`.
    pub fn build_vm_config(
        &self,
        ctx: &LaunchContext,
        vsock_socket: &Path,
        cid: u32,
    ) -> Result<serde_json::Value> {
        self.build_vm_config_with_fs(ctx, vsock_socket, cid, &[])
    }

    /// Generates `/api/v1/vm.create` JSON including live `virtiofsd` sidecar mounts.
    pub fn build_vm_config_with_fs(
        &self,
        ctx: &LaunchContext,
        vsock_socket: &Path,
        cid: u32,
        fs_mounts: &[VirtioFsMount],
    ) -> Result<serde_json::Value> {
        let spec = &ctx.spec;
        let (disk_path, kernel_path, initrd_path) = match &spec.image {
            ImageSource::DiskImage {
                path,
                kernel,
                initrd,
            } => (
                Some(path.clone()),
                kernel.clone().or_else(|| self.default_kernel.clone()),
                initrd.clone(),
            ),
            _ => (
                Some(ctx.rootfs_path.clone()),
                self.default_kernel.clone(),
                None,
            ),
        };

        let kernel = kernel_path.ok_or_else(|| {
            CaskError::InvalidSpec(
                "Cloud Hypervisor requires a kernel image (set ImageSource::DiskImage.kernel or default_kernel)"
                    .to_owned(),
            )
        })?;

        let mut cmdline = if spec.modules.full_systemd_init {
            String::from("console=hvc0 root=/dev/vda rw quiet")
        } else if spec.modules.direct_io_tuning {
            String::from(
                "console=hvc0 root=/dev/vda rw init=/sbin/cask-init quiet reboot=k panic=1 elevator=none",
            )
        } else {
            String::from(
                "console=hvc0 root=/dev/vda rw init=/sbin/cask-init quiet reboot=k panic=1",
            )
        };

        if let Some(tap) = &ctx.tap {
            cmdline.push(' ');
            cmdline.push_str(&tap.kernel_cmdline_arg());
        }
        for mount in fs_mounts {
            cmdline.push(' ');
            cmdline.push_str(&mount.kernel_cmdline_arg());
        }

        let mut disks = Vec::new();
        if let Some(root_disk) = disk_path {
            disks.push(json!({
                "path": root_disk,
                "direct": spec.modules.direct_io_tuning,
                "num_queues": spec.resources.vcpus.min(4),
            }));
        }
        for vol in &spec.volumes {
            if vol.direct_block {
                disks.push(json!({
                    "path": vol.host_path,
                    "readonly": vol.read_only,
                    "direct": spec.modules.direct_io_tuning,
                }));
            }
        }

        let mut net = Vec::new();
        if let Some(tap) = &ctx.tap {
            net.push(json!({
                "tap": tap.tap_name,
                "mac": tap.mac_address,
                "num_queues": 2,
            }));
        }

        let has_virtio_fs = spec.modules.virtio_fs && !fs_mounts.is_empty();
        let hotplug_mb = spec
            .resources
            .max_memory_mb
            .saturating_sub(spec.resources.memory_mb);
        let memory = if spec.modules.live_memory_resize && hotplug_mb > 0 {
            json!({
                "size": spec.resources.memory_mb * 1024 * 1024,
                "hotplug_method": "VirtioMem",
                "hotplug_size": hotplug_mb * 1024 * 1024,
                "shared": spec.modules.virtio_fs || has_virtio_fs,
            })
        } else {
            json!({
                "size": spec.resources.memory_mb * 1024 * 1024,
                "shared": spec.modules.virtio_fs || has_virtio_fs,
            })
        };

        let mut payload = json!({
            "kernel": kernel,
            "cmdline": cmdline,
        });
        if let Some(initrd) = initrd_path {
            payload["initramfs"] = json!(initrd);
        }

        let mut cfg = json!({
            "cpus": {
                "boot_vcpus": spec.resources.vcpus,
                "max_vcpus": spec.resources.vcpus.max(4),
            },
            "memory": memory,
            "payload": payload,
            "disks": disks,
            "net": net,
            "rng": { "src": "/dev/urandom" },
            "serial": { "mode": if spec.modules.console { "Socket" } else { "Off" } },
            "console": { "mode": "Off" },
        });

        if has_virtio_fs {
            let fs_json: Vec<serde_json::Value> = fs_mounts
                .iter()
                .map(|m| {
                    json!({
                        "tag": m.tag,
                        "socket": m.socket_path,
                        "num_queues": 1,
                        "queue_size": 512,
                    })
                })
                .collect();
            cfg["fs"] = json!(fs_json);
        }

        if spec.modules.console {
            cfg["serial"] = json!({
                "mode": "Socket",
                "socket": ctx.box_dir.join("serial.sock"),
            });
        }

        if spec.modules.vsock_control {
            cfg["vsock"] = json!({
                "cid": cid,
                "socket": vsock_socket,
            });
        }

        Ok(cfg)
    }

    /// Returns the live TAP and vsock metadata for a running VM (used by `WakeController`).
    pub fn instance_endpoints(&self, id: &BoxId) -> Option<(PathBuf, Option<TapDeviceSpec>)> {
        self.instances
            .get(id)
            .map(|inst| (inst.vsock_socket.clone(), inst.tap.clone()))
    }

    /// Pauses and triggers Cloud Hypervisor native VM snapshot (`/api/v1/vm.snapshot`) into `dest_dir`.
    pub async fn snapshot_vm(&self, id: &BoxId, dest_dir: &Path) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        std::fs::create_dir_all(dest_dir)?;
        // Cloud Hypervisor requires the VM to be paused before taking a snapshot.
        let _ = uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.pause",
            None,
        )
        .await;
        let body = serde_json::to_vec(&json!({
            "destination_url": format!("file://{}", dest_dir.display())
        }))?;
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.snapshot",
            Some(&body),
        )
        .await?;
        Ok(())
    }

    /// Restores a frozen Cloud Hypervisor VM from `snap_dir` via `/api/v1/vm.restore` + `/api/v1/vm.resume`,
    /// re-attaching its TAP interface and reconnecting the `AF_VSOCK` guest control channel.
    pub async fn restore_vm(
        &self,
        id: &BoxId,
        snap_dir: &Path,
        box_dir: &Path,
        tap: Option<TapDeviceSpec>,
        vsock_socket: PathBuf,
    ) -> Result<StartedBox> {
        let start = Instant::now();
        let bin = self
            .binary
            .as_ref()
            .ok_or_else(|| CaskError::BackendUnavailable {
                backend: "cloud-hypervisor".to_owned(),
                reason: "cloud-hypervisor binary not found in PATH".to_owned(),
            })?;
        if !Path::new("/dev/kvm").exists() {
            return Err(CaskError::BackendUnavailable {
                backend: "cloud-hypervisor".to_owned(),
                reason: "/dev/kvm not present on this host".to_owned(),
            });
        }

        if let Some(ref tap_spec) = tap {
            let _ = NetworkFabric::create_tap(tap_spec);
        }

        let api_socket = box_dir.join("ch-api.sock");
        let _ = std::fs::remove_file(&api_socket);
        let _ = std::fs::remove_file(&vsock_socket);

        let child = Command::new(bin)
            .arg("--api-socket")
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

        let restore_body = serde_json::to_vec(&json!({
            "source_url": format!("file://{}", snap_dir.display()),
            "prefault": false,
        }))?;
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.restore",
            Some(&restore_body),
        )
        .await?;
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.resume",
            None,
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
            VmInstance {
                api_socket,
                vsock_socket,
                tap,
                virtiofs_mounts: Vec::new(),
                child: Mutex::new(child),
            },
        );

        Ok(StartedBox {
            backend: BackendKind::CloudHypervisor,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[async_trait]
impl BoxBackend for CloudHypervisorBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::CloudHypervisor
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
                backend: "cloud-hypervisor".to_owned(),
                reason: "cloud-hypervisor binary not found in PATH".to_owned(),
            })?;
        if !Path::new("/dev/kvm").exists() {
            return Err(CaskError::BackendUnavailable {
                backend: "cloud-hypervisor".to_owned(),
                reason: "/dev/kvm not present on this host".to_owned(),
            });
        }

        let api_socket = ctx.box_dir.join("ch-api.sock");
        let vsock_socket = ctx.box_dir.join("vsock.sock");
        let _ = std::fs::remove_file(&api_socket);
        let _ = std::fs::remove_file(&vsock_socket);

        let virtiofs_mounts = if ctx.spec.modules.virtio_fs {
            spawn_virtiofs_sidecars(&ctx.box_dir, &ctx.spec.volumes).await?
        } else {
            Vec::new()
        };

        let cid = self.next_cid.fetch_add(1, Ordering::Relaxed);
        let vm_config =
            match self.build_vm_config_with_fs(&ctx, &vsock_socket, cid, &virtiofs_mounts) {
                Ok(c) => c,
                Err(e) => {
                    stop_virtiofs_sidecars(&virtiofs_mounts).await;
                    return Err(e);
                }
            };

        let child = match Command::new(bin)
            .arg("--api-socket")
            .arg(&api_socket)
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

        let deadline = Instant::now() + Duration::from_secs(2);
        while !api_socket.exists() {
            if Instant::now() >= deadline {
                stop_virtiofs_sidecars(&virtiofs_mounts).await;
                return Err(CaskError::Timeout(Duration::from_secs(2)));
            }
            tokio::time::sleep(Duration::from_micros(500)).await;
        }

        let create_body = serde_json::to_vec(&vm_config)?;
        if let Err(e) = uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.create",
            Some(&create_body),
        )
        .await
        {
            stop_virtiofs_sidecars(&virtiofs_mounts).await;
            return Err(e);
        }
        if let Err(e) = uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.boot",
            None,
        )
        .await
        {
            stop_virtiofs_sidecars(&virtiofs_mounts).await;
            return Err(e);
        }

        self.instances.insert(
            ctx.spec.id.clone(),
            VmInstance {
                api_socket,
                vsock_socket,
                tap: ctx.tap,
                virtiofs_mounts,
                child: Mutex::new(child),
            },
        );

        Ok(StartedBox {
            backend: BackendKind::CloudHypervisor,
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
        let frame = Frame::new(OpCode::Exec, 1, payload.encode_binary());
        stream.send_frame(&frame).await?;

        let resp = stream
            .recv_frame()
            .await?
            .ok_or_else(|| CaskError::Protocol("guest closed vsock during exec".to_owned()))?;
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
        let frame = Frame::json(OpCode::InjectSecrets, 1, &secrets)?;
        stream.send_frame(&frame).await?;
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
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.pause",
            None,
        )
        .await?;
        Ok(())
    }

    async fn resume(&self, id: &BoxId) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.resume",
            None,
        )
        .await?;
        Ok(())
    }

    async fn resize_memory(&self, id: &BoxId, memory_mb: u64) -> Result<()> {
        let api_socket = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .api_socket
            .clone();
        let body = serde_json::to_vec(&json!({
            "desired_ram": memory_mb * 1024 * 1024
        }))?;
        uds_http_request(
            "cloud-hypervisor",
            &api_socket,
            "PUT",
            "/api/v1/vm.resize",
            Some(&body),
        )
        .await?;
        Ok(())
    }

    async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let Some(inst) = self.instances.get(id) else {
            return Ok(None);
        };
        let _ = uds_http_request(
            "cloud-hypervisor",
            &inst.api_socket,
            "PUT",
            "/api/v1/vm.shutdown",
            None,
        )
        .await;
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
            let _ = std::fs::remove_file(&inst.api_socket);
            let _ = std::fs::remove_file(&inst.vsock_socket);
        }
        Ok(())
    }
}
