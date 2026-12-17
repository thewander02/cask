use crate::backend::cloud_hypervisor::CloudHypervisorBackend;
use crate::backend::firecracker::FirecrackerBackend;
use crate::backend::linux_ns::LinuxNamespaceBackend;
use crate::backend::native::NativeSandboxBackend;
use crate::backend::qemu::QemuKvmBackend;
use crate::backend::{BoxBackend, LaunchContext};
use crate::capability::HostCapabilities;
use crate::error::{CaskError, Result};
use crate::network::{IpamManager, NetworkFabric, TapDeviceSpec, VethPairSpec};
use crate::pool::WarmPool;
use crate::protocol::LogStreamKind;
use crate::snapshot::{
    MappedSnapshot, SnapshotCompression, SnapshotEngine, SnapshotInfo, SnapshotMetadata,
};
use crate::spec::{
    now_ms, BackendKind, BoxId, BoxSpec, BoxState, BoxStatus, ExecRequest, ExecResult, ImageSource,
    Profile, RestartPolicy,
};
use crate::storage::cow::{clone_path, create_sparse_volume, CowCloneResult};
use crate::storage::oci::OciStore;
#[cfg(feature = "registry")]
use crate::storage::registry::{PullReport, PushReport, RegistryClient};
use crate::telemetry::{query_disk_logs, LogEntry, LogPage, LogQuery, LogRingBuffer};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Configuration for initializing a standalone `CaskRuntime` instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub data_dir: PathBuf,
    pub default_kernel: Option<PathBuf>,
    pub cask_init_bin: Option<PathBuf>,
    pub log_ring_entries: usize,
    pub log_ring_bytes: usize,
    /// When true, persists `status.json` & `spec.json` (async off the hot path unless `sync_persist` is set).
    pub persist_status: bool,
    /// When true, flushes `status.json` & `spec.json` synchronously (recommended for short-lived CLI commands).
    pub sync_persist: bool,
    /// When true, mirrors structured Box logs to an auto-rotating NDJSON file (`<box_dir>/logs.jsonl`)
    /// for cursor-paginated queries across restarts.
    #[serde(default)]
    pub persist_logs: bool,
}

impl RuntimeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            default_kernel: discover_default_kernel(),
            cask_init_bin: discover_cask_init(),
            log_ring_entries: 4096,
            log_ring_bytes: 2 * 1024 * 1024,
            persist_status: true,
            sync_persist: false,
            persist_logs: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedNetwork {
    tap: Option<TapDeviceSpec>,
    veth: Option<VethPairSpec>,
    nft_table: Option<String>,
    dnat_table: Option<String>,
}

#[derive(Debug)]
struct BoxRecord {
    spec: BoxSpec,
    status: BoxStatus,
    box_dir: PathBuf,
    tap: Option<TapDeviceSpec>,
    veth: Option<VethPairSpec>,
    nft_table: Option<String>,
    dnat_table: Option<String>,
    log_ring: Arc<LogRingBuffer>,
    restart_count: u32,
    oom_kills: u64,
    stopping: bool,
}

enum JanitorTask {
    Persist {
        box_id: BoxId,
        meta_path: PathBuf,
        spec_path: PathBuf,
        net_path: Option<PathBuf>,
        status: Box<BoxStatus>,
        spec: Box<BoxSpec>,
        network: Option<Box<PersistedNetwork>>,
    },
    RemoveDir {
        box_id: BoxId,
        dir: PathBuf,
    },
}

fn spawn_janitor_thread() -> std::sync::mpsc::Sender<JanitorTask> {
    let (tx, rx) = std::sync::mpsc::channel::<JanitorTask>();
    let _ = std::thread::Builder::new()
        .name("cask-janitor".to_owned())
        .spawn(move || {
            use std::collections::HashSet;
            let mut batch: Vec<JanitorTask> = Vec::with_capacity(64);
            let mut destroyed: HashSet<BoxId> = HashSet::new();
            while let Ok(first) = rx.recv() {
                batch.clear();
                destroyed.clear();
                batch.push(first);
                while let Ok(next) = rx.try_recv() {
                    batch.push(next);
                }
                for task in &batch {
                    if let JanitorTask::RemoveDir { box_id, .. } = task {
                        destroyed.insert(box_id.clone());
                    }
                }
                for task in batch.drain(..) {
                    match task {
                        JanitorTask::Persist {
                            box_id,
                            meta_path,
                            spec_path,
                            net_path,
                            status,
                            mut spec,
                            network,
                        } => {
                            if destroyed.contains(&box_id) {
                                continue;
                            }
                            spec.env.clear();
                            if let Ok(encoded) = serde_json::to_vec(&status) {
                                let _ = write_private_json(&meta_path, &encoded);
                            }
                            if let Ok(encoded_spec) = serde_json::to_vec(&spec) {
                                let _ = write_private_json(&spec_path, &encoded_spec);
                            }
                            if let (Some(np), Some(net)) = (net_path, network) {
                                if let Ok(encoded_net) = serde_json::to_vec(&net) {
                                    let _ = write_private_json(&np, &encoded_net);
                                }
                            }
                        }
                        JanitorTask::RemoveDir { dir, .. } => {
                            if dir.exists() {
                                let _ = fs::remove_dir_all(&dir);
                            }
                        }
                    }
                }
            }
        });
    tx
}

/// Core Cask runtime orchestrator — completely self-contained, zero external daemon dependencies.
///
/// Unifies websites (`Profile::Web`), databases (`Profile::Database`), full VMs (`Profile::FullVm`),
/// and ephemeral builders (`Profile::Builder`) behind one modular Rust library.
#[derive(Debug)]
pub struct CaskRuntime {
    config: RuntimeConfig,
    capabilities: HostCapabilities,
    oci: OciStore,
    snapshots: SnapshotEngine,
    ipam: IpamManager,
    warm_pool: WarmPool,
    cloud_hypervisor: Arc<CloudHypervisorBackend>,
    firecracker: Arc<FirecrackerBackend>,
    qemu_kvm: Arc<QemuKvmBackend>,
    linux_ns: Arc<LinuxNamespaceBackend>,
    native: Arc<NativeSandboxBackend>,
    boxes: DashMap<BoxId, BoxRecord>,
    janitor: std::sync::mpsc::Sender<JanitorTask>,
}

impl CaskRuntime {
    pub fn open(config: RuntimeConfig) -> Result<Self> {
        fs::create_dir_all(&config.data_dir)?;
        fs::create_dir_all(config.data_dir.join("boxes"))?;

        let capabilities = HostCapabilities::probe(&config.data_dir);
        let oci = OciStore::open(config.data_dir.join("oci"))?;
        let snapshots = SnapshotEngine::open(config.data_dir.join("snapshots"))?;
        let ipam = IpamManager::new();
        let warm_pool = WarmPool::open(config.data_dir.join("warm-pool"))?;

        let cloud_hypervisor = Arc::new(CloudHypervisorBackend::new(
            capabilities.cloud_hypervisor_path.clone(),
            config.default_kernel.clone(),
        ));
        let firecracker = Arc::new(FirecrackerBackend::new(
            capabilities.firecracker_path.clone(),
            config.default_kernel.clone(),
        ));
        let qemu_kvm = Arc::new(QemuKvmBackend::with_kernel(
            capabilities.qemu_path.clone(),
            config.default_kernel.clone(),
        ));
        let linux_ns = Arc::new(LinuxNamespaceBackend::new());
        let native = Arc::new(NativeSandboxBackend::new());

        let runtime = Self {
            config,
            capabilities,
            oci,
            snapshots,
            ipam,
            warm_pool,
            cloud_hypervisor,
            firecracker,
            qemu_kvm,
            linux_ns,
            native,
            boxes: DashMap::new(),
            janitor: spawn_janitor_thread(),
        };
        runtime.reconcile_persisted_boxes();
        Ok(runtime)
    }

    /// Reconciles persisted Boxes from disk after a CLI invocation or node restart.
    fn reconcile_persisted_boxes(&self) {
        let boxes_dir = self.config.data_dir.join("boxes");
        let Ok(entries) = fs::read_dir(&boxes_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let box_dir = entry.path();
            if !box_dir.is_dir() {
                continue;
            }
            let status_path = box_dir.join("status.json");
            let spec_path = box_dir.join("spec.json");
            let (Ok(status_raw), Ok(spec_raw)) = (fs::read(&status_path), fs::read(&spec_path))
            else {
                continue;
            };
            let (Ok(mut status), Ok(spec)) = (
                serde_json::from_slice::<BoxStatus>(&status_raw),
                serde_json::from_slice::<BoxSpec>(&spec_raw),
            ) else {
                continue;
            };
            if status.state == BoxState::Running {
                let alive = status.pid.is_some_and(is_pid_alive);
                if !alive {
                    status.state = BoxState::Stopped;
                }
            }
            if let Some(ip) = status.ip_address {
                let _ = self
                    .ipam
                    .reserve(&spec.network.network_id, &spec.network.cidr, ip);
            }
            let log_ring = if self.config.persist_logs || self.config.sync_persist {
                Arc::new(LogRingBuffer::with_disk_sink(
                    self.config.log_ring_entries,
                    self.config.log_ring_bytes,
                    box_dir.join("logs.jsonl"),
                ))
            } else {
                Arc::new(LogRingBuffer::new(
                    self.config.log_ring_entries,
                    self.config.log_ring_bytes,
                ))
            };
            let persisted_net = fs::read(box_dir.join("network.json"))
                .ok()
                .and_then(|raw| serde_json::from_slice::<PersistedNetwork>(&raw).ok())
                .unwrap_or_default();
            self.boxes.insert(
                spec.id.clone(),
                BoxRecord {
                    spec,
                    status,
                    box_dir,
                    tap: persisted_net.tap,
                    veth: persisted_net.veth,
                    nft_table: persisted_net.nft_table,
                    dnat_table: persisted_net.dnat_table,
                    log_ring,
                    restart_count: 0,
                    oom_kills: 0,
                    stopping: false,
                },
            );
        }
    }

    /// Pulls an OCI image directly from Docker Hub, GHCR, or any OCI Registry v2 endpoint.
    #[cfg(feature = "registry")]
    pub async fn pull_image(&self, image_ref: &str) -> Result<PullReport> {
        let client = RegistryClient::new()?;
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
        client.pull(&self.oci, image_ref, "linux", arch).await
    }

    /// Pushes a locally cached or built OCI image to a remote OCI Registry v2 endpoint.
    #[cfg(feature = "registry")]
    pub async fn push_image(&self, local_ref: &str, remote_ref: &str) -> Result<PushReport> {
        let client = RegistryClient::new()?;
        client.push(&self.oci, local_ref, remote_ref).await
    }

    pub fn capabilities(&self) -> &HostCapabilities {
        &self.capabilities
    }

    pub fn oci(&self) -> &OciStore {
        &self.oci
    }

    pub fn snapshots(&self) -> &SnapshotEngine {
        &self.snapshots
    }

    pub fn ipam(&self) -> &IpamManager {
        &self.ipam
    }

    pub fn warm_pool(&self) -> &WarmPool {
        &self.warm_pool
    }

    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    pub fn cask_init_bin(&self) -> Option<&Path> {
        self.config.cask_init_bin.as_deref()
    }

    /// Returns a statically linked `cask-init` binary suitable for injecting into Linux microVM guest rootfs.
    pub fn guest_cask_init_bin(&self) -> Option<PathBuf> {
        discover_guest_cask_init().or_else(|| self.config.cask_init_bin.clone())
    }

    pub fn default_kernel(&self) -> Option<&Path> {
        self.config.default_kernel.as_deref()
    }

    pub fn cloud_hypervisor(&self) -> &Arc<CloudHypervisorBackend> {
        &self.cloud_hypervisor
    }

    pub fn firecracker(&self) -> &Arc<FirecrackerBackend> {
        &self.firecracker
    }

    pub fn qemu_kvm(&self) -> &Arc<QemuKvmBackend> {
        &self.qemu_kvm
    }

    pub fn linux_ns(&self) -> &Arc<LinuxNamespaceBackend> {
        &self.linux_ns
    }

    pub fn spec(&self, id: &BoxId) -> Result<BoxSpec> {
        self.boxes
            .get(id)
            .map(|r| r.spec.clone())
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))
    }

    pub fn box_dir(&self, id: &BoxId) -> Result<PathBuf> {
        self.boxes
            .get(id)
            .map(|r| r.box_dir.clone())
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))
    }

    pub(crate) fn mark_box_state(&self, id: &BoxId, state: BoxState, pid: Option<u32>) {
        if let Some(mut rec) = self.boxes.get_mut(id) {
            rec.status.state = state;
            if pid.is_some() {
                rec.status.pid = pid;
            }
        }
    }

    /// Pre-warms `count` Box slots for instant sub-millisecond acquisition.
    pub fn prewarm(
        &self,
        profile: Profile,
        count: usize,
        template_rootfs: Option<&Path>,
    ) -> Result<usize> {
        self.warm_pool.prewarm(
            profile,
            count,
            template_rootfs,
            &self.ipam,
            "default",
            "10.220.0.0/16",
        )
    }

    /// Creates, materializes (via O(1) CoW storage + lock-free IPAM), and starts a Box.
    pub async fn create_and_start(&self, mut spec: BoxSpec) -> Result<BoxStatus> {
        spec.validate()?;
        if self.boxes.contains_key(&spec.id) {
            return Err(CaskError::BoxAlreadyExists(spec.id.to_string()));
        }

        let created_at_ms = now_ms();
        let total_start = Instant::now();

        // If OCI image is remote, check local CoW cache first before pulling over network.
        #[cfg(feature = "registry")]
        if let ImageSource::OciRegistry { reference } = &spec.image {
            let resolved = match self.oci.find_cached(reference) {
                Some(hit) => hit,
                None => self.pull_image(reference).await?.image,
            };
            if spec.command.is_empty() {
                let mut full = resolved.entrypoint.clone();
                full.extend(resolved.cmd.clone());
                spec.command = full;
            }
            for (k, v) in resolved.env {
                spec.env.entry(k).or_insert(v);
            }
            if spec.workdir.is_none() {
                spec.workdir = resolved.working_dir.map(PathBuf::from);
            }
            spec.image = ImageSource::RootfsDir {
                path: resolved.rootfs_path,
            };
        }

        // Check warm pool first for NativeHost workloads without custom pre-allocated IPs.
        let (box_dir, rootfs_path, control_socket, assigned_ip) = if matches!(
            spec.image,
            ImageSource::NativeHost
        ) && spec
            .network
            .assigned_ip
            .is_none()
        {
            if let Some(slot) = self.warm_pool.acquire(spec.profile) {
                (
                    slot.box_dir,
                    slot.rootfs_path,
                    slot.control_socket,
                    slot.assigned_ip,
                )
            } else {
                self.materialize_fresh(&spec)?
            }
        } else {
            self.materialize_fresh(&spec)?
        };

        spec.network.assigned_ip = Some(assigned_ip);

        // If OCI image provided no explicit command, adopt OCI entrypoint + cmd.
        if let ImageSource::OciLayout { path, reference } = &spec.image {
            let resolved = self.oci.import_oci_layout(path, reference)?;
            if spec.command.is_empty() {
                let mut full = resolved.entrypoint.clone();
                full.extend(resolved.cmd.clone());
                spec.command = full;
            }
            for (k, v) in resolved.env {
                spec.env.entry(k).or_insert(v);
            }
            if spec.workdir.is_none() {
                spec.workdir = resolved.working_dir.map(PathBuf::from);
            }
        }

        // Prepare any direct block volumes (e.g., Database profile sparse raw disks).
        if spec.modules.direct_block {
            for vol in &spec.volumes {
                if vol.direct_block && !vol.host_path.exists() {
                    let bytes = vol.size_mb.unwrap_or(1024) * 1024 * 1024;
                    create_sparse_volume(&vol.host_path, bytes)?;
                }
            }
        }

        let backend = self.resolve_backend_for_spec(&spec)?;
        let (tap, nft_table, mut applied_dnat_table) = if matches!(
            backend.kind(),
            BackendKind::CloudHypervisor | BackendKind::Firecracker | BackendKind::QemuKvm
        ) {
            let gateway_ip = self
                .ipam
                .ensure_pool(&spec.network.network_id, &spec.network.cidr)?
                .gateway();
            let planned = NetworkFabric::plan_tap(&spec.id, &spec.network, assigned_ip, gateway_ip);
            // Provision real Linux TAP + bridge + atomic nftables when privileged (`CAP_NET_ADMIN`).
            let (applied_table, applied_dnat) = if is_root_user() {
                match NetworkFabric::provision_box_network(&spec.network, &planned) {
                    Ok(plan) => (Some(plan.table_name), plan.dnat_table_name),
                    Err(e) => {
                        tracing::warn!(
                            box_id = %spec.id,
                            error = %e,
                            "host TAP/nftables provisioning skipped"
                        );
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };
            (Some(planned), applied_table, applied_dnat)
        } else {
            (None, None, None)
        };

        let log_ring = if self.config.persist_logs || self.config.sync_persist {
            Arc::new(LogRingBuffer::with_disk_sink(
                self.config.log_ring_entries,
                self.config.log_ring_bytes,
                box_dir.join("logs.jsonl"),
            ))
        } else {
            Arc::new(LogRingBuffer::new(
                self.config.log_ring_entries,
                self.config.log_ring_bytes,
            ))
        };

        let ctx = LaunchContext {
            spec: spec.clone(),
            box_dir: box_dir.clone(),
            rootfs_path: rootfs_path.clone(),
            control_socket: control_socket.clone(),
            tap: tap.clone(),
            log_ring: Arc::clone(&log_ring),
            cask_init_bin: self.config.cask_init_bin.clone(),
        };

        let started = match backend.start(ctx).await {
            Ok(s) => s,
            Err(e) => {
                if let Some(ref t) = tap {
                    if nft_table.is_some() || applied_dnat_table.is_some() {
                        let _ =
                            NetworkFabric::teardown_box_network(t, applied_dnat_table.as_deref());
                    }
                }
                return Err(e);
            }
        };

        // When privileged and running a LinuxNamespace container with a non-empty network,
        // wire a dedicated veth pair + per-project bridge + tenant nftables isolation.
        let mut applied_nft_table = nft_table;
        let veth = if started.backend == BackendKind::LinuxNamespace
            && is_root_user()
            && started.pid.is_some()
        {
            let gateway_ip = self
                .ipam
                .ensure_pool(&spec.network.network_id, &spec.network.cidr)?
                .gateway();
            let planned =
                NetworkFabric::plan_veth(&spec.id, &spec.network, assigned_ip, gateway_ip);
            match NetworkFabric::provision_container_veth(
                started.pid.unwrap_or(0),
                &spec.network,
                &planned,
            ) {
                Ok(plan) => {
                    applied_nft_table = Some(plan.table_name);
                    applied_dnat_table = plan.dnat_table_name;
                    Some(planned)
                }
                Err(e) => {
                    tracing::warn!(
                        box_id = %spec.id,
                        error = %e,
                        "container veth/nftables provisioning skipped"
                    );
                    None
                }
            }
        } else {
            None
        };

        let status = BoxStatus {
            id: spec.id.clone(),
            profile: spec.profile,
            backend: started.backend,
            state: BoxState::Running,
            pid: started.pid,
            ip_address: Some(assigned_ip),
            rootfs_path,
            control_socket,
            created_at_ms,
            started_at_ms: Some(now_ms()),
            boot_latency_us: Some(total_start.elapsed().as_micros() as u64),
            exit_code: None,
        };

        // Persist Box metadata (synchronously for CLI durability, or coalesced via background janitor).
        // Strip environment variables before persisting spec.json so secrets are never written to disk.
        if self.config.persist_status {
            let meta_path = box_dir.join("status.json");
            let spec_path = box_dir.join("spec.json");
            let has_net = tap.is_some()
                || veth.is_some()
                || applied_nft_table.is_some()
                || applied_dnat_table.is_some();
            let persisted_net = has_net.then(|| PersistedNetwork {
                tap: tap.clone(),
                veth: veth.clone(),
                nft_table: applied_nft_table.clone(),
                dnat_table: applied_dnat_table.clone(),
            });
            if self.config.sync_persist {
                let mut persisted_spec = spec.clone();
                persisted_spec.env.clear();
                write_private_json(&meta_path, &serde_json::to_vec(&status)?)?;
                write_private_json(&spec_path, &serde_json::to_vec(&persisted_spec)?)?;
                if let Some(ref net) = persisted_net {
                    write_private_json(&box_dir.join("network.json"), &serde_json::to_vec(net)?)?;
                }
            } else {
                let _ = self.janitor.send(JanitorTask::Persist {
                    box_id: spec.id.clone(),
                    meta_path,
                    spec_path,
                    net_path: has_net.then(|| box_dir.join("network.json")),
                    status: Box::new(status.clone()),
                    spec: Box::new(spec.clone()),
                    network: persisted_net.map(Box::new),
                });
            }
        }

        self.boxes.insert(
            spec.id.clone(),
            BoxRecord {
                spec,
                status: status.clone(),
                box_dir,
                tap,
                veth,
                nft_table: applied_nft_table,
                dnat_table: applied_dnat_table,
                log_ring,
                restart_count: 0,
                oom_kills: 0,
                stopping: false,
            },
        );

        Ok(status)
    }

    fn materialize_fresh(&self, spec: &BoxSpec) -> Result<(PathBuf, PathBuf, PathBuf, Ipv4Addr)> {
        let box_dir = self.config.data_dir.join("boxes").join(spec.id.as_str());
        fs::create_dir_all(&box_dir)?;
        let rootfs_path = box_dir.join("rootfs");
        let control_socket = box_dir.join("control.sock");

        match &spec.image {
            ImageSource::OciRegistry { reference } => {
                return Err(CaskError::Oci(format!(
                    "OciRegistry image '{reference}' requires the `registry` feature enabled"
                )));
            }
            ImageSource::OciLayout { path, reference } => {
                let resolved = self.oci.import_oci_layout(path, reference)?;
                let _ = self.oci.materialize_rootfs(&resolved, &rootfs_path)?;
            }
            ImageSource::RootfsDir { path } => {
                #[cfg(target_os = "linux")]
                let use_kernel_overlay = spec.modules.cow_rootfs
                    && self
                        .resolve_backend_for_spec(spec)
                        .is_ok_and(|b| b.kind() == BackendKind::LinuxNamespace)
                    && path.is_dir();
                #[cfg(not(target_os = "linux"))]
                let use_kernel_overlay = false;

                if use_kernel_overlay {
                    // O(1) in-namespace tmpfs+overlayfs mountpoint: zero file copy on create,
                    // zero Btrfs transaction commit on unmount, zero bulk rm on destroy.
                    let ovl = box_dir.join("overlay");
                    fs::create_dir_all(&ovl)?;
                    let canonical_lower = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                    fs::write(
                        box_dir.join("overlay.lower"),
                        canonical_lower.to_string_lossy().as_bytes(),
                    )?;
                    let assigned_ip = match spec.network.assigned_ip {
                        Some(ip) => ip,
                        None => self
                            .ipam
                            .allocate(&spec.network.network_id, &spec.network.cidr)?,
                    };
                    return Ok((box_dir, ovl, control_socket, assigned_ip));
                }

                if spec.modules.cow_rootfs {
                    let _ = clone_path(path, &rootfs_path)?;
                } else {
                    fs::create_dir_all(&rootfs_path)?;
                }
            }
            ImageSource::DiskImage { path, .. } => {
                let target_disk = box_dir.join("root.img");
                if path.exists() {
                    let _ = clone_path(path, &target_disk)?;
                } else {
                    create_sparse_volume(&target_disk, spec.resources.root_disk_mb * 1024 * 1024)?;
                }
                let assigned_ip = match spec.network.assigned_ip {
                    Some(ip) => ip,
                    None => self
                        .ipam
                        .allocate(&spec.network.network_id, &spec.network.cidr)?,
                };
                return Ok((box_dir, target_disk, control_socket, assigned_ip));
            }
            ImageSource::NativeHost => {
                fs::create_dir_all(&rootfs_path)?;
            }
        }

        let assigned_ip = match spec.network.assigned_ip {
            Some(ip) => ip,
            None => self
                .ipam
                .allocate(&spec.network.network_id, &spec.network.cidr)?,
        };
        Ok((box_dir, rootfs_path, control_socket, assigned_ip))
    }

    fn resolve_backend_for_spec(&self, spec: &BoxSpec) -> Result<Arc<dyn BoxBackend>> {
        if spec.backend != BackendKind::Auto {
            return self.resolve_backend(spec.backend);
        }
        let pick: Arc<dyn BoxBackend> = match &spec.image {
            ImageSource::DiskImage { kernel, .. } => {
                let has_kernel = kernel.is_some() || self.config.default_kernel.is_some();
                if has_kernel && self.cloud_hypervisor.is_available() {
                    self.cloud_hypervisor.clone()
                } else if has_kernel && self.firecracker.is_available() {
                    self.firecracker.clone()
                } else if self.qemu_kvm.is_available() {
                    self.qemu_kvm.clone()
                } else if self.linux_ns.is_available() {
                    self.linux_ns.clone()
                } else {
                    self.native.clone()
                }
            }
            _ => {
                if self.linux_ns.is_available() {
                    self.linux_ns.clone()
                } else {
                    self.native.clone()
                }
            }
        };
        if !pick.is_available() {
            return Err(CaskError::BackendUnavailable {
                backend: pick.kind().to_string(),
                reason: format!(
                    "backend {} is unavailable on {}/{}",
                    pick.kind(),
                    self.capabilities.os,
                    self.capabilities.arch
                ),
            });
        }
        Ok(pick)
    }

    fn resolve_backend(&self, requested: BackendKind) -> Result<Arc<dyn BoxBackend>> {
        let pick: Arc<dyn BoxBackend> = match requested {
            BackendKind::CloudHypervisor => self.cloud_hypervisor.clone(),
            BackendKind::Firecracker => self.firecracker.clone(),
            BackendKind::QemuKvm => self.qemu_kvm.clone(),
            BackendKind::LinuxNamespace => self.linux_ns.clone(),
            BackendKind::NativeSandbox => self.native.clone(),
            BackendKind::Auto => {
                if self.cloud_hypervisor.is_available() {
                    self.cloud_hypervisor.clone()
                } else if self.firecracker.is_available() {
                    self.firecracker.clone()
                } else if self.linux_ns.is_available() {
                    self.linux_ns.clone()
                } else {
                    self.native.clone()
                }
            }
        };

        if !pick.is_available() {
            return Err(CaskError::BackendUnavailable {
                backend: pick.kind().to_string(),
                reason: format!(
                    "backend {} is unavailable on {}/{}",
                    pick.kind(),
                    self.capabilities.os,
                    self.capabilities.arch
                ),
            });
        }
        Ok(pick)
    }

    /// Executes a command inside a running Box (works both in-process and across CLI invocations).
    pub async fn exec(&self, id: &BoxId, req: ExecRequest) -> Result<ExecResult> {
        let backend_kind = {
            let rec = self
                .boxes
                .get(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.status.backend
        };
        let backend = self.resolve_backend(backend_kind)?;
        // Avoid cloning BoxSpec / PathBufs / BTreeMap on the fast in-process happy path.
        match backend.exec(id, req.clone()).await {
            Ok(res) => Ok(res),
            Err(CaskError::BoxNotFound(_)) => {
                let (
                    live_pid,
                    box_dir,
                    control_socket,
                    rootfs_path,
                    spec_env,
                    workdir,
                    resources,
                    isolate_net,
                    seccomp_mode,
                ) = {
                    let rec = self
                        .boxes
                        .get(id)
                        .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
                    (
                        rec.status.pid,
                        rec.box_dir.clone(),
                        rec.status.control_socket.clone(),
                        rec.status.rootfs_path.clone(),
                        rec.spec.env.clone(),
                        rec.spec.workdir.clone(),
                        rec.spec.resources,
                        !rec.spec.network.public_egress,
                        rec.spec.seccomp_mode,
                    )
                };
                #[cfg(not(target_os = "linux"))]
                let _ = (
                    &live_pid,
                    &box_dir,
                    &rootfs_path,
                    &spec_env,
                    &workdir,
                    &resources,
                    isolate_net,
                    seccomp_mode,
                );
                if control_socket.exists() {
                    let mut stream =
                        crate::protocol::transport::WireClient::connect_uds(&control_socket)
                            .await?;
                    return NativeSandboxBackend::exec_over_wire(&mut stream, 1, req).await;
                }
                #[cfg(target_os = "linux")]
                if backend_kind == BackendKind::LinuxNamespace {
                    return LinuxNamespaceBackend::exec_isolated_with_seccomp(
                        id,
                        live_pid,
                        &box_dir,
                        &rootfs_path,
                        &spec_env,
                        workdir.as_deref(),
                        &resources,
                        isolate_net,
                        seccomp_mode,
                        &[],
                        req,
                    )
                    .await;
                }
                Err(CaskError::BoxNotFound(id.to_string()))
            }
            Err(e) => Err(e),
        }
    }

    /// Injects or rotates secrets in memory without restarting the Box.
    pub async fn inject_secrets(
        &self,
        id: &BoxId,
        secrets: BTreeMap<String, String>,
    ) -> Result<()> {
        let (backend_kind, control_socket) = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.spec.env.extend(secrets.clone());
            // Do not write injected secrets to spec.json on disk; keep secrets memory-only.
            (rec.status.backend, rec.status.control_socket.clone())
        };
        let backend = self.resolve_backend(backend_kind)?;
        match backend.inject_secrets(id, secrets.clone()).await {
            Ok(()) => Ok(()),
            Err(CaskError::BoxNotFound(_)) if control_socket.exists() => {
                let mut stream =
                    crate::protocol::transport::WireClient::connect_uds(&control_socket).await?;
                let frame = crate::protocol::wire::Frame::json(
                    crate::protocol::wire::OpCode::InjectSecrets,
                    1,
                    &secrets,
                )?;
                stream.send_frame(&frame).await?;
                let _ = stream.recv_frame().await?;
                Ok(())
            }
            Err(CaskError::BoxNotFound(_)) if backend_kind == BackendKind::LinuxNamespace => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Pauses execution of a Box (vCPU pause or SIGSTOP).
    pub async fn pause(&self, id: &BoxId) -> Result<()> {
        let backend_kind = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.status.state = BoxState::Paused;
            rec.status.backend
        };
        let backend = self.resolve_backend(backend_kind)?;
        backend.pause(id).await
    }

    /// Resumes a paused Box.
    pub async fn resume(&self, id: &BoxId) -> Result<()> {
        let backend_kind = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.status.state = BoxState::Running;
            rec.status.backend
        };
        let backend = self.resolve_backend(backend_kind)?;
        backend.resume(id).await
    }

    /// Live-resizes memory (via `virtio-mem` on Cloud Hypervisor or cgroup v2 on Linux).
    pub async fn resize_memory(&self, id: &BoxId, memory_mb: u64) -> Result<()> {
        let backend_kind = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.spec.resources.memory_mb = memory_mb;
            rec.status.backend
        };
        let backend = self.resolve_backend(backend_kind)?;
        backend.resize_memory(id, memory_mb).await
    }

    /// Captures an atomic CoW rootfs + `.casksnap` memory checkpoint of a Box.
    pub fn snapshot(
        &self,
        id: &BoxId,
        snapshot_id: &str,
        memory_image: &[u8],
        mode: SnapshotCompression,
    ) -> Result<SnapshotInfo> {
        let rec = self
            .boxes
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
        let metadata = SnapshotMetadata {
            snapshot_id: snapshot_id.to_owned(),
            box_id: id.clone(),
            profile: rec.spec.profile,
            spec: rec.spec.clone(),
            parent_snapshot_id: None,
            rootfs_clone_path: None,
            vcpu_state: BTreeMap::new(),
            created_at_ms: now_ms(),
        };
        self.snapshots.capture(
            snapshot_id,
            metadata,
            Some(&rec.status.rootfs_path),
            memory_image,
            mode,
        )
    }

    /// Restores a `.casksnap` checkpoint in O(1) demand-paged time and materializes a new Box.
    pub async fn restore_demand_paged(
        &self,
        snapshot_id: &str,
        new_id: BoxId,
    ) -> Result<(BoxStatus, MappedSnapshot)> {
        let mapped = self.snapshots.restore_demand_paged(snapshot_id)?;
        let mut spec = mapped.metadata.spec.clone();
        spec.id = new_id;
        spec.network.assigned_ip = None;
        // Preserve `ImageSource::NativeHost` (enables WarmPool fast-path) when snapshot rootfs is empty.
        if !matches!(spec.image, ImageSource::NativeHost) {
            if let Some(snap_rootfs) = &mapped.metadata.rootfs_clone_path {
                if snap_rootfs.is_dir() {
                    spec.image = ImageSource::RootfsDir {
                        path: snap_rootfs.clone(),
                    };
                } else if snap_rootfs.is_file() {
                    spec.image = ImageSource::DiskImage {
                        path: snap_rootfs.clone(),
                        kernel: None,
                        initrd: None,
                    };
                }
            }
        }
        let status = self.create_and_start(spec).await?;
        Ok((status, mapped))
    }

    /// Wakes a frozen Box in-place from its demand-paged `.casksnap`, reusing its existing
    /// `box_dir`, `rootfs_path`, `assigned_ip`, and `log_ring` (zero `destroy`/`rm -rf`/`clone_path`).
    pub async fn restore_demand_paged_in_place(
        &self,
        snapshot_id: &str,
        id: &BoxId,
    ) -> Result<(BoxStatus, MappedSnapshot)> {
        let start = Instant::now();
        let mapped = self.snapshots.restore_demand_paged(snapshot_id)?;
        let existing = self.boxes.get(id).map(|rec| {
            (
                rec.spec.clone(),
                rec.status.backend,
                rec.box_dir.clone(),
                rec.status.rootfs_path.clone(),
                rec.status.control_socket.clone(),
                rec.tap.clone(),
                Arc::clone(&rec.log_ring),
            )
        });
        let Some((spec, backend_kind, box_dir, rootfs_path, control_socket, tap, log_ring)) =
            existing
        else {
            return self.restore_demand_paged(snapshot_id, id.clone()).await;
        };

        let backend = self.resolve_backend(backend_kind)?;
        let ctx = LaunchContext {
            spec,
            box_dir,
            rootfs_path,
            control_socket,
            tap,
            cask_init_bin: self.config.cask_init_bin.clone(),
            log_ring,
        };
        let started = backend.start(ctx).await?;
        let boot_us = start.elapsed().as_micros() as u64;
        let status = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.status.state = BoxState::Running;
            rec.status.pid = started.pid;
            rec.status.started_at_ms = Some(now_ms());
            rec.status.boot_latency_us = Some(boot_us);
            rec.status.exit_code = None;
            rec.status.clone()
        };
        Ok((status, mapped))
    }

    /// O(1) Copy-on-Write branching of a Box (ideal for instant Database / preview environment cloning).
    ///
    /// Note: for `LinuxNamespace` Boxes running with an in-RAM `tmpfs` overlay, branching clones the
    /// persisted base image (`overlay.lower`) plus any CoW-cloned persistent/direct-block volumes.
    pub async fn branch(
        &self,
        source_id: &BoxId,
        new_id: BoxId,
    ) -> Result<(BoxStatus, CowCloneResult)> {
        if self.boxes.contains_key(&new_id) {
            return Err(CaskError::BoxAlreadyExists(new_id.to_string()));
        }
        let (mut spec, source_rootfs) = {
            let rec = self
                .boxes
                .get(source_id)
                .ok_or_else(|| CaskError::BoxNotFound(source_id.to_string()))?;
            (rec.spec.clone(), rec.status.rootfs_path.clone())
        };

        spec.id = new_id.clone();
        spec.network.assigned_ip = None;

        // Pre-clone rootfs via O(1) CoW directly into the new Box's directory so that if
        // `create_and_start` wires an `overlay.lower` reference to it, the directory remains alive
        // for the full lifetime of the branched Box and is automatically cleaned up on `destroy()`.
        let effective_source = source_rootfs
            .parent()
            .and_then(|box_dir| fs::read_to_string(box_dir.join("overlay.lower")).ok())
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| p.is_dir())
            .unwrap_or(source_rootfs);
        let new_box_dir = self.config.data_dir.join("boxes").join(new_id.as_str());
        fs::create_dir_all(&new_box_dir)?;
        let branch_staging = new_box_dir.join("rootfs.branch");
        let clone_res = clone_path(&effective_source, &branch_staging)?;

        spec.image = if branch_staging.is_dir() {
            ImageSource::RootfsDir {
                path: branch_staging.clone(),
            }
        } else {
            ImageSource::DiskImage {
                path: branch_staging.clone(),
                kernel: None,
                initrd: None,
            }
        };

        // Also CoW-clone any direct block database volumes!
        for vol in &mut spec.volumes {
            if vol.host_path.exists() {
                let branched_vol = new_box_dir.join(format!("vol-{}.img", vol.name));
                let _ = clone_path(&vol.host_path, &branched_vol)?;
                vol.host_path = branched_vol;
            }
        }

        let status = match self.create_and_start(spec).await {
            Ok(st) => st,
            Err(err) => {
                let _ = fs::remove_dir_all(&new_box_dir);
                return Err(err);
            }
        };

        // Only remove `branch_staging` if the new Box copied/cloned it elsewhere and does NOT
        // reference it as its `overlay.lower` directory.
        let referenced_by_overlay = fs::read_to_string(new_box_dir.join("overlay.lower"))
            .ok()
            .is_some_and(|lower| {
                let lower_path = PathBuf::from(lower.trim());
                let canonical_stage =
                    fs::canonicalize(&branch_staging).unwrap_or_else(|_| branch_staging.clone());
                lower_path == branch_staging || lower_path == canonical_stage
            });
        if !referenced_by_overlay {
            if branch_staging.is_dir() {
                let _ = fs::remove_dir_all(&branch_staging);
            } else {
                let _ = fs::remove_file(&branch_staging);
            }
        }

        Ok((status, clone_res))
    }

    /// Reads the latest `tail` structured binary log entries for a Box.
    pub fn logs(&self, id: &BoxId, tail: usize) -> Result<Vec<LogEntry>> {
        let rec = self
            .boxes
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
        Ok(rec.log_ring.tail(tail))
    }

    /// Queries structured logs with cursor/time/stream/substring pagination.
    /// Reads the persisted NDJSON disk log when present, falling back to the in-memory ring buffer.
    pub fn query_logs(&self, id: &BoxId, query: &LogQuery) -> Result<LogPage> {
        let rec = self
            .boxes
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
        let disk_path = rec.box_dir.join("logs.jsonl");
        if disk_path.exists() {
            return Ok(query_disk_logs(&disk_path, query));
        }
        Ok(rec.log_ring.query_page(query))
    }

    /// Spawns a background process supervisor enforcing `spec.restart_policy` and cgroup v2 OOM detection.
    ///
    /// Automatically restarts exited Boxes according to `RestartPolicy::OnFailure` / `RestartPolicy::Always`
    /// with bounded exponential backoff (`50ms`..`5s`), records OOM kill events from `memory.events`,
    /// and stops cleanly when `stop()` or `destroy()` is called.
    pub fn spawn_supervisor(
        self: &Arc<Self>,
        id: BoxId,
        poll_interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = std::time::Duration::from_millis(50);
            let max_backoff = std::time::Duration::from_secs(5);
            let mut prev_oom_kills = rt
                .linux_ns
                .read_cgroup_metrics(&id)
                .map_or(0, |m| m.oom_kills);

            loop {
                tokio::time::sleep(poll_interval).await;

                let Some((policy, backend_kind, pid, stopping, restart_count, log_ring)) =
                    rt.boxes.get(&id).map(|rec| {
                        (
                            rec.spec.restart_policy,
                            rec.status.backend,
                            rec.status.pid,
                            rec.stopping,
                            rec.restart_count,
                            Arc::clone(&rec.log_ring),
                        )
                    })
                else {
                    break;
                };

                if stopping {
                    break;
                }

                // Check for cgroup v2 OOM events.
                if let Some(cg) = rt.linux_ns.read_cgroup_metrics(&id) {
                    if cg.oom_kills > prev_oom_kills {
                        let delta = cg.oom_kills - prev_oom_kills;
                        prev_oom_kills = cg.oom_kills;
                        if let Some(mut rec) = rt.boxes.get_mut(&id) {
                            rec.oom_kills = cg.oom_kills;
                        }
                        log_ring.push(
                            crate::now_ns(),
                            LogStreamKind::System,
                            bytes::Bytes::from(format!(
                                "cask-supervisor: detected {delta} OOM kill(s) (total={})",
                                cg.oom_kills
                            )),
                        );
                    }
                }

                let exited_code = if backend_kind == BackendKind::LinuxNamespace {
                    rt.linux_ns
                        .try_wait_exit(&id)
                        .await
                        .or_else(|| pid.and_then(|p| (!is_pid_alive(p)).then_some(-1)))
                } else {
                    pid.and_then(|p| (!is_pid_alive(p)).then_some(0))
                };

                let Some(exit_code) = exited_code else {
                    continue;
                };

                let should_restart = match policy {
                    RestartPolicy::Never => false,
                    RestartPolicy::OnFailure { max_retries } => {
                        exit_code != 0 && restart_count < max_retries
                    }
                    RestartPolicy::Always => true,
                };

                if !should_restart {
                    if let Some(mut rec) = rt.boxes.get_mut(&id) {
                        rec.status.state = if exit_code == 0 {
                            BoxState::Stopped
                        } else {
                            BoxState::Failed
                        };
                        rec.status.exit_code = Some(exit_code);
                    }
                    log_ring.push(
                        crate::now_ns(),
                        LogStreamKind::System,
                        bytes::Bytes::from(format!(
                            "cask-supervisor: box exited with code {exit_code}; not restarting (policy={policy:?})"
                        )),
                    );
                    break;
                }

                log_ring.push(
                    crate::now_ns(),
                    LogStreamKind::System,
                    bytes::Bytes::from(format!(
                        "cask-supervisor: box exited with code {exit_code}; restarting in {}ms (attempt #{})",
                        backoff.as_millis(),
                        restart_count + 1
                    )),
                );

                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);

                // Re-check `stopping` after backoff sleep.
                let restart_ctx = {
                    let Some(rec) = rt.boxes.get(&id) else {
                        break;
                    };
                    if rec.stopping {
                        break;
                    }
                    (
                        rec.status.backend,
                        LaunchContext {
                            spec: rec.spec.clone(),
                            box_dir: rec.box_dir.clone(),
                            rootfs_path: rec.status.rootfs_path.clone(),
                            control_socket: rec.status.control_socket.clone(),
                            tap: rec.tap.clone(),
                            log_ring: Arc::clone(&rec.log_ring),
                            cask_init_bin: rt.config.cask_init_bin.clone(),
                        },
                    )
                };

                let Ok(backend) = rt.resolve_backend(restart_ctx.0) else {
                    break;
                };
                let _ = backend.stop(&id).await;
                match backend.start(restart_ctx.1).await {
                    Ok(started) => {
                        if let Some(mut rec) = rt.boxes.get_mut(&id) {
                            rec.restart_count = rec.restart_count.saturating_add(1);
                            rec.status.state = BoxState::Running;
                            rec.status.pid = started.pid;
                            rec.status.started_at_ms = Some(now_ms());
                            rec.status.exit_code = None;
                        }
                    }
                    Err(e) => {
                        log_ring.push(
                            crate::now_ns(),
                            LogStreamKind::System,
                            bytes::Bytes::from(format!("cask-supervisor: restart failed: {e}")),
                        );
                    }
                }
            }
        })
    }

    /// Stops a running Box while preserving its rootfs and volumes.
    pub async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let (backend_kind, pid, control_socket) = {
            let mut rec = self
                .boxes
                .get_mut(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            rec.stopping = true;
            (
                rec.status.backend,
                rec.status.pid,
                rec.status.control_socket.clone(),
            )
        };
        let backend = self.resolve_backend(backend_kind)?;
        let code = backend.stop(id).await?;
        // Cross-process stop fallback for reconciled Boxes started in an earlier CLI invocation.
        if code.is_none() {
            if control_socket.exists() {
                if let Ok(mut stream) =
                    crate::protocol::transport::WireClient::connect_uds(&control_socket).await
                {
                    let _ = stream
                        .send_frame(&crate::protocol::wire::Frame::new(
                            crate::protocol::wire::OpCode::Shutdown,
                            0,
                            bytes::Bytes::new(),
                        ))
                        .await;
                }
            }
            if let Some(p) = pid {
                if p > 1 && is_pid_alive(p) {
                    if let Ok(raw_pid) = i32::try_from(p) {
                        // SAFETY: validated positive non-init PID for previously spawned Box supervisor.
                        unsafe {
                            libc::kill(raw_pid, libc::SIGTERM);
                        }
                    }
                }
            }
        }
        let persist_info = if let Some(mut rec) = self.boxes.get_mut(id) {
            rec.status.state = BoxState::Stopped;
            rec.status.exit_code = code;
            (self.config.persist_status && self.config.sync_persist)
                .then(|| (rec.box_dir.join("status.json"), rec.status.clone()))
        } else {
            None
        };
        if let Some((meta_path, status_snapshot)) = persist_info {
            if let Ok(encoded) = serde_json::to_vec(&status_snapshot) {
                let _ = fs::write(&meta_path, encoded);
            }
        }
        Ok(code)
    }

    /// Stops and deletes a Box, releasing its IP back to the lock-free IPAM pool and removing its CoW rootfs.
    pub async fn destroy(&self, id: &BoxId) -> Result<()> {
        let Some((_, rec)) = self.boxes.remove(id) else {
            return Err(CaskError::BoxNotFound(id.to_string()));
        };
        let backend = self.resolve_backend(rec.status.backend)?;
        let _ = backend.destroy(id).await;
        if rec.spec.modules.vsock_control
            && rec.status.backend != BackendKind::LinuxNamespace
            && rec.status.control_socket.exists()
        {
            if let Ok(mut stream) =
                crate::protocol::transport::WireClient::connect_uds(&rec.status.control_socket)
                    .await
            {
                let _ = stream
                    .send_frame(&crate::protocol::wire::Frame::new(
                        crate::protocol::wire::OpCode::Shutdown,
                        0,
                        bytes::Bytes::new(),
                    ))
                    .await;
            }
        }
        if let Some(ref tap) = rec.tap {
            if rec.nft_table.is_some() || rec.dnat_table.is_some() {
                let _ = NetworkFabric::teardown_box_network(tap, rec.dnat_table.as_deref());
            }
        }
        if let Some(ref veth) = rec.veth {
            let _ = NetworkFabric::teardown_container_veth(veth);
            if let Some(ref dnat) = rec.dnat_table {
                let _ = NetworkFabric::teardown_nftables(dnat);
            }
        }
        if let Some(ip) = rec.status.ip_address {
            self.ipam.release(&rec.spec.network.network_id, ip);
        }
        if self.config.sync_persist {
            if rec.box_dir.exists() {
                let _ = fs::remove_dir_all(&rec.box_dir);
            }
        } else {
            let _ = self.janitor.send(JanitorTask::RemoveDir {
                box_id: id.clone(),
                dir: rec.box_dir,
            });
        }
        Ok(())
    }

    pub fn status(&self, id: &BoxId) -> Result<BoxStatus> {
        self.boxes
            .get(id)
            .map(|r| r.status.clone())
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))
    }

    pub fn list(&self) -> Vec<BoxStatus> {
        let mut items: Vec<BoxStatus> = self.boxes.iter().map(|r| r.status.clone()).collect();
        items.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms));
        items
    }

    /// Reads live kernel resource utilization (cgroups v2 memory/CPU/PIDs/OOM kills, with `/proc` fallback).
    pub fn box_stats(&self, id: &BoxId) -> Result<BoxResourceStats> {
        let (status, restart_count, recorded_oom) = {
            let rec = self
                .boxes
                .get(id)
                .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
            (rec.status.clone(), rec.restart_count, rec.oom_kills)
        };
        let cg = self.linux_ns.read_cgroup_metrics(id);
        let (memory_bytes, memory_peak_bytes, cpu_usage_us, pids_current, oom_kills) =
            if let Some(m) = cg {
                (
                    m.memory_current_bytes,
                    m.memory_peak_bytes,
                    m.cpu_usage_us,
                    m.pids_current,
                    m.oom_kills.max(recorded_oom),
                )
            } else {
                let rss = status.pid.map_or(0, read_proc_rss_bytes);
                let alive = u64::from(status.pid.is_some_and(is_pid_alive));
                (rss, rss, 0, alive, recorded_oom)
            };
        Ok(BoxResourceStats {
            id: status.id,
            profile: status.profile,
            backend: status.backend,
            state: status.state,
            pid: status.pid,
            ip_address: status.ip_address,
            memory_bytes,
            memory_peak_bytes,
            cpu_usage_us,
            pids_current,
            oom_kills,
            restart_count,
            boot_latency_us: status.boot_latency_us,
        })
    }

    /// Returns live resource stats for every tracked Box.
    pub fn all_stats(&self) -> Vec<BoxResourceStats> {
        self.list()
            .into_iter()
            .filter_map(|s| self.box_stats(&s.id).ok())
            .collect()
    }
}

/// Live per-Box resource & status snapshot returned by `CaskRuntime::box_stats` and `cask stats`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BoxResourceStats {
    pub id: BoxId,
    pub profile: Profile,
    pub backend: BackendKind,
    pub state: BoxState,
    pub pid: Option<u32>,
    pub ip_address: Option<Ipv4Addr>,
    pub memory_bytes: u64,
    pub memory_peak_bytes: u64,
    pub cpu_usage_us: u64,
    pub pids_current: u64,
    #[serde(default)]
    pub oom_kills: u64,
    #[serde(default)]
    pub restart_count: u32,
    pub boot_latency_us: Option<u64>,
}

fn read_proc_rss_bytes(pid: u32) -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/statm"))
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map_or(0, |pages| pages * 4096)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

fn is_pid_alive(pid: u32) -> bool {
    // SAFETY: POSIX `kill(pid, 0)` checks process existence without sending a signal.
    let rc = unsafe { libc::kill(pid.cast_signed(), 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn is_root_user() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: POSIX geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn discover_guest_cask_init() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("CASK_GUEST_INIT") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from(".cask-local/guest/cask-init"),
        PathBuf::from("target/x86_64-unknown-linux-musl/release/cask-init"),
        PathBuf::from("target/aarch64-unknown-linux-musl/release/cask-init"),
        PathBuf::from("/var/lib/cask/cask-init"),
    ];
    candidates.into_iter().find(|c| c.is_file())
}

fn discover_default_kernel() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("CASK_KERNEL") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from(".cask-local/guest/vmlinux"),
        PathBuf::from(".cask-local/guest/bzImage"),
        PathBuf::from("/var/lib/cask/vmlinux"),
    ];
    candidates.into_iter().find(|c| c.is_file())
}

fn write_private_json(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        file.write_all(bytes)
    }
}

fn discover_cask_init() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("cask-init");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("cask-init");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
