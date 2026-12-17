use crate::error::{CaskError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Unique identifier for a Cask Box.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct BoxId(String);

impl BoxId {
    /// Generates a short, collision-resistant box identifier (`cask-<12-hex>`).
    pub fn generate() -> Self {
        let raw = Uuid::new_v4().simple().to_string();
        Self(format!("cask-{}", &raw[..12]))
    }

    /// Creates a validated custom box identifier.
    pub fn new(id: impl Into<String>) -> Result<Self> {
        let s = id.into();
        if s.is_empty()
            || s.len() > 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CaskError::InvalidSpec(format!(
                "invalid box id '{s}': must be 1..=64 ASCII alphanumeric, '-', or '_'"
            )));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BoxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for BoxId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// High-level workload profile that composes optimal defaults from Cask's modular primitives.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Profile {
    /// Websites, APIs, microservices: minimal overhead, sub-50ms snapshot wake, HTTP routing.
    Web,
    /// Stateful databases (Postgres, Redis, MySQL): direct block I/O, CoW branching, live RAM resize.
    Database,
    /// Full Linux VM experience: systemd, distro disk image, SSH/serial/VNC console, virtiofs mounts.
    FullVm,
    /// Ephemeral untrusted build sandbox: strict resource quotas, fast teardown, disposable CoW rootfs.
    Builder,
}

impl Profile {
    /// Returns the static string name for this profile without heap allocation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Database => "database",
            Self::FullVm => "full-vm",
            Self::Builder => "builder",
        }
    }

    /// Returns the default modular capability set tailored to this workload profile.
    pub const fn default_modules(self) -> ModuleSet {
        match self {
            Self::Web => ModuleSet {
                cow_rootfs: true,
                direct_block: false,
                virtio_fs: false,
                vsock_control: true,
                snapshot_wake: true,
                live_memory_resize: true,
                console: false,
                full_systemd_init: false,
                direct_io_tuning: false,
                secret_injection: true,
            },
            Self::Database => ModuleSet {
                cow_rootfs: true,
                direct_block: true,
                virtio_fs: false,
                vsock_control: true,
                snapshot_wake: false,
                live_memory_resize: true,
                console: false,
                full_systemd_init: false,
                direct_io_tuning: true,
                secret_injection: true,
            },
            Self::FullVm => ModuleSet {
                cow_rootfs: true,
                direct_block: true,
                virtio_fs: true,
                vsock_control: true,
                snapshot_wake: false,
                live_memory_resize: true,
                console: true,
                full_systemd_init: true,
                direct_io_tuning: false,
                secret_injection: true,
            },
            Self::Builder => ModuleSet {
                cow_rootfs: true,
                direct_block: false,
                virtio_fs: true,
                vsock_control: true,
                snapshot_wake: false,
                live_memory_resize: false,
                console: false,
                full_systemd_init: false,
                direct_io_tuning: false,
                secret_injection: true,
            },
        }
    }

    pub const fn default_resources(self) -> ResourceLimits {
        match self {
            Self::Web => ResourceLimits {
                vcpus: 1,
                memory_mb: 256,
                max_memory_mb: 1024,
                root_disk_mb: 1024,
                max_pids: 256,
                io_weight: 100,
            },
            Self::Database => ResourceLimits {
                vcpus: 2,
                memory_mb: 1024,
                max_memory_mb: 8192,
                root_disk_mb: 10_240,
                max_pids: 1024,
                io_weight: 500,
            },
            Self::FullVm => ResourceLimits {
                vcpus: 2,
                memory_mb: 2048,
                max_memory_mb: 16_384,
                root_disk_mb: 20_480,
                max_pids: 4096,
                io_weight: 250,
            },
            Self::Builder => ResourceLimits {
                vcpus: 4,
                memory_mb: 2048,
                max_memory_mb: 4096,
                root_disk_mb: 8192,
                max_pids: 1024,
                io_weight: 200,
            },
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Web => f.write_str("web"),
            Self::Database => f.write_str("database"),
            Self::FullVm => f.write_str("full_vm"),
            Self::Builder => f.write_str("builder"),
        }
    }
}

/// Composable runtime modules that can be individually enabled or disabled on any Box.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ModuleSet {
    /// Instant O(1) Copy-on-Write rootfs cloning (ZFS / APFS clonefile / FICLONE).
    pub cow_rootfs: bool,
    /// Dedicated virtio-blk / raw sparse block volume for high-IOPS stateful storage.
    pub direct_block: bool,
    /// Shared host-to-guest directory mounts over virtio-fs.
    pub virtio_fs: bool,
    /// High-speed binary control channel over virtio-vsock / UDS (logs, exec, metrics, secrets).
    pub vsock_control: bool,
    /// Demand-paged memory snapshot & scale-to-zero wake-on-request.
    pub snapshot_wake: bool,
    /// Live memory hotplug / ballooning (`virtio-mem`) without restarting the workload.
    pub live_memory_resize: bool,
    /// Interactive serial / VNC / SSH console relay.
    pub console: bool,
    /// Boot full distro init (systemd/OpenRC) instead of direct `cask-init` PID-1 exec.
    pub full_systemd_init: bool,
    /// Enable direct-I/O, predictable fsync, and isolated page-cache kernel tuning.
    pub direct_io_tuning: bool,
    /// Live in-memory secret injection over vsock without disk writes or restarts.
    pub secret_injection: bool,
}

impl Default for ModuleSet {
    fn default() -> Self {
        Profile::Web.default_modules()
    }
}

/// Compute, memory, storage, and process resource bounds for a Box.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub vcpus: u16,
    pub memory_mb: u64,
    pub max_memory_mb: u64,
    pub root_disk_mb: u64,
    pub max_pids: u32,
    pub io_weight: u16,
}

impl ResourceLimits {
    pub fn validate(&self) -> Result<()> {
        if self.vcpus == 0 || self.vcpus > 256 {
            return Err(CaskError::InvalidSpec(format!(
                "vcpus must be 1..=256, got {}",
                self.vcpus
            )));
        }
        if self.memory_mb < 16 {
            return Err(CaskError::InvalidSpec(format!(
                "memory_mb must be >= 16, got {}",
                self.memory_mb
            )));
        }
        if self.max_memory_mb < self.memory_mb {
            return Err(CaskError::InvalidSpec(format!(
                "max_memory_mb ({}) cannot be less than memory_mb ({})",
                self.max_memory_mb, self.memory_mb
            )));
        }
        if self.root_disk_mb < 16 {
            return Err(CaskError::InvalidSpec(format!(
                "root_disk_mb must be >= 16, got {}",
                self.root_disk_mb
            )));
        }
        Ok(())
    }
}

/// Source artifact used to materialize a Box's root filesystem or disk image.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImageSource {
    /// Pull directly from a remote OCI/Docker registry (zero `dockerd`).
    OciRegistry { reference: String },
    /// Standard OCI image layout directory or digest stored in Cask's BLAKE3 CAS.
    OciLayout { path: PathBuf, reference: String },
    /// Pre-unpacked directory tree cloned O(1) via CoW.
    RootfsDir { path: PathBuf },
    /// Raw or ext4/qcow2 block disk image (ideal for FullVm or Database profiles).
    DiskImage {
        path: PathBuf,
        kernel: Option<PathBuf>,
        initrd: Option<PathBuf>,
    },
    /// Lightweight host-native executable sandbox (zero image overhead).
    NativeHost,
}

/// Attached storage volume (either virtio-blk direct block or virtio-fs shared directory).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeMount {
    pub name: String,
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub read_only: bool,
    pub direct_block: bool,
    pub size_mb: Option<u64>,
}

/// Port exposed by a Box.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PortMapping {
    pub guest_port: u16,
    pub host_port: Option<u16>,
    pub protocol: PortProtocol,
    pub public: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PortProtocol {
    Tcp,
    Udp,
    Http,
}

/// Network attachment configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkSpec {
    pub network_id: String,
    pub cidr: String,
    pub public_egress: bool,
    pub assigned_ip: Option<Ipv4Addr>,
    pub ports: Vec<PortMapping>,
}

impl Default for NetworkSpec {
    fn default() -> Self {
        Self {
            network_id: "default".to_owned(),
            cidr: "10.220.0.0/24".to_owned(),
            public_egress: false,
            assigned_ip: None,
            ports: Vec::new(),
        }
    }
}

/// Scale-to-zero wake policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WakePolicy {
    pub enabled: bool,
    pub idle_timeout_ms: u64,
    pub use_memory_snapshot: bool,
}

impl Default for WakePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_timeout_ms: 30_000,
            use_memory_snapshot: true,
        }
    }
}

/// Backend execution preference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BackendKind {
    /// Automatically pick the strongest available backend on the current host.
    Auto,
    /// Cloud Hypervisor (KVM microVM + full VM on Linux).
    CloudHypervisor,
    /// Firecracker (ultra-dense KVM microVM on Linux).
    Firecracker,
    /// Full-featured QEMU/KVM backend (UEFI, VNC, serial console, virtio-blk).
    QemuKvm,
    /// Native Linux namespaces + cgroups v2 (zero-daemon micro-container).
    LinuxNamespace,
    /// Native fast OS sandbox (APFS clonefile / posix_spawn / vsock UDS — works everywhere).
    NativeSandbox,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::CloudHypervisor => f.write_str("cloud-hypervisor"),
            Self::Firecracker => f.write_str("firecracker"),
            Self::QemuKvm => f.write_str("qemu-kvm"),
            Self::LinuxNamespace => f.write_str("linux-namespace"),
            Self::NativeSandbox => f.write_str("native-sandbox"),
        }
    }
}

/// Process restart supervision policy for long-running Boxes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RestartPolicy {
    #[default]
    Never,
    OnFailure {
        max_retries: u32,
    },
    Always,
}

/// Seccomp-BPF enforcement mode for `LinuxNamespaceBackend`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SeccompMode {
    /// Denies 36 dangerous host/kernel-escape syscalls with `EPERM`.
    #[default]
    Denylist,
    /// Strict OCI-grade allowlist: blocks every syscall outside the permitted workload set.
    StrictAllowlist,
}

/// Complete declarative specification for a Cask Box.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BoxSpec {
    pub id: BoxId,
    pub profile: Profile,
    pub modules: ModuleSet,
    pub backend: BackendKind,
    pub resources: ResourceLimits,
    pub image: ImageSource,
    pub command: Vec<String>,
    pub workdir: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub volumes: Vec<VolumeMount>,
    pub network: NetworkSpec,
    pub wake: WakePolicy,
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub restart_policy: RestartPolicy,
    #[serde(default)]
    pub seccomp_mode: SeccompMode,
    #[serde(default)]
    pub user_uid: Option<u32>,
    #[serde(default)]
    pub user_gid: Option<u32>,
    #[serde(default)]
    pub extra_hosts: BTreeMap<String, Ipv4Addr>,
}

impl BoxSpec {
    /// Creates a new specification with profile-tuned defaults.
    ///
    /// # Example
    /// ```
    /// use cask_runtime::{BackendKind, BoxId, BoxSpec, Profile};
    ///
    /// let spec = BoxSpec::builder(Profile::Web)
    ///     .id(BoxId::new("api-1").unwrap())
    ///     .backend(BackendKind::NativeSandbox)
    ///     .command(["/bin/echo", "hello"])
    ///     .build()
    ///     .unwrap();
    /// assert_eq!(spec.id.as_str(), "api-1");
    /// assert_eq!(spec.profile, Profile::Web);
    /// ```
    pub fn builder(profile: Profile) -> BoxSpecBuilder {
        BoxSpecBuilder {
            spec: Self {
                id: BoxId::generate(),
                profile,
                modules: profile.default_modules(),
                backend: BackendKind::Auto,
                resources: profile.default_resources(),
                image: ImageSource::NativeHost,
                command: Vec::new(),
                workdir: None,
                env: BTreeMap::new(),
                volumes: Vec::new(),
                network: NetworkSpec::default(),
                wake: WakePolicy {
                    enabled: profile == Profile::Web,
                    ..WakePolicy::default()
                },
                labels: BTreeMap::new(),
                restart_policy: RestartPolicy::Never,
                seccomp_mode: SeccompMode::Denylist,
                user_uid: None,
                user_gid: None,
                extra_hosts: BTreeMap::new(),
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.resources.validate()?;
        if !self.modules.full_systemd_init
            && self.command.is_empty()
            && matches!(self.image, ImageSource::NativeHost)
        {
            return Err(CaskError::InvalidSpec(
                "command is required for NativeHost image when full_systemd_init is false"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fluent builder for constructing modular `BoxSpec` configurations.
#[must_use]
#[derive(Debug)]
pub struct BoxSpecBuilder {
    spec: BoxSpec,
}

impl BoxSpecBuilder {
    pub fn id(mut self, id: BoxId) -> Self {
        self.spec.id = id;
        self
    }

    pub fn backend(mut self, backend: BackendKind) -> Self {
        self.spec.backend = backend;
        self
    }

    pub fn modules(mut self, f: impl FnOnce(&mut ModuleSet)) -> Self {
        f(&mut self.spec.modules);
        self
    }

    pub fn resources(mut self, f: impl FnOnce(&mut ResourceLimits)) -> Self {
        f(&mut self.spec.resources);
        self
    }

    pub fn image(mut self, image: ImageSource) -> Self {
        self.spec.image = image;
        self
    }

    pub fn command<I, S>(mut self, cmd: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.spec.command = cmd.into_iter().map(Into::into).collect();
        self
    }

    pub fn workdir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.spec.workdir = Some(dir.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.spec.env.insert(key.into(), val.into());
        self
    }

    pub fn volume(mut self, volume: VolumeMount) -> Self {
        self.spec.volumes.push(volume);
        self
    }

    pub fn network(mut self, network: NetworkSpec) -> Self {
        self.spec.network = network;
        self
    }

    pub fn wake(mut self, policy: WakePolicy) -> Self {
        self.spec.wake = policy;
        self
    }

    pub fn label(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.spec.labels.insert(key.into(), val.into());
        self
    }

    pub fn restart_policy(mut self, policy: RestartPolicy) -> Self {
        self.spec.restart_policy = policy;
        self
    }

    pub fn seccomp_mode(mut self, mode: SeccompMode) -> Self {
        self.spec.seccomp_mode = mode;
        self
    }

    pub fn user(mut self, uid: u32, gid: u32) -> Self {
        self.spec.user_uid = Some(uid);
        self.spec.user_gid = Some(gid);
        self
    }

    pub fn extra_host(mut self, hostname: impl Into<String>, ip: Ipv4Addr) -> Self {
        self.spec.extra_hosts.insert(hostname.into(), ip);
        self
    }

    pub fn build(self) -> Result<BoxSpec> {
        self.spec.validate()?;
        Ok(self.spec)
    }
}

/// Runtime lifecycle state of a Box.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxState {
    Created,
    Running,
    Paused,
    Frozen,
    Stopped,
    Failed,
}

impl fmt::Display for BoxState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created => f.write_str("created"),
            Self::Running => f.write_str("running"),
            Self::Paused => f.write_str("paused"),
            Self::Frozen => f.write_str("frozen"),
            Self::Stopped => f.write_str("stopped"),
            Self::Failed => f.write_str("failed"),
        }
    }
}

/// Live runtime status and metadata of a Box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BoxStatus {
    pub id: BoxId,
    pub profile: Profile,
    pub backend: BackendKind,
    pub state: BoxState,
    pub pid: Option<u32>,
    pub ip_address: Option<Ipv4Addr>,
    pub rootfs_path: PathBuf,
    pub control_socket: PathBuf,
    pub created_at_ms: u64,
    pub started_at_ms: Option<u64>,
    pub boot_latency_us: Option<u64>,
    pub exit_code: Option<i32>,
}

/// Command execution request inside a running Box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecRequest {
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: Option<PathBuf>,
    pub timeout: Option<Duration>,
}

impl ExecRequest {
    pub fn new<I, S>(cmd: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            command: cmd.into_iter().map(Into::into).collect(),
            env: BTreeMap::new(),
            workdir: None,
            timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// Result of executing a command inside a Box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_us: u64,
}

/// Returns current UNIX timestamp in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Returns current UNIX timestamp in nanoseconds.
pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}
