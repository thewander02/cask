use crate::spec::BackendKind;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Copy-on-Write filesystem strategy detected on the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowStrategy {
    /// Linux ZFS dataset/zvol instant cloning.
    Zfs,
    /// macOS APFS `clonefile(2)` O(1) instant cloning.
    ApfsClonefile,
    /// Linux Btrfs/XFS `ioctl(FICLONE)` reflink cloning.
    LinuxReflink,
    /// Portable hardlink/sparse copy fallback.
    PortableCopy,
}

/// Probed capabilities of the local host machine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub total_memory_mb: u64,
    pub kvm_available: bool,
    pub apple_hypervisor_available: bool,
    pub cgroup_v2_available: bool,
    pub landlock_abi: Option<u32>,
    pub cloud_hypervisor_path: Option<PathBuf>,
    pub firecracker_path: Option<PathBuf>,
    pub qemu_path: Option<PathBuf>,
    pub virtiofsd_path: Option<PathBuf>,
    pub mkfs_ext4_path: Option<PathBuf>,
    pub ip_path: Option<PathBuf>,
    pub zfs_path: Option<PathBuf>,
    pub nft_path: Option<PathBuf>,
    pub docker_path: Option<PathBuf>,
    pub cow_strategy: CowStrategy,
    pub recommended_backend: BackendKind,
}

impl HostCapabilities {
    /// Probes the current host for hardware virtualization, VMM binaries, CoW storage, and tooling.
    pub fn probe(data_dir: &Path) -> Self {
        let os = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let cpu_cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let total_memory_mb = detect_total_memory_mb();

        let kvm_available = Path::new("/dev/kvm").exists();
        let cgroup_v2_available = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let landlock_abi = detect_landlock_abi();
        let apple_hypervisor_available = cfg!(target_os = "macos")
            && Command::new("sysctl")
                .args(["-n", "kern.hv_support"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .is_some_and(|s| s.trim() == "1");

        let cloud_hypervisor_path =
            find_in_path("cloud-hypervisor").or_else(|| find_local_tool("cloud-hypervisor"));
        let firecracker_path = find_in_path("firecracker");
        let qemu_path =
            find_in_path("qemu-system-x86_64").or_else(|| find_in_path("qemu-system-aarch64"));
        let virtiofsd_path = find_in_path("virtiofsd")
            .or_else(|| existing_file("/usr/libexec/virtiofsd"))
            .or_else(|| existing_file("/usr/lib/virtiofsd"));
        let mkfs_ext4_path = find_in_path("mkfs.ext4").or_else(|| find_in_path("mke2fs"));
        let ip_path = find_in_path("ip");
        let zfs_path = find_in_path("zfs");
        let nft_path = find_in_path("nft");
        let docker_path = find_in_path("docker");

        let cow_strategy = detect_cow_strategy(data_dir, zfs_path.is_some());

        let recommended_backend = if kvm_available && cloud_hypervisor_path.is_some() {
            BackendKind::CloudHypervisor
        } else if kvm_available && firecracker_path.is_some() {
            BackendKind::Firecracker
        } else if cfg!(target_os = "linux") {
            BackendKind::LinuxNamespace
        } else {
            BackendKind::NativeSandbox
        };

        Self {
            os,
            arch,
            cpu_cores,
            total_memory_mb,
            kvm_available,
            apple_hypervisor_available,
            cgroup_v2_available,
            landlock_abi,
            cloud_hypervisor_path,
            firecracker_path,
            qemu_path,
            virtiofsd_path,
            mkfs_ext4_path,
            ip_path,
            zfs_path,
            nft_path,
            docker_path,
            cow_strategy,
            recommended_backend,
        }
    }
}

fn existing_file(path: &str) -> Option<PathBuf> {
    let p = PathBuf::from(path);
    p.is_file().then_some(p)
}

#[cfg(target_os = "linux")]
fn detect_landlock_abi() -> Option<u32> {
    // SYS_landlock_create_ruleset = 444 on x86_64/aarch64; LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
    // SAFETY: read-only kernel ABI probe with NULL attr and size 0.
    let abi = unsafe { libc::syscall(444, 0usize, 0usize, 1u32) };
    u32::try_from(abi).ok().filter(|&v| v > 0)
}

#[cfg(not(target_os = "linux"))]
fn detect_landlock_abi() -> Option<u32> {
    None
}

fn find_local_tool(binary: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(".cask-local/bin").join(binary),
        PathBuf::from("/usr/local/bin").join(binary),
    ];
    candidates.into_iter().find(|c| c.is_file())
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn detect_cow_strategy(data_dir: &Path, has_zfs: bool) -> CowStrategy {
    if cfg!(target_os = "macos") {
        // APFS is standard on macOS volumes; verified dynamically in storage::cow.
        return CowStrategy::ApfsClonefile;
    }
    if cfg!(target_os = "linux") {
        if has_zfs && data_dir.to_string_lossy().contains("zfs") {
            return CowStrategy::Zfs;
        }
        return CowStrategy::LinuxReflink;
    }
    CowStrategy::PortableCopy
}

#[cfg(target_os = "macos")]
fn detect_total_memory_mb() -> u64 {
    let mut mem: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    // SAFETY: valid sysctl call querying 64-bit hardware memory size.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            (&raw mut mem).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        mem / (1024 * 1024)
    } else {
        0
    }
}

#[cfg(target_os = "linux")]
fn detect_total_memory_mb() -> u64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return kb / 1024;
            }
        }
    }
    0
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn detect_total_memory_mb() -> u64 {
    0
}
