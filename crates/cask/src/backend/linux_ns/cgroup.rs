//! Linux cgroups v2 lifecycle, pooling, and live telemetry helpers.

use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Live Linux cgroups v2 resource utilization snapshot for a running Box.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CgroupMetrics {
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: u64,
    pub oom_kills: u64,
    pub cpu_usage_us: u64,
    pub pids_current: u64,
    pub pids_max: u64,
    pub cgroup_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub(super) struct CgroupSlot {
    pub(super) dir: PathBuf,
    pub(super) mem_bytes: u64,
    pub(super) max_pids: u32,
    pub(super) quota_us: u64,
    #[cfg(target_os = "linux")]
    pub(super) procs_fd: Option<Arc<std::os::fd::OwnedFd>>,
    #[cfg(target_os = "linux")]
    pub(super) kill_fd: Option<Arc<std::os::fd::OwnedFd>>,
}

#[cfg(target_os = "linux")]
impl CgroupSlot {
    pub(super) fn open_cached_fds(
        dir: &Path,
    ) -> (
        Option<Arc<std::os::fd::OwnedFd>>,
        Option<Arc<std::os::fd::OwnedFd>>,
    ) {
        use std::os::fd::OwnedFd;
        let open_wo = |name: &str| -> Option<Arc<OwnedFd>> {
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.join(name))
                .ok()
                .map(|f| Arc::new(OwnedFd::from(f)))
        };
        (open_wo("cgroup.procs"), open_wo("cgroup.kill"))
    }

    pub(super) fn assign_pid(&self, pid: u32) {
        use std::os::fd::AsRawFd;
        let mut buf = [0u8; 16];
        let s = format_u32_buf(pid, &mut buf);
        if let Some(ref fd) = self.procs_fd {
            // SAFETY: writing ASCII PID bytes to open cgroup.procs FD at offset 0.
            let n = unsafe { libc::pwrite(fd.as_raw_fd(), s.as_ptr().cast(), s.len(), 0) };
            if n >= 0 {
                return;
            }
        }
        let _ = std::fs::write(self.dir.join("cgroup.procs"), s);
    }

    pub(super) fn kill_all(&self) {
        use std::os::fd::AsRawFd;
        if let Some(ref fd) = self.kill_fd {
            // SAFETY: writing "1" to open cgroup.kill FD at offset 0.
            let n = unsafe { libc::pwrite(fd.as_raw_fd(), b"1".as_ptr().cast(), 1, 0) };
            if n >= 0 {
                return;
            }
        }
        let _ = std::fs::write(self.dir.join("cgroup.kill"), b"1");
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn format_u32_buf(mut v: u32, buf: &mut [u8; 16]) -> &[u8] {
    let mut i = buf.len();
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
        return &buf[i..];
    }
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &buf[i..]
}

/// Creates and configures a cgroups v2 directory (`memory.max`, `pids.max`, `cpu.max`, `io.weight`),
/// working both as root (`/sys/fs/cgroup/cask/<id>`) and rootless under the delegated systemd user slice.
#[cfg(target_os = "linux")]
pub(super) fn setup_cgroup_v2(box_id: &str, res: &crate::spec::ResourceLimits) -> Option<PathBuf> {
    let (parent, has_io) = resolve_writable_cgroup_parent()?;
    let cg_dir = parent.join(box_id);
    if std::fs::create_dir(&cg_dir).is_err() {
        std::fs::create_dir_all(&cg_dir).ok()?;
    }

    let mem_bytes = res.memory_mb * 1024 * 1024;
    let _ = std::fs::write(cg_dir.join("memory.max"), mem_bytes.to_string());
    let _ = std::fs::write(cg_dir.join("pids.max"), res.max_pids.to_string());
    let quota_us = u64::from(res.vcpus) * 100_000;
    let _ = std::fs::write(cg_dir.join("cpu.max"), format!("{quota_us} 100000"));
    if has_io {
        let _ = std::fs::write(
            cg_dir.join("io.weight"),
            res.io_weight.clamp(1, 10000).to_string(),
        );
    }
    Some(cg_dir)
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_writable_cgroup_parent() -> Option<(PathBuf, bool)> {
    static CACHED_PARENT: std::sync::OnceLock<Option<(PathBuf, bool)>> = std::sync::OnceLock::new();
    CACHED_PARENT
        .get_or_init(|| {
            // SAFETY: POSIX geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            let candidates = if euid == 0 {
                vec![PathBuf::from("/sys/fs/cgroup/cask")]
            } else {
                vec![
                    PathBuf::from(format!(
                        "/sys/fs/cgroup/user.slice/user-{euid}.slice/user@{euid}.service/app.slice/cask"
                    )),
                    PathBuf::from(format!(
                        "/sys/fs/cgroup/user.slice/user-{euid}.slice/user@{euid}.service/cask"
                    )),
                ]
            };

            for base in candidates {
                if std::fs::create_dir_all(&base).is_ok() {
                    // Enable cpu/memory/pids controllers for child cgroups (best-effort).
                    let _ =
                        std::fs::write(base.join("cgroup.subtree_control"), "+cpu +memory +pids");
                    let controllers =
                        std::fs::read_to_string(base.join("cgroup.controllers")).unwrap_or_default();
                    let has_io = controllers.split_whitespace().any(|c| c == "io");
                    return Some((base, has_io));
                }
            }
            None
        })
        .clone()
}

#[cfg(target_os = "linux")]
pub(super) fn read_cgroup_dir_metrics(cg: &Path) -> CgroupMetrics {
    let parse_u64 = |name: &str| -> u64 {
        std::fs::read_to_string(cg.join(name))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let cpu_usage_us = std::fs::read_to_string(cg.join("cpu.stat"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("usage_usec ")?.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    let oom_kills = std::fs::read_to_string(cg.join("memory.events"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("oom_kill ")?.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    CgroupMetrics {
        memory_current_bytes: parse_u64("memory.current"),
        memory_peak_bytes: parse_u64("memory.peak"),
        oom_kills,
        cpu_usage_us,
        pids_current: parse_u64("pids.current"),
        pids_max: parse_u64("pids.max"),
        cgroup_path: Some(cg.to_path_buf()),
    }
}
