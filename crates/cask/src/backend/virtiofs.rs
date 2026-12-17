use crate::error::{CaskError, Result};
use crate::spec::VolumeMount;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

/// Running `virtiofsd` sidecar process serving a shared host directory over vhost-user-fs.
#[derive(Debug)]
pub struct VirtioFsMount {
    pub tag: String,
    pub socket_path: PathBuf,
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub read_only: bool,
    child: Mutex<Child>,
}

impl VirtioFsMount {
    /// Returns the `cask.virtiofs=<tag>:<guest_path>` kernel cmdline mount directive.
    pub fn kernel_cmdline_arg(&self) -> String {
        format!("cask.virtiofs={}:{}", self.tag, self.guest_path.display())
    }

    /// Terminates this `virtiofsd` sidecar and removes its Unix socket file.
    pub async fn stop(&self) {
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Discovers the `virtiofsd` binary on the host.
pub fn discover_virtiofsd() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("virtiofsd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fixed in [
        "/usr/bin/virtiofsd",
        "/usr/libexec/virtiofsd",
        "/usr/lib/virtiofsd",
        "/usr/lib/qemu/virtiofsd",
    ] {
        let p = PathBuf::from(fixed);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Spawns `virtiofsd` sidecar daemons for every non-`direct_block` `VolumeMount`.
pub async fn spawn_virtiofs_sidecars(
    box_dir: &Path,
    volumes: &[VolumeMount],
) -> Result<Vec<VirtioFsMount>> {
    let fs_vols: Vec<&VolumeMount> = volumes.iter().filter(|v| !v.direct_block).collect();
    if fs_vols.is_empty() {
        return Ok(Vec::new());
    }

    let bin = discover_virtiofsd().ok_or_else(|| CaskError::BackendUnavailable {
        backend: "virtiofsd".to_owned(),
        reason: "virtiofsd binary not found in PATH or /usr/libexec/virtiofsd".to_owned(),
    })?;

    #[cfg(unix)]
    let is_root = {
        // SAFETY: POSIX geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    };
    #[cfg(not(unix))]
    let is_root = false;

    let mut mounts = Vec::with_capacity(fs_vols.len());
    for (idx, vol) in fs_vols.iter().enumerate() {
        let tag = sanitize_tag(&vol.name, idx);
        let socket_path = box_dir.join(format!("virtiofs-{tag}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        if !vol.host_path.exists() {
            std::fs::create_dir_all(&vol.host_path)?;
        }

        let mut cmd = Command::new(&bin);
        cmd.arg(format!("--socket-path={}", socket_path.display()))
            .arg(format!("--shared-dir={}", vol.host_path.display()))
            .arg("--cache=auto")
            .arg(if is_root {
                "--sandbox=namespace"
            } else {
                "--sandbox=none"
            })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                stop_virtiofs_sidecars(&mounts).await;
                return Err(CaskError::Process(format!(
                    "failed to spawn virtiofsd for tag '{tag}': {e}"
                )));
            }
        };

        let deadline = Instant::now() + Duration::from_secs(2);
        while !socket_path.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                stop_virtiofs_sidecars(&mounts).await;
                return Err(CaskError::Process(format!(
                    "virtiofsd for tag '{tag}' exited prematurely with {status}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                stop_virtiofs_sidecars(&mounts).await;
                return Err(CaskError::Timeout(Duration::from_secs(2)));
            }
            tokio::time::sleep(Duration::from_micros(500)).await;
        }

        mounts.push(VirtioFsMount {
            tag,
            socket_path,
            host_path: vol.host_path.clone(),
            guest_path: vol.guest_path.clone(),
            read_only: vol.read_only,
            child: Mutex::new(child),
        });
    }

    Ok(mounts)
}

/// Cleanly stops all `virtiofsd` sidecars and removes their sockets.
pub async fn stop_virtiofs_sidecars(mounts: &[VirtioFsMount]) {
    for mount in mounts {
        mount.stop().await;
    }
}

fn sanitize_tag(name: &str, idx: usize) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        format!("fs{idx}")
    } else {
        cleaned
    }
}
