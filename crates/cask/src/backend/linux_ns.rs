use crate::backend::{BoxBackend, LaunchContext, StartedBox};
use crate::error::{CaskError, Result};
#[cfg(target_os = "linux")]
use crate::protocol::LogStreamKind;
use crate::spec::{BackendKind, BoxId, ExecRequest, ExecResult};
#[cfg(target_os = "linux")]
use crate::spec::{SeccompMode, VolumeMount};
use async_trait::async_trait;
#[cfg(target_os = "linux")]
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::process::Child;
use tokio::sync::Mutex;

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
struct CgroupSlot {
    dir: PathBuf,
    mem_bytes: u64,
    max_pids: u32,
    quota_us: u64,
}

#[derive(Debug)]
struct NsInstance {
    cgroup_slot: Option<CgroupSlot>,
    box_dir: PathBuf,
    rootfs_path: PathBuf,
    pivot_rootfs: bool,
    isolate_net: bool,
    env: RwLock<BTreeMap<String, String>>,
    workdir: Option<PathBuf>,
    resources: crate::spec::ResourceLimits,
    log_ring: Arc<crate::telemetry::LogRingBuffer>,
    child: Mutex<Child>,
}

/// Zero-daemon Linux Namespace + `pivot_root` + in-RAM `overlayfs` + `setns(2)` live exec +
/// recycled cgroups v2 pool + Landlock LSM + 36-syscall seccomp-BPF micro-container backend.
#[derive(Debug, Default)]
pub struct LinuxNamespaceBackend {
    instances: DashMap<BoxId, Arc<NsInstance>>,
    cgroup_pool: parking_lot::Mutex<Vec<CgroupSlot>>,
}

impl Drop for LinuxNamespaceBackend {
    fn drop(&mut self) {
        let slots = std::mem::take(self.cgroup_pool.get_mut());
        for slot in slots {
            let _ = std::fs::remove_dir(slot.dir);
        }
    }
}

impl LinuxNamespaceBackend {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "linux")]
    fn acquire_cgroup_slot(
        &self,
        box_id: &str,
        res: &crate::spec::ResourceLimits,
    ) -> Option<CgroupSlot> {
        let mem_bytes = res.memory_mb * 1024 * 1024;
        let quota_us = u64::from(res.vcpus) * 100_000;
        if let Some(mut slot) = self.cgroup_pool.lock().pop() {
            if slot.dir.is_dir() {
                if slot.mem_bytes != mem_bytes {
                    let _ = std::fs::write(slot.dir.join("memory.max"), mem_bytes.to_string());
                    slot.mem_bytes = mem_bytes;
                }
                if slot.max_pids != res.max_pids {
                    let _ = std::fs::write(slot.dir.join("pids.max"), res.max_pids.to_string());
                    slot.max_pids = res.max_pids;
                }
                if slot.quota_us != quota_us {
                    let _ = std::fs::write(slot.dir.join("cpu.max"), format!("{quota_us} 100000"));
                    slot.quota_us = quota_us;
                }
                return Some(slot);
            }
        }
        let dir = setup_cgroup_v2(box_id, res)?;
        Some(CgroupSlot {
            dir,
            mem_bytes,
            max_pids: res.max_pids,
            quota_us,
        })
    }

    /// Reads live cgroups v2 memory, CPU, and PID telemetry for an active Box.
    #[cfg(target_os = "linux")]
    pub fn read_cgroup_metrics(&self, id: &BoxId) -> Option<CgroupMetrics> {
        let cg = self
            .instances
            .get(id)
            .and_then(|inst| inst.cgroup_slot.as_ref().map(|s| s.dir.clone()))
            .or_else(|| {
                let (parent, _) = resolve_writable_cgroup_parent()?;
                let p = parent.join(id.as_str());
                p.is_dir().then_some(p)
            })?;
        Some(read_cgroup_dir_metrics(&cg))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_cgroup_metrics(&self, _id: &BoxId) -> Option<CgroupMetrics> {
        None
    }

    /// Non-blockingly checks if the tracked container process has exited and returns its exit code.
    pub async fn try_wait_exit(&self, id: &BoxId) -> Option<i32> {
        let inst = self.instances.get(id)?.clone();
        let mut child = inst.child.lock().await;
        match child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            _ => None,
        }
    }

    /// Executes a command inside an isolated Linux namespace + `pivot_root` + seccomp-BPF sandbox
    /// for a reconciled Box (enters the running container's live namespaces via `setns(2)` when alive).
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn exec_isolated(
        id: &BoxId,
        live_pid: Option<u32>,
        box_dir: &Path,
        rootfs_path: &Path,
        base_env: &BTreeMap<String, String>,
        default_workdir: Option<&Path>,
        resources: &crate::spec::ResourceLimits,
        isolate_net: bool,
        req: ExecRequest,
    ) -> Result<ExecResult> {
        Self::exec_isolated_with_mounts(
            id,
            live_pid,
            box_dir,
            rootfs_path,
            base_env,
            default_workdir,
            resources,
            isolate_net,
            &[],
            req,
        )
        .await
    }

    /// Like `exec_isolated`, additionally bind-mounting `volumes` inside the pivoted rootfs
    /// (used by BuildKit-compatible `RUN --mount=type=cache|secret` steps).
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn exec_isolated_with_mounts(
        id: &BoxId,
        live_pid: Option<u32>,
        box_dir: &Path,
        rootfs_path: &Path,
        base_env: &BTreeMap<String, String>,
        default_workdir: Option<&Path>,
        resources: &crate::spec::ResourceLimits,
        isolate_net: bool,
        volumes: &[crate::spec::VolumeMount],
        req: ExecRequest,
    ) -> Result<ExecResult> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Stdio;
        use tokio::process::Command;

        let start = Instant::now();
        let program = req
            .command
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("exec command cannot be empty".to_owned()))?;
        let args = &req.command[1..];

        let mut merged_env = base_env.clone();
        merged_env.extend(req.env);

        let pivot_rootfs = is_pivotable_rootfs(rootfs_path);
        if pivot_rootfs && !merged_env.contains_key("PATH") {
            merged_env.insert(
                "PATH".to_owned(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
            );
        }
        let max_pids = resources.max_pids;
        let memory_bytes = resources.memory_mb * 1024 * 1024;
        let workdir_opt = req.workdir.as_deref().or(default_workdir);
        let ns_fds = live_pid.and_then(OwnedNsFds::open);

        let _ = static_landlock_path_fds();
        // SAFETY: POSIX geteuid/getegid have no preconditions.
        let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {owner_uid} 1\n");
        let gid_map = format!("0 {group_id} 1\n");
        let hostname = id.as_str().as_bytes().to_vec();
        let overlay_plan = if ns_fds.is_none() {
            prepare_tmpfs_overlay(rootfs_path)
        } else {
            None
        };
        let bind_mounts = if pivot_rootfs && ns_fds.is_none() {
            prepare_bind_mounts(volumes)?
        } else {
            Vec::new()
        };
        let rootfs_c = CString::new(rootfs_path.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("rootfs path contains NUL byte".to_owned()))?;
        let box_dir_c = CString::new(box_dir.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("box_dir path contains NUL byte".to_owned()))?;
        let workdir_c = workdir_opt
            .and_then(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .or_else(|| pivot_rootfs.then(|| CString::new("/").unwrap()));

        let mut cmd = Command::new(program);
        cmd.args(args)
            .envs(&merged_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !pivot_rootfs && ns_fds.is_none() {
            if let Some(wd) = workdir_opt {
                cmd.current_dir(wd);
            }
        }

        // SAFETY: async-signal-safe hook entering live container namespaces via `setns(2)`
        // or falling back to matching `unshare + pivot_root + Landlock + seccomp-BPF`.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(ref fds) = ns_fds {
                    enter_existing_namespaces(
                        fds,
                        workdir_c.as_deref(),
                        if pivot_rootfs { None } else { Some(&box_dir_c) },
                        max_pids,
                        memory_bytes,
                    )
                } else {
                    apply_linux_isolation(
                        owner_uid,
                        &uid_map,
                        &gid_map,
                        &hostname,
                        if pivot_rootfs { Some(&rootfs_c) } else { None },
                        overlay_plan.as_ref(),
                        &bind_mounts,
                        if pivot_rootfs { None } else { Some(&box_dir_c) },
                        isolate_net,
                        None,
                        None,
                        max_pids,
                        memory_bytes,
                        SeccompMode::Denylist,
                    )
                }
            });
        }

        let out = if let Some(timeout) = req.timeout {
            tokio::time::timeout(timeout, cmd.output())
                .await
                .map_err(|_| CaskError::Timeout(timeout))??
        } else {
            cmd.output().await?
        };

        Ok(ExecResult {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: out.stdout,
            stderr: out.stderr,
            duration_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[async_trait]
impl BoxBackend for LinuxNamespaceBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::LinuxNamespace
    }

    fn is_available(&self) -> bool {
        cfg!(target_os = "linux")
    }

    #[cfg(target_os = "linux")]
    async fn start(&self, ctx: LaunchContext) -> Result<StartedBox> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Stdio;
        use tokio::io::AsyncReadExt;
        use tokio::process::Command;

        let _ = static_landlock_path_fds();
        let start = Instant::now();
        let cgroup_slot = self.acquire_cgroup_slot(ctx.spec.id.as_str(), &ctx.spec.resources);

        let program = ctx
            .spec
            .command
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("empty command".to_owned()))?;
        let args = &ctx.spec.command[1..];

        // Determine if `rootfs_path` is a complete Linux rootfs eligible for `pivot_root(2)`.
        let pivot_rootfs = is_pivotable_rootfs(&ctx.rootfs_path);
        let isolate_net = !ctx.spec.network.public_egress;

        // Pre-allocate all C strings and IDs outside `pre_exec` so the fork hook is 100% async-signal-safe.
        let _ = static_landlock_path_fds();
        // SAFETY: POSIX geteuid/getegid have no preconditions.
        let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {owner_uid} 1\n");
        let gid_map = format!("0 {group_id} 1\n");
        let hostname = ctx.spec.id.as_str().as_bytes().to_vec();
        let rootfs_c = CString::new(ctx.rootfs_path.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("rootfs path contains NUL byte".to_owned()))?;
        let box_dir_c = CString::new(ctx.box_dir.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("box_dir path contains NUL byte".to_owned()))?;
        let overlay_plan = prepare_tmpfs_overlay(&ctx.rootfs_path);
        let mut bind_mounts = if pivot_rootfs {
            prepare_bind_mounts(&ctx.spec.volumes)?
        } else {
            Vec::new()
        };
        // Inject `/etc/hosts` when extra_hosts are configured for pivoted containers.
        if pivot_rootfs && !ctx.spec.extra_hosts.is_empty() {
            let mut hosts_body = format!("127.0.0.1 localhost {}\n::1 localhost\n", ctx.spec.id);
            for (h, ip) in &ctx.spec.extra_hosts {
                use std::fmt::Write as _;
                let _ = writeln!(hosts_body, "{ip} {h}");
            }
            let hosts_file = ctx.box_dir.join("hosts");
            if std::fs::write(&hosts_file, hosts_body).is_ok() {
                if let (Ok(hc), Ok(gc)) = (
                    CString::new(hosts_file.as_os_str().as_bytes()),
                    CString::new("etc/hosts"),
                ) {
                    bind_mounts.push(BindMountPlan {
                        host_c: hc,
                        guest_rel_c: gc,
                        read_only: true,
                        is_file: true,
                    });
                }
            }
        }
        let max_pids = ctx.spec.resources.max_pids;
        let memory_bytes = ctx.spec.resources.memory_mb * 1024 * 1024;
        let seccomp_mode = ctx.spec.seccomp_mode;
        let run_user_id = ctx.spec.user_uid;
        let run_group_id = ctx.spec.user_gid;

        let mut cmd = Command::new(program);
        cmd.args(args)
            .envs(&ctx.spec.env)
            .env("CASK_BOX_ID", ctx.spec.id.as_str())
            .env("CASK_PROFILE", ctx.spec.profile.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if pivot_rootfs && !ctx.spec.env.contains_key("PATH") {
            cmd.env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            );
        }

        if let Some(wd) = &ctx.spec.workdir {
            if !pivot_rootfs {
                cmd.current_dir(wd);
            }
        }

        // SAFETY: closure runs between fork and exec using only raw Linux syscalls and pre-allocated buffers.
        unsafe {
            cmd.pre_exec(move || {
                apply_linux_isolation(
                    owner_uid,
                    &uid_map,
                    &gid_map,
                    &hostname,
                    if pivot_rootfs { Some(&rootfs_c) } else { None },
                    overlay_plan.as_ref(),
                    &bind_mounts,
                    if pivot_rootfs { None } else { Some(&box_dir_c) },
                    isolate_net,
                    run_user_id,
                    run_group_id,
                    max_pids,
                    memory_bytes,
                    seccomp_mode,
                )
            });
        }

        let mut child = cmd.spawn()?;
        let pid = child.id();
        if let (Some(ref slot), Some(p)) = (&cgroup_slot, pid) {
            let _ = std::fs::write(slot.dir.join("cgroup.procs"), p.to_string());
        }

        // Stream stdout/stderr straight into the Box's binary LogRingBuffer.
        if let Some(mut stdout) = child.stdout.take() {
            let ring = Arc::clone(&ctx.log_ring);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = stdout.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    ring.push(
                        crate::now_ns(),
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
                        crate::now_ns(),
                        LogStreamKind::Stderr,
                        Bytes::copy_from_slice(&buf[..n]),
                    );
                }
            });
        }

        self.instances.insert(
            ctx.spec.id.clone(),
            Arc::new(NsInstance {
                cgroup_slot,
                box_dir: ctx.box_dir,
                rootfs_path: ctx.rootfs_path,
                pivot_rootfs,
                isolate_net,
                env: RwLock::new(ctx.spec.env),
                workdir: ctx.spec.workdir,
                resources: ctx.spec.resources,
                log_ring: ctx.log_ring,
                child: Mutex::new(child),
            }),
        );

        Ok(StartedBox {
            backend: BackendKind::LinuxNamespace,
            pid,
            boot_latency_us: start.elapsed().as_micros() as u64,
        })
    }

    #[cfg(not(target_os = "linux"))]
    async fn start(&self, _ctx: LaunchContext) -> Result<StartedBox> {
        let _ = Instant::now();
        Err(CaskError::BackendUnavailable {
            backend: "linux-namespace".to_owned(),
            reason: "Linux namespaces require a Linux host".to_owned(),
        })
    }

    #[cfg(target_os = "linux")]
    async fn exec(&self, id: &BoxId, req: ExecRequest) -> Result<ExecResult> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Stdio;
        use tokio::process::Command;

        let start = Instant::now();
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();

        let program = req
            .command
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("exec command cannot be empty".to_owned()))?;
        let args = &req.command[1..];

        let mut merged_env = inst.env.read().clone();
        merged_env.extend(req.env);
        if inst.pivot_rootfs && !merged_env.contains_key("PATH") {
            merged_env.insert(
                "PATH".to_owned(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
            );
        }

        let live_pid = {
            let child = inst.child.lock().await;
            child.id()
        };
        let mut ns_fds = live_pid.and_then(OwnedNsFds::open);
        if ns_fds.is_none() {
            if let Some(p) = live_pid {
                // Brief wait if `exec` raced immediately after `start` before child finished `unshare`.
                for _ in 0..20 {
                    tokio::time::sleep(std::time::Duration::from_micros(250)).await;
                    ns_fds = OwnedNsFds::open(p);
                    if ns_fds.is_some() {
                        break;
                    }
                }
            }
        }

        let _ = static_landlock_path_fds();
        // SAFETY: POSIX geteuid/getegid have no preconditions.
        let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {owner_uid} 1\n");
        let gid_map = format!("0 {group_id} 1\n");
        let hostname = id.as_str().as_bytes().to_vec();
        let overlay_plan = if ns_fds.is_none() {
            prepare_tmpfs_overlay(&inst.rootfs_path)
        } else {
            None
        };
        let rootfs_c = CString::new(inst.rootfs_path.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("rootfs path contains NUL byte".to_owned()))?;
        let box_dir_c = CString::new(inst.box_dir.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("box_dir path contains NUL byte".to_owned()))?;
        let pivot_rootfs = inst.pivot_rootfs;
        let isolate_net = inst.isolate_net;
        let max_pids = inst.resources.max_pids;
        let memory_bytes = inst.resources.memory_mb * 1024 * 1024;
        let workdir_opt = req.workdir.or_else(|| inst.workdir.clone());
        let workdir_c = workdir_opt
            .as_deref()
            .and_then(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .or_else(|| pivot_rootfs.then(|| CString::new("/").unwrap()));

        let mut cmd = Command::new(program);
        cmd.args(args)
            .envs(&merged_env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !pivot_rootfs && ns_fds.is_none() {
            if let Some(wd) = &workdir_opt {
                cmd.current_dir(wd);
            }
        }

        // SAFETY: async-signal-safe hook entering live container namespaces via `setns(2)`
        // or falling back to matching `unshare + pivot_root + Landlock + seccomp-BPF`.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(ref fds) = ns_fds {
                    enter_existing_namespaces(
                        fds,
                        workdir_c.as_deref(),
                        if pivot_rootfs { None } else { Some(&box_dir_c) },
                        max_pids,
                        memory_bytes,
                    )
                } else {
                    apply_linux_isolation(
                        owner_uid,
                        &uid_map,
                        &gid_map,
                        &hostname,
                        if pivot_rootfs { Some(&rootfs_c) } else { None },
                        overlay_plan.as_ref(),
                        &[],
                        if pivot_rootfs { None } else { Some(&box_dir_c) },
                        isolate_net,
                        None,
                        None,
                        max_pids,
                        memory_bytes,
                        SeccompMode::Denylist,
                    )
                }
            });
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
                crate::now_ns(),
                LogStreamKind::Stdout,
                Bytes::copy_from_slice(&out.stdout),
            );
        }
        if !out.stderr.is_empty() {
            inst.log_ring.push(
                crate::now_ns(),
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

    #[cfg(not(target_os = "linux"))]
    async fn exec(&self, id: &BoxId, _req: ExecRequest) -> Result<ExecResult> {
        if !self.instances.contains_key(id) {
            return Err(CaskError::BoxNotFound(id.to_string()));
        }
        Err(CaskError::BackendUnavailable {
            backend: "linux-namespace".to_owned(),
            reason: "Linux namespaces require a Linux host".to_owned(),
        })
    }

    async fn inject_secrets(&self, id: &BoxId, secrets: BTreeMap<String, String>) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
        inst.env.write().extend(secrets);
        Ok(())
    }

    async fn pause(&self, id: &BoxId) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();
        if let Some(ref slot) = inst.cgroup_slot {
            if std::fs::write(slot.dir.join("cgroup.freeze"), "1").is_ok() {
                return Ok(());
            }
        }
        let child = inst.child.lock().await;
        if let Some(pid) = child.id() {
            // SAFETY: valid POSIX SIGSTOP signal to owned child PID.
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
        if let Some(ref slot) = inst.cgroup_slot {
            if std::fs::write(slot.dir.join("cgroup.freeze"), "0").is_ok() {
                return Ok(());
            }
        }
        let child = inst.child.lock().await;
        if let Some(pid) = child.id() {
            // SAFETY: valid POSIX SIGCONT signal to owned child PID.
            unsafe {
                libc::kill(pid.cast_signed(), libc::SIGCONT);
            }
        }
        Ok(())
    }

    async fn resize_memory(&self, id: &BoxId, memory_mb: u64) -> Result<()> {
        let inst = self
            .instances
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?;
        if let Some(ref slot) = inst.cgroup_slot {
            let _ = std::fs::write(
                slot.dir.join("memory.max"),
                (memory_mb * 1024 * 1024).to_string(),
            );
        }
        Ok(())
    }

    async fn stop(&self, id: &BoxId) -> Result<Option<i32>> {
        let Some(inst) = self.instances.get(id).map(|r| r.clone()) else {
            return Ok(None);
        };
        let mut child = inst.child.lock().await;
        if let Ok(Some(status)) = child.try_wait() {
            return Ok(status.code());
        }
        if let Some(ref slot) = inst.cgroup_slot {
            // Atomic kernel cgroup v2 kill tears down every descendant process at once.
            let _ = std::fs::write(slot.dir.join("cgroup.kill"), "1");
        }
        if let Some(pid) = child.id() {
            // SAFETY: send SIGKILL to child process group so no sub-processes leak.
            unsafe {
                libc::kill(-pid.cast_signed(), libc::SIGKILL);
            }
        }
        let _ = child.kill().await;
        let status = child.wait().await.ok();
        Ok(status.and_then(|s| s.code()))
    }

    async fn destroy(&self, id: &BoxId) -> Result<()> {
        let _ = self.stop(id).await;
        if let Some((_, inst)) = self.instances.remove(id) {
            if let Some(ref slot) = inst.cgroup_slot {
                let mut pool = self.cgroup_pool.lock();
                if pool.len() < 64 {
                    pool.push(slot.clone());
                } else {
                    drop(pool);
                    let _ = std::fs::remove_dir(&slot.dir);
                }
            }
        }
        Ok(())
    }
}

/// Checks if `rootfs_path` looks like an unpacked Linux OCI root filesystem (or O(1) overlay mount)
/// ready for `pivot_root(2)`.
#[cfg(target_os = "linux")]
fn is_pivotable_rootfs(rootfs_path: &Path) -> bool {
    let has_bins = |p: &Path| {
        p.is_dir()
            && (p.join("bin").is_dir() || p.join("usr/bin").is_dir() || p.join("sbin").is_dir())
    };
    if has_bins(rootfs_path) {
        return true;
    }
    if let Some(lower) = read_overlay_lower(rootfs_path) {
        return has_bins(&lower);
    }
    false
}

#[cfg(target_os = "linux")]
struct TmpfsOverlayPlan {
    base: std::ffi::CString,
    upper: std::ffi::CString,
    work: std::ffi::CString,
    merged: std::ffi::CString,
    opts_user: std::ffi::CString,
    opts_root: std::ffi::CString,
}

#[cfg(target_os = "linux")]
fn read_overlay_lower(rootfs_path: &Path) -> Option<PathBuf> {
    if rootfs_path.file_name().and_then(|n| n.to_str()) != Some("overlay") {
        return None;
    }
    let box_dir = rootfs_path.parent()?;
    let lower_raw = std::fs::read_to_string(box_dir.join("overlay.lower")).ok()?;
    let lower = PathBuf::from(lower_raw.trim());
    lower.is_dir().then_some(lower)
}

#[cfg(target_os = "linux")]
fn prepare_tmpfs_overlay(rootfs_path: &Path) -> Option<TmpfsOverlayPlan> {
    use std::ffi::CString;
    let lower = read_overlay_lower(rootfs_path)?;
    let _ = std::fs::create_dir_all(rootfs_path);
    let base_str = rootfs_path.display().to_string();
    let upper_str = format!("{base_str}/u");
    let work_str = format!("{base_str}/w");
    let merged_str = format!("{base_str}/m");
    let opts_user = format!(
        "lowerdir={},upperdir={upper_str},workdir={work_str},userxattr",
        lower.display()
    );
    let opts_root = format!(
        "lowerdir={},upperdir={upper_str},workdir={work_str}",
        lower.display()
    );
    Some(TmpfsOverlayPlan {
        base: CString::new(base_str).ok()?,
        upper: CString::new(upper_str).ok()?,
        work: CString::new(work_str).ok()?,
        merged: CString::new(merged_str).ok()?,
        opts_user: CString::new(opts_user).ok()?,
        opts_root: CString::new(opts_root).ok()?,
    })
}

/// Creates and configures a cgroups v2 directory (`memory.max`, `pids.max`, `cpu.max`, `io.weight`),
/// working both as root (`/sys/fs/cgroup/cask/<id>`) and rootless under the delegated systemd user slice.
#[cfg(target_os = "linux")]
fn setup_cgroup_v2(box_id: &str, res: &crate::spec::ResourceLimits) -> Option<PathBuf> {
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
fn resolve_writable_cgroup_parent() -> Option<(PathBuf, bool)> {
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
fn read_cgroup_dir_metrics(cg: &Path) -> CgroupMetrics {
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

/// Pre-opened `/proc/<pid>/ns/*` file descriptors for zero-overhead `setns(2)` entry into a live container.
#[cfg(target_os = "linux")]
struct OwnedNsFds {
    entries: [(libc::c_int, libc::c_int); 5],
    len: usize,
}

#[cfg(target_os = "linux")]
impl OwnedNsFds {
    fn open(pid: u32) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        // Verify the target has actually unshared its mount namespace (not still in host mnt ns).
        let self_mnt = std::fs::metadata("/proc/self/ns/mnt").ok()?.ino();
        let target_mnt = std::fs::metadata(format!("/proc/{pid}/ns/mnt")).ok()?.ino();
        if self_mnt == target_mnt {
            return None;
        }
        let self_user = std::fs::metadata("/proc/self/ns/user").ok()?.ino();
        let target_user = std::fs::metadata(format!("/proc/{pid}/ns/user"))
            .ok()?
            .ino();
        let self_net = std::fs::metadata("/proc/self/ns/net").ok()?.ino();
        let target_net = std::fs::metadata(format!("/proc/{pid}/ns/net"))
            .ok()
            .map(|m| m.ino());

        let mut entries = [(-1, 0); 5];
        let mut len = 0usize;

        let mut push_ns = |name: &str, flag: libc::c_int| -> bool {
            let Ok(cpath) = std::ffi::CString::new(format!("/proc/{pid}/ns/{name}")) else {
                return false;
            };
            // SAFETY: opening `/proc/<pid>/ns/*` with O_RDONLY | O_CLOEXEC.
            let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return false;
            }
            entries[len] = (fd, flag);
            len += 1;
            true
        };

        // Enter user namespace FIRST when distinct so we gain capabilities for mnt/uts/ipc/net.
        if target_user != self_user && !push_ns("user", libc::CLONE_NEWUSER) {
            return None;
        }
        if !push_ns("mnt", libc::CLONE_NEWNS)
            || !push_ns("uts", libc::CLONE_NEWUTS)
            || !push_ns("ipc", libc::CLONE_NEWIPC)
        {
            for &(fd, _) in &entries[..len] {
                if fd >= 0 {
                    // SAFETY: closing just-opened namespace FDs on partial failure.
                    unsafe {
                        libc::close(fd);
                    }
                }
            }
            return None;
        }
        if target_net.is_some_and(|ino| ino != self_net) {
            let _ = push_ns("net", libc::CLONE_NEWNET);
        }

        Some(Self { entries, len })
    }
}

#[cfg(target_os = "linux")]
impl Drop for OwnedNsFds {
    fn drop(&mut self) {
        for &(fd, _) in &self.entries[..self.len] {
            if fd >= 0 {
                // SAFETY: closing owned namespace file descriptors.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

/// Async-signal-safe `setns(2)` hook entering a running container's live namespaces.
#[cfg(target_os = "linux")]
fn enter_existing_namespaces(
    fds: &OwnedNsFds,
    workdir: Option<&std::ffi::CStr>,
    landlock_rw_dir: Option<&std::ffi::CStr>,
    max_pids: u32,
    memory_bytes: u64,
) -> std::io::Result<()> {
    // SAFETY: standard POSIX setpgid in freshly forked child before exec.
    unsafe {
        let _ = libc::setpgid(0, 0);
    }
    for &(fd, flag) in &fds.entries[..fds.len] {
        // SAFETY: valid pre-opened namespace FD and matching CLONE_NEW* flag.
        if unsafe { libc::setns(fd, flag) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(wd) = workdir {
        // SAFETY: valid pre-allocated CStr workdir inside target mount namespace.
        let _ = unsafe { libc::chdir(wd.as_ptr()) };
    }
    apply_rlimits(max_pids, memory_bytes);
    // SAFETY: PR_SET_NO_NEW_PRIVS is required before Landlock and seccomp installation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
        if let Some(rw) = landlock_rw_dir {
            apply_landlock_sandbox(rw);
        }
        install_seccomp_bpf();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct BindMountPlan {
    host_c: std::ffi::CString,
    guest_rel_c: std::ffi::CString,
    read_only: bool,
    is_file: bool,
}

#[cfg(target_os = "linux")]
fn prepare_bind_mounts(volumes: &[VolumeMount]) -> Result<Vec<BindMountPlan>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let mut out = Vec::new();
    for vol in volumes {
        if vol.direct_block {
            continue;
        }
        let is_file = vol.host_path.is_file();
        if !is_file && !vol.host_path.exists() {
            std::fs::create_dir_all(&vol.host_path)?;
        }
        let canonical =
            std::fs::canonicalize(&vol.host_path).unwrap_or_else(|_| vol.host_path.clone());
        if vol
            .guest_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CaskError::InvalidSpec(
                "volume guest path must not contain '..'".to_owned(),
            ));
        }
        let guest_rel = vol
            .guest_path
            .to_string_lossy()
            .trim_start_matches('/')
            .to_owned();
        if guest_rel.is_empty() {
            continue;
        }
        out.push(BindMountPlan {
            host_c: CString::new(canonical.as_os_str().as_bytes())
                .map_err(|_| CaskError::InvalidSpec("volume host path contains NUL".to_owned()))?,
            guest_rel_c: CString::new(guest_rel)
                .map_err(|_| CaskError::InvalidSpec("volume guest path contains NUL".to_owned()))?,
            read_only: vol.read_only,
            is_file,
        });
    }
    Ok(out)
}

/// Applies Linux namespaces (`CLONE_NEWUSER` if unprivileged, `CLONE_NEWNS`, `CLONE_NEWUTS`,
/// `CLONE_NEWIPC`, `CLONE_NEWCGROUP`, optional `CLONE_NEWNET`), optional `pivot_root(2)` + in-RAM
/// `overlayfs` + persistent bind mounts, capability bounding-set drop, optional non-root UID/GID,
/// `setrlimit`, Linux Landlock LSM, and seccomp-BPF (`Denylist` or strict OCI `StrictAllowlist`).
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn apply_linux_isolation(
    euid: libc::uid_t,
    uid_map: &str,
    gid_map: &str,
    hostname: &[u8],
    pivot_rootfs: Option<&std::ffi::CStr>,
    overlay_plan: Option<&TmpfsOverlayPlan>,
    bind_mounts: &[BindMountPlan],
    landlock_rw_dir: Option<&std::ffi::CStr>,
    isolate_net: bool,
    target_uid: Option<u32>,
    target_gid: Option<u32>,
    max_pids: u32,
    memory_bytes: u64,
    seccomp_mode: SeccompMode,
) -> std::io::Result<()> {
    // Isolate process group so teardown never leaks child processes.
    // SAFETY: standard POSIX setpgid in freshly forked child before exec.
    unsafe {
        let _ = libc::setpgid(0, 0);
    }

    // 1. Unshare namespaces (use CLONE_NEWUSER when rootless so mount/UTS/IPC/cgroup/net/pivot_root succeed).
    let mut flags =
        libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC | libc::CLONE_NEWCGROUP;
    if isolate_net {
        flags |= libc::CLONE_NEWNET;
    }
    if euid != 0 {
        flags |= libc::CLONE_NEWUSER;
    }
    // SAFETY: valid Linux unshare flags inside forked child.
    let unshare_rc = unsafe { libc::unshare(flags) };
    let unshared = if unshare_rc == 0 {
        true
    } else {
        // Fallback without CLONE_NEWCGROUP on older kernels.
        unsafe { libc::unshare(flags & !libc::CLONE_NEWCGROUP) == 0 }
    };
    if !unshared {
        return Err(std::io::Error::last_os_error());
    }
    if euid != 0 {
        write_proc_raw(c"/proc/self/setgroups", b"deny\n")?;
        write_proc_raw(c"/proc/self/uid_map", uid_map.as_bytes())?;
        write_proc_raw(c"/proc/self/gid_map", gid_map.as_bytes())?;
    }
    // SAFETY: valid hostname slice inside our private UTS namespace.
    unsafe {
        let _ = libc::sethostname(hostname.as_ptr().cast(), hostname.len().min(64));
    }
    if isolate_net {
        bring_up_loopback_raw();
    }
    // Mark root mount propagation private so mounts never leak to host.
    // SAFETY: standard Linux MS_REC | MS_PRIVATE remount.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }

    // 2. Real `pivot_root(2)` into OCI rootfs + persistent bind mounts.
    if let Some(rootfs) = pivot_rootfs {
        if let Some(ovl) = overlay_plan {
            let tmprc = unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    ovl.base.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    c"mode=755".as_ptr().cast(),
                )
            };
            if tmprc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            unsafe {
                let _ = libc::mkdir(ovl.upper.as_ptr(), 0o755);
                let _ = libc::mkdir(ovl.work.as_ptr(), 0o755);
                let _ = libc::mkdir(ovl.merged.as_ptr(), 0o755);
            }
            let preferred = if euid != 0 {
                &ovl.opts_user
            } else {
                &ovl.opts_root
            };
            let fallback = if euid != 0 {
                &ovl.opts_root
            } else {
                &ovl.opts_user
            };
            let rc = unsafe {
                libc::mount(
                    c"overlay".as_ptr(),
                    ovl.merged.as_ptr(),
                    c"overlay".as_ptr(),
                    0,
                    preferred.as_ptr().cast(),
                )
            };
            if rc != 0 {
                let rc2 = unsafe {
                    libc::mount(
                        c"overlay".as_ptr(),
                        ovl.merged.as_ptr(),
                        c"overlay".as_ptr(),
                        0,
                        fallback.as_ptr().cast(),
                    )
                };
                if rc2 != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            perform_pivot_root(&ovl.merged, bind_mounts)?;
        } else {
            perform_pivot_root(rootfs, bind_mounts)?;
        }
    }

    // 3. Apply POSIX resource limits and drop dangerous capability bounding set entries.
    apply_rlimits(max_pids, memory_bytes);
    drop_dangerous_capabilities();

    // Optional non-root UID/GID switch (effective when privileged or mapped inside userns).
    if euid == 0 && (target_gid.is_some() || target_uid.is_some()) {
        // Clear supplementary groups before dropping UID/GID so root/docker groups are not retained.
        // SAFETY: standard POSIX setgroups(0, NULL) in freshly forked child.
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if let Some(gid) = target_gid {
            // SAFETY: switching container process GID before exec.
            if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if let Some(uid) = target_uid {
            // SAFETY: switching container process UID before exec.
            if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }

    // 4. Lock down privileges, enforce Landlock LSM (for non-pivoted sandboxes), and install seccomp-BPF.
    // SAFETY: PR_SET_NO_NEW_PRIVS is required before unprivileged Landlock & seccomp installation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if let Some(rw) = landlock_rw_dir {
        apply_landlock_sandbox(rw);
    }
    match seccomp_mode {
        SeccompMode::Denylist => install_seccomp_bpf(),
        SeccompMode::StrictAllowlist => install_seccomp_allowlist(),
    }

    Ok(())
}

/// Drops dangerous host/kernel Linux capabilities from the capability bounding set (`PR_CAPBSET_DROP`).
#[cfg(target_os = "linux")]
fn drop_dangerous_capabilities() {
    // CAP_DAC_READ_SEARCH=2, CAP_SYS_MODULE=16, CAP_SYS_RAWIO=17, CAP_SYS_PTRACE=19,
    // CAP_SYS_PACCT=20, CAP_SYS_ADMIN=21, CAP_SYS_BOOT=22, CAP_SYS_NICE=23,
    // CAP_SYS_RESOURCE=24, CAP_SYS_TIME=25, CAP_MKNOD=27, CAP_MAC_OVERRIDE=32,
    // CAP_MAC_ADMIN=33, CAP_SYSLOG=34, CAP_PERFMON=38, CAP_BPF=39
    const DROP_CAPS: &[libc::c_ulong] = &[
        2, 16, 17, 19, 20, 21, 22, 23, 24, 25, 27, 32, 33, 34, 38, 39,
    ];
    for &cap in DROP_CAPS {
        // SAFETY: PR_CAPBSET_DROP is an async-signal-safe prctl call.
        unsafe {
            let _ = libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
    }
}

/// Brings up `lo` (`IFF_UP | IFF_RUNNING`) inside an air-gapped `CLONE_NEWNET` namespace via raw ioctl.
#[cfg(target_os = "linux")]
fn bring_up_loopback_raw() {
    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [u8; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }
    // SAFETY: AF_INET DGRAM socket + SIOCGIFFLAGS/SIOCSIFFLAGS for `lo` inside isolated netns.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            return;
        }
        let mut req = IfReqFlags {
            ifr_name: [0u8; 16],
            ifr_flags: 0,
            _pad: [0u8; 22],
        };
        req.ifr_name[0] = b'l';
        req.ifr_name[1] = b'o';
        if libc::ioctl(sock, libc::SIOCGIFFLAGS, &raw mut req) == 0 {
            req.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS, &raw const req);
        }
        libc::close(sock);
    }
}

/// Applies Linux Landlock LSM (ABI v1+) filesystem confinement to non-pivoted sandboxes:
/// read+exec allowed only for system runtime directories, read+write allowed only for `rw_dir` and `/tmp`.
#[cfg(target_os = "linux")]
fn apply_landlock_sandbox(rw_dir: &std::ffi::CStr) {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock ABI v1 filesystem access rights (supported on every kernel >= 5.13).
    const ACCESS_RO: u64 = (1 << 0) // EXECUTE
        | (1 << 2) // READ_FILE
        | (1 << 3); // READ_DIR
    const ACCESS_RW: u64 = ACCESS_RO
        | (1 << 1) // WRITE_FILE
        | (1 << 4) // REMOVE_DIR
        | (1 << 5) // REMOVE_FILE
        | (1 << 6) // MAKE_CHAR
        | (1 << 7) // MAKE_DIR
        | (1 << 8) // MAKE_REG
        | (1 << 9) // MAKE_SOCK
        | (1 << 10) // MAKE_FIFO
        | (1 << 11) // MAKE_BLOCK
        | (1 << 12); // MAKE_SYM

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_RW,
    };
    // SAFETY: valid Landlock ABI v1 ruleset struct passed to raw kernel syscall.
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &raw const attr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as libc::c_int;
    if ruleset_fd < 0 {
        return;
    }

    let add_fd = |pfd: libc::c_int, access: u64| {
        if pfd < 0 {
            return;
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: pfd,
        };
        // SAFETY: attaching valid path_beneath rule to open Landlock ruleset FD.
        unsafe {
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            );
        }
    };

    for &(fd, is_rw) in static_landlock_path_fds() {
        add_fd(fd, if is_rw { ACCESS_RW } else { ACCESS_RO });
    }
    // SAFETY: single O_PATH open for this Box's private rw_dir.
    let rw_fd = unsafe { libc::open(rw_dir.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if rw_fd >= 0 {
        add_fd(rw_fd, ACCESS_RW);
        unsafe {
            libc::close(rw_fd);
        }
    }

    // SAFETY: PR_SET_NO_NEW_PRIVS is already set; restrict_self enforces the ruleset irrevocably.
    unsafe {
        let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
        libc::close(ruleset_fd);
    }
}

#[cfg(target_os = "linux")]
fn static_landlock_path_fds() -> &'static [(libc::c_int, bool); 10] {
    static FDS: std::sync::OnceLock<[(libc::c_int, bool); 10]> = std::sync::OnceLock::new();
    FDS.get_or_init(|| {
        let paths: [(&std::ffi::CStr, bool); 10] = [
            (c"/usr", false),
            (c"/bin", false),
            (c"/sbin", false),
            (c"/lib", false),
            (c"/lib64", false),
            (c"/etc", false),
            (c"/proc", false),
            (c"/dev", false),
            (c"/dev/null", true),
            (c"/tmp", true),
        ];
        let mut out = [(-1, false); 10];
        for (i, &(path, is_rw)) in paths.iter().enumerate() {
            // SAFETY: pre-opening immutable system O_PATH FDs once per process (O_CLOEXEC).
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            out[i] = (fd, is_rw);
        }
        out
    })
}

#[cfg(target_os = "linux")]
fn write_proc_raw(path: &std::ffi::CStr, data: &[u8]) -> std::io::Result<()> {
    // SAFETY: opening `/proc/self/*` with valid CStr and writing pre-allocated byte slice.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn perform_pivot_root(
    rootfs: &std::ffi::CStr,
    bind_mounts: &[BindMountPlan],
) -> std::io::Result<()> {
    // Bind-mount rootfs onto itself so it becomes a valid mountpoint for `pivot_root(2)`.
    // SAFETY: valid CStr rootfs bind mount inside our private mount namespace.
    if unsafe {
        libc::mount(
            rootfs.as_ptr(),
            rootfs.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::chdir(rootfs.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Prepare minimal mountpoints inside the new root before pivoting.
    unsafe {
        let _ = libc::mkdir(c".old_root".as_ptr(), 0o700);
        let _ = libc::mkdir(c"proc".as_ptr(), 0o555);
        let _ = libc::mkdir(c"dev".as_ptr(), 0o755);
        let _ = libc::mkdir(c"tmp".as_ptr(), 0o1777);
        // Bind-mount essential minimal device nodes from host before hiding old root.
        let _ = libc::mount(
            c"tmpfs".as_ptr(),
            c"dev".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_STRICTATIME,
            c"mode=755,size=65536k".as_ptr().cast(),
        );
        let _ = libc::mkdir(c"dev/shm".as_ptr(), 0o1777);
        let _ = libc::mount(
            c"tmpfs".as_ptr(),
            c"dev/shm".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777,size=65536k".as_ptr().cast(),
        );
        for (src, dst) in [
            (c"/dev/null", c"dev/null"),
            (c"/dev/zero", c"dev/zero"),
            (c"/dev/urandom", c"dev/urandom"),
            (c"/dev/random", c"dev/random"),
        ] {
            let fd = libc::open(dst.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o666);
            if fd >= 0 {
                libc::close(fd);
            }
            let _ = libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            );
        }

        // Bind-mount persistent host/ZFS volumes & `/etc/hosts` into the new rootfs before pivoting.
        for bm in bind_mounts {
            mkdir_parents_raw(bm.guest_rel_c.as_bytes(), !bm.is_file);
            if bm.is_file {
                let fd = libc::open(
                    bm.guest_rel_c.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY,
                    0o644,
                );
                if fd >= 0 {
                    libc::close(fd);
                }
            }
            let rc = libc::mount(
                bm.host_c.as_ptr(),
                bm.guest_rel_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            );
            if rc == 0 && bm.read_only {
                let _ = libc::mount(
                    std::ptr::null(),
                    bm.guest_rel_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
                    std::ptr::null(),
                );
            }
        }
    }

    // SAFETY: Linux `pivot_root(".", ".old_root")` inside private mount namespace.
    if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".old_root".as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    unsafe {
        let _ = libc::umount2(c"/.old_root".as_ptr(), libc::MNT_DETACH);
        let _ = libc::rmdir(c"/.old_root".as_ptr());
    }
    Ok(())
}

/// Async-signal-safe `mkdir -p` using a stack buffer (zero heap allocations inside `pre_exec`).
#[cfg(target_os = "linux")]
fn mkdir_parents_raw(rel_path: &[u8], create_leaf: bool) {
    let mut buf = [0u8; 512];
    if rel_path.len() >= buf.len() {
        return;
    }
    for (i, &b) in rel_path.iter().enumerate() {
        if b == b'/' && i > 0 {
            buf[..i].copy_from_slice(&rel_path[..i]);
            buf[i] = 0;
            // SAFETY: NUL-terminated relative path prefix inside new rootfs.
            unsafe {
                let _ = libc::mkdir(buf.as_ptr().cast(), 0o755);
            }
        }
    }
    if create_leaf && !rel_path.is_empty() {
        buf[..rel_path.len()].copy_from_slice(rel_path);
        buf[rel_path.len()] = 0;
        unsafe {
            let _ = libc::mkdir(buf.as_ptr().cast(), 0o755);
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_rlimits(max_pids: u32, _memory_bytes: u64) {
    let set_bounded = |resource: libc::__rlimit_resource_t, desired: u64| {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: querying and tightening process rlimits.
        if unsafe { libc::getrlimit(resource, &raw mut cur) } == 0 {
            let cap = if cur.rlim_max == libc::RLIM_INFINITY {
                desired
            } else {
                desired.min(cur.rlim_max)
            };
            let next = libc::rlimit {
                rlim_cur: cap,
                rlim_max: cur.rlim_max.min(cap),
            };
            let _ = unsafe { libc::setrlimit(resource, &raw const next) };
        }
    };

    // Disable core dumps to avoid leaking injected secrets to disk.
    set_bounded(libc::RLIMIT_CORE, 0);
    set_bounded(libc::RLIMIT_NOFILE, 65536);
    if max_pids > 0 {
        // Only lower soft limit on RLIMIT_NPROC when rootless (RLIMIT_NPROC is per-UID on Linux).
        // SAFETY: POSIX geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            set_bounded(libc::RLIMIT_NPROC, u64::from(max_pids));
        }
    }
}

/// Installs a compact classic BPF seccomp filter (`SECCOMP_MODE_FILTER`) denying dangerous
/// host/kernel-escape syscalls with `EPERM` while allowing all normal workload syscalls at native speed.
#[cfg(target_os = "linux")]
fn install_seccomp_bpf() {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_MODE_FILTER: libc::c_long = 2;

    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        const BLOCKED_SYSCALLS: &[u32] = &[
            libc::SYS_kexec_load as u32,
            libc::SYS_kexec_file_load as u32,
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_reboot as u32,
            libc::SYS_swapon as u32,
            libc::SYS_swapoff as u32,
            libc::SYS_ptrace as u32,
            libc::SYS_bpf as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_acct as u32,
            libc::SYS_settimeofday as u32,
            libc::SYS_clock_settime as u32,
            libc::SYS_open_by_handle_at as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_io_uring_setup as u32,
            libc::SYS_io_uring_enter as u32,
            libc::SYS_io_uring_register as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_keyctl as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            libc::SYS_mount_setattr as u32,
            libc::SYS_open_tree as u32,
            libc::SYS_move_mount as u32,
            libc::SYS_fsopen as u32,
            libc::SYS_fsconfig as u32,
            libc::SYS_fsmount as u32,
            libc::SYS_personality as u32,
        ];

        // Program layout:
        // [0] Load arch
        // [1] If arch == EXPECTED_ARCH jump +1, else fallthrough to deny
        // [2] Return EPERM
        // [3] Load syscall nr
        // [4..4+N] For each blocked syscall: if nr == blocked -> jump to deny (at 4+N+1)
        // [4+N] Return ALLOW
        // [4+N+1] Return EPERM
        let mut prog = [SockFilter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        }; 48];
        let mut idx = 0usize;

        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARCH,
        };
        idx += 1;

        prog[idx] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: EXPECTED_ARCH,
        };
        idx += 1;

        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;

        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_NR,
        };
        idx += 1;

        let n = BLOCKED_SYSCALLS.len();
        for (i, &nr) in BLOCKED_SYSCALLS.iter().enumerate() {
            // Distance from next instruction to the final EPERM return at `idx_end + 1`.
            let jump_to_deny = (n - i) as u8;
            prog[idx] = SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jump_to_deny,
                jf: 0,
                k: nr,
            };
            idx += 1;
        }

        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        idx += 1;

        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;

        let fprog = SockFprog {
            len: idx as u16,
            filter: prog.as_ptr(),
        };
        // SAFETY: valid seccomp-BPF program installed after PR_SET_NO_NEW_PRIVS.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const fprog);
        }
    }
}

/// Installs an OCI-grade default-deny seccomp-BPF **allowlist** blocking every syscall outside
/// the standard POSIX/Linux/musl/glibc/networking workload set with `EPERM`.
#[cfg(target_os = "linux")]
fn install_seccomp_allowlist() {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_MODE_FILTER: libc::c_long = 2;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // Standard safe workload syscalls (I/O, memory, signals, threads, sockets, epoll, fs, time).
        const ALLOWED: &[u32] = &[
            libc::SYS_read as u32,
            libc::SYS_write as u32,
            libc::SYS_close as u32,
            libc::SYS_fstat as u32,
            libc::SYS_lseek as u32,
            libc::SYS_mmap as u32,
            libc::SYS_mprotect as u32,
            libc::SYS_munmap as u32,
            libc::SYS_brk as u32,
            libc::SYS_rt_sigaction as u32,
            libc::SYS_rt_sigprocmask as u32,
            libc::SYS_rt_sigreturn as u32,
            libc::SYS_ioctl as u32,
            libc::SYS_pread64 as u32,
            libc::SYS_pwrite64 as u32,
            libc::SYS_readv as u32,
            libc::SYS_writev as u32,
            libc::SYS_sched_yield as u32,
            libc::SYS_mremap as u32,
            libc::SYS_madvise as u32,
            libc::SYS_dup as u32,
            libc::SYS_dup3 as u32,
            libc::SYS_nanosleep as u32,
            libc::SYS_getpid as u32,
            libc::SYS_getppid as u32,
            libc::SYS_getuid as u32,
            libc::SYS_geteuid as u32,
            libc::SYS_getgid as u32,
            libc::SYS_getegid as u32,
            libc::SYS_gettid as u32,
            libc::SYS_getpgrp as u32,
            libc::SYS_getpgid as u32,
            libc::SYS_setpgid as u32,
            libc::SYS_setsid as u32,
            libc::SYS_socket as u32,
            libc::SYS_connect as u32,
            libc::SYS_accept as u32,
            libc::SYS_accept4 as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_socketpair as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_clone as u32,
            libc::SYS_clone3 as u32,
            libc::SYS_execve as u32,
            libc::SYS_exit as u32,
            libc::SYS_exit_group as u32,
            libc::SYS_wait4 as u32,
            libc::SYS_kill as u32,
            libc::SYS_tgkill as u32,
            libc::SYS_uname as u32,
            libc::SYS_fcntl as u32,
            libc::SYS_flock as u32,
            libc::SYS_fsync as u32,
            libc::SYS_fdatasync as u32,
            libc::SYS_truncate as u32,
            libc::SYS_ftruncate as u32,
            libc::SYS_getcwd as u32,
            libc::SYS_chdir as u32,
            libc::SYS_fchdir as u32,
            libc::SYS_umask as u32,
            libc::SYS_getrlimit as u32,
            libc::SYS_prlimit64 as u32,
            libc::SYS_gettimeofday as u32,
            libc::SYS_clock_gettime as u32,
            libc::SYS_clock_getres as u32,
            libc::SYS_clock_nanosleep as u32,
            libc::SYS_getdents64 as u32,
            libc::SYS_openat as u32,
            libc::SYS_mkdirat as u32,
            libc::SYS_newfstatat as u32,
            libc::SYS_unlinkat as u32,
            libc::SYS_renameat as u32,
            libc::SYS_renameat2 as u32,
            libc::SYS_linkat as u32,
            libc::SYS_symlinkat as u32,
            libc::SYS_readlinkat as u32,
            libc::SYS_fchmod as u32,
            libc::SYS_fchmodat as u32,
            libc::SYS_fchown as u32,
            libc::SYS_fchownat as u32,
            libc::SYS_faccessat as u32,
            libc::SYS_faccessat2 as u32,
            libc::SYS_utimensat as u32,
            libc::SYS_statx as u32,
            libc::SYS_statfs as u32,
            libc::SYS_fstatfs as u32,
            libc::SYS_pipe2 as u32,
            libc::SYS_epoll_create1 as u32,
            libc::SYS_epoll_ctl as u32,
            libc::SYS_epoll_pwait as u32,
            libc::SYS_eventfd2 as u32,
            libc::SYS_timerfd_create as u32,
            libc::SYS_timerfd_settime as u32,
            libc::SYS_timerfd_gettime as u32,
            libc::SYS_signalfd4 as u32,
            libc::SYS_ppoll as u32,
            libc::SYS_pselect6 as u32,
            libc::SYS_futex as u32,
            libc::SYS_set_tid_address as u32,
            libc::SYS_set_robust_list as u32,
            libc::SYS_rseq as u32,
            libc::SYS_getrandom as u32,
            libc::SYS_memfd_create as u32,
            libc::SYS_copy_file_range as u32,
            libc::SYS_sendfile as u32,
            libc::SYS_splice as u32,
            libc::SYS_prctl as u32,
            libc::SYS_sched_getaffinity as u32,
            libc::SYS_sigaltstack as u32,
            libc::SYS_sysinfo as u32,
            libc::SYS_times as u32,
            libc::SYS_getrusage as u32,
            libc::SYS_capget as u32,
        ];
        #[cfg(target_arch = "x86_64")]
        const ALLOWED_ARCH: &[u32] = &[
            libc::SYS_arch_prctl as u32,
            libc::SYS_stat as u32,
            libc::SYS_lstat as u32,
            libc::SYS_access as u32,
            libc::SYS_poll as u32,
            libc::SYS_pipe as u32,
            libc::SYS_dup2 as u32,
            libc::SYS_fork as u32,
            libc::SYS_vfork as u32,
            libc::SYS_readlink as u32,
            libc::SYS_mkdir as u32,
            libc::SYS_rmdir as u32,
            libc::SYS_unlink as u32,
            libc::SYS_rename as u32,
            libc::SYS_chmod as u32,
            libc::SYS_epoll_wait as u32,
            libc::SYS_open as u32,
        ];
        #[cfg(not(target_arch = "x86_64"))]
        const ALLOWED_ARCH: &[u32] = &[];

        // Program layout:
        // [0] Load arch
        // [1] JEQ EXPECTED_ARCH -> +1 else deny
        // [2] RET EPERM
        // [3] Load nr
        // [4..4+N] JEQ nr -> jump to ALLOW (at 4+N+1); N < 200 so jt fits in u8
        // [4+N] RET EPERM (default deny!)
        // [4+N+1] RET ALLOW
        let mut prog = [SockFilter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        }; 200];
        let mut idx = 0usize;
        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: EXPECTED_ARCH,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        };
        idx += 1;

        let n = ALLOWED.len() + ALLOWED_ARCH.len();
        for (i, &nr) in ALLOWED.iter().chain(ALLOWED_ARCH.iter()).enumerate() {
            let jump_to_allow = (n - i) as u8;
            prog[idx] = SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jump_to_allow,
                jf: 0,
                k: nr,
            };
            idx += 1;
        }
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        idx += 1;

        let fprog = SockFprog {
            len: idx as u16,
            filter: prog.as_ptr(),
        };
        // SAFETY: valid default-deny seccomp-BPF allowlist installed after PR_SET_NO_NEW_PRIVS.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const fprog);
        }
    }
}
