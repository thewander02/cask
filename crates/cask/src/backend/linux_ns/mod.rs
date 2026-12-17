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
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::process::Child;
use tokio::sync::Mutex;

mod cgroup;
mod landlock;
mod log_pump;
mod seccomp;
mod standby;

pub use cgroup::CgroupMetrics;
use cgroup::CgroupSlot;
#[cfg(target_os = "linux")]
use cgroup::{read_cgroup_dir_metrics, resolve_writable_cgroup_parent, setup_cgroup_v2};
#[cfg(target_os = "linux")]
use landlock::{apply_landlock_sandbox, static_landlock_path_fds};
#[cfg(target_os = "linux")]
pub(crate) use log_pump::{create_log_pipe, register_log_pipe};
#[cfg(target_os = "linux")]
use seccomp::install_seccomp;
#[cfg(target_os = "linux")]
use standby::{dispatch_standby_worker, resolve_executable_path, NsStandbyPool};

#[derive(Debug)]
enum NsChildHandle {
    Tokio(Child),
    #[cfg(target_os = "linux")]
    RawPid {
        pid: libc::pid_t,
        exited: Option<i32>,
    },
}

#[derive(Debug)]
struct NsInstance {
    cgroup_slot: Option<CgroupSlot>,
    box_dir: PathBuf,
    rootfs_path: PathBuf,
    pivot_rootfs: bool,
    isolate_net: bool,
    #[cfg(target_os = "linux")]
    seccomp_mode: SeccompMode,
    pid: Option<u32>,
    #[cfg(target_os = "linux")]
    ns_fds: parking_lot::Mutex<Option<Arc<OwnedNsFds>>>,
    env: RwLock<BTreeMap<String, String>>,
    workdir: Option<PathBuf>,
    resources: crate::spec::ResourceLimits,
    log_ring: Arc<crate::telemetry::LogRingBuffer>,
    child: Mutex<NsChildHandle>,
}

/// Zero-daemon Linux Namespace + `pivot_root` + in-RAM `overlayfs` + `setns(2)` live exec +
/// recycled cgroups v2 pool + pre-warmed namespace standby pool + Landlock LSM + 36-syscall seccomp-BPF.
#[derive(Debug, Default)]
pub struct LinuxNamespaceBackend {
    instances: DashMap<BoxId, Arc<NsInstance>>,
    cgroup_pool: parking_lot::Mutex<Vec<CgroupSlot>>,
    #[cfg(target_os = "linux")]
    standby_pool: std::sync::OnceLock<Arc<NsStandbyPool>>,
}

impl Drop for LinuxNamespaceBackend {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.standby_pool.get() {
            pool.shutdown();
        }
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
    fn standby_pool(&self) -> &Arc<NsStandbyPool> {
        self.standby_pool.get_or_init(|| NsStandbyPool::start(40))
    }

    #[cfg(target_os = "linux")]
    fn acquire_cgroup_slot(
        &self,
        box_id: &str,
        res: &crate::spec::ResourceLimits,
    ) -> Option<CgroupSlot> {
        let mem_bytes = res.memory_mb * 1024 * 1024;
        let quota_us = u64::from(res.vcpus) * 100_000;
        // Pop and IMMEDIATELY drop the global lock before any cgroupfs I/O (fixes Rust 2021 if-let lifetime).
        let popped = self.cgroup_pool.lock().pop();
        if let Some(mut slot) = popped {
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
        let dir = setup_cgroup_v2(box_id, res)?;
        let (procs_fd, kill_fd) = CgroupSlot::open_cached_fds(&dir);
        Some(CgroupSlot {
            dir,
            mem_bytes,
            max_pids: res.max_pids,
            quota_us,
            procs_fd,
            kill_fd,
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
        let mut handle = inst.child.lock().await;
        match &mut *handle {
            NsChildHandle::Tokio(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
                _ => None,
            },
            #[cfg(target_os = "linux")]
            NsChildHandle::RawPid { pid, exited } => {
                if let Some(code) = *exited {
                    return Some(code);
                }
                if let Some(pool) = self.standby_pool.get() {
                    if let Some(code) = pool.try_wait_pid(*pid) {
                        *exited = Some(code);
                        return Some(code);
                    }
                }
                None
            }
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
        Self::exec_isolated_with_seccomp(
            id,
            live_pid,
            box_dir,
            rootfs_path,
            base_env,
            default_workdir,
            resources,
            isolate_net,
            SeccompMode::Denylist,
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
        Self::exec_isolated_with_seccomp(
            id,
            live_pid,
            box_dir,
            rootfs_path,
            base_env,
            default_workdir,
            resources,
            isolate_net,
            SeccompMode::Denylist,
            volumes,
            req,
        )
        .await
    }

    /// Like `exec_isolated_with_mounts`, honoring the Box's configured `SeccompMode`.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn exec_isolated_with_seccomp(
        id: &BoxId,
        live_pid: Option<u32>,
        box_dir: &Path,
        rootfs_path: &Path,
        base_env: &BTreeMap<String, String>,
        default_workdir: Option<&Path>,
        resources: &crate::spec::ResourceLimits,
        isolate_net: bool,
        seccomp_mode: SeccompMode,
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

        let overlay_lower = read_overlay_lower(rootfs_path);
        let pivot_rootfs = is_pivotable_rootfs_with_lower(rootfs_path, overlay_lower.as_deref());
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
                        seccomp_mode,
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
                        seccomp_mode,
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

        // Single overlay.lower check + pivotability check (avoids double disk read).
        let overlay_lower = read_overlay_lower(&ctx.rootfs_path);
        let pivot_rootfs =
            is_pivotable_rootfs_with_lower(&ctx.rootfs_path, overlay_lower.as_deref());
        let isolate_net = !ctx.spec.network.public_egress;
        let max_pids = ctx.spec.resources.max_pids;
        let memory_bytes = ctx.spec.resources.memory_mb * 1024 * 1024;
        let seccomp_mode = ctx.spec.seccomp_mode;
        let run_user_id = ctx.spec.user_uid;
        let run_group_id = ctx.spec.user_gid;

        // Ultra-fast path: pop a pre-isolated standby worker whose 6 private namespaces,
        // loopback interface, private mount propagation, capability drops, and seccomp-BPF JIT
        // were already completed off the critical path (zero Tokio fork, zero rtnl_lock, zero BPF JIT).
        if !pivot_rootfs
            && isolate_net
            && seccomp_mode == SeccompMode::Denylist
            && run_user_id.is_none()
            && run_group_id.is_none()
            && ctx.spec.volumes.iter().all(|v| v.direct_block)
        {
            let standby_pool = self.standby_pool();
            if let Some(worker) = standby_pool.try_acquire() {
                if let Some(resolved_prog) = resolve_executable_path(program) {
                    if let Ok((pid_raw, stdout_r, stderr_r)) = dispatch_standby_worker(
                        worker,
                        &resolved_prog,
                        args,
                        &ctx.spec.env,
                        ctx.spec.id.as_str(),
                        ctx.spec.profile.as_str(),
                        ctx.spec.workdir.as_deref(),
                        &ctx.box_dir,
                        max_pids,
                        memory_bytes,
                        cgroup_slot.as_ref(),
                    ) {
                        register_log_pipe(
                            stdout_r,
                            LogStreamKind::Stdout,
                            Arc::clone(&ctx.log_ring),
                        );
                        register_log_pipe(
                            stderr_r,
                            LogStreamKind::Stderr,
                            Arc::clone(&ctx.log_ring),
                        );
                        let pid = Some(pid_raw as u32);
                        self.instances.insert(
                            ctx.spec.id.clone(),
                            Arc::new(NsInstance {
                                cgroup_slot,
                                box_dir: ctx.box_dir,
                                rootfs_path: ctx.rootfs_path,
                                pivot_rootfs,
                                isolate_net,
                                seccomp_mode,
                                pid,
                                ns_fds: parking_lot::Mutex::new(None),
                                env: RwLock::new(ctx.spec.env),
                                workdir: ctx.spec.workdir,
                                resources: ctx.spec.resources,
                                log_ring: ctx.log_ring,
                                child: Mutex::new(NsChildHandle::RawPid {
                                    pid: pid_raw,
                                    exited: None,
                                }),
                            }),
                        );
                        return Ok(StartedBox {
                            backend: BackendKind::LinuxNamespace,
                            pid,
                            boot_latency_us: start.elapsed().as_micros() as u64,
                        });
                    }
                }
            }
        }

        // Pre-allocate all C strings and IDs outside `pre_exec` so the fork hook is 100% async-signal-safe.
        // SAFETY: POSIX geteuid/getegid have no preconditions.
        let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {owner_uid} 1\n");
        let gid_map = format!("0 {group_id} 1\n");
        let hostname = ctx.spec.id.as_str().as_bytes().to_vec();
        let rootfs_c = CString::new(ctx.rootfs_path.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("rootfs path contains NUL byte".to_owned()))?;
        let box_dir_c = CString::new(ctx.box_dir.as_os_str().as_bytes())
            .map_err(|_| CaskError::InvalidSpec("box_dir path contains NUL byte".to_owned()))?;
        let overlay_plan = overlay_lower
            .as_deref()
            .and_then(|lower| prepare_tmpfs_overlay_with_lower(&ctx.rootfs_path, lower));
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

        let (stdout_r, stdout_w) = create_log_pipe()?;
        let (stderr_r, stderr_w) = create_log_pipe()?;

        let mut cmd = Command::new(program);
        cmd.args(args)
            .envs(&ctx.spec.env)
            .env("CASK_BOX_ID", ctx.spec.id.as_str())
            .env("CASK_PROFILE", ctx.spec.profile.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_w))
            .stderr(Stdio::from(stderr_w));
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

        let child = cmd.spawn()?;
        let pid = child.id();
        if let (Some(ref slot), Some(p)) = (&cgroup_slot, pid) {
            slot.assign_pid(p);
        }

        // Stream stdout/stderr via shared epoll log pump (zero per-box tokio::spawn / 16 KiB buffers).
        register_log_pipe(stdout_r, LogStreamKind::Stdout, Arc::clone(&ctx.log_ring));
        register_log_pipe(stderr_r, LogStreamKind::Stderr, Arc::clone(&ctx.log_ring));

        self.instances.insert(
            ctx.spec.id.clone(),
            Arc::new(NsInstance {
                cgroup_slot,
                box_dir: ctx.box_dir,
                rootfs_path: ctx.rootfs_path,
                pivot_rootfs,
                isolate_net,
                seccomp_mode,
                pid,
                ns_fds: parking_lot::Mutex::new(None),
                env: RwLock::new(ctx.spec.env),
                workdir: ctx.spec.workdir,
                resources: ctx.spec.resources,
                log_ring: ctx.log_ring,
                child: Mutex::new(NsChildHandle::Tokio(child)),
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

        // Fast path: read cached PID and cached live namespace FDs (zero /proc syscalls after 1st exec!).
        let live_pid = inst.pid;
        let mut ns_fds = inst.ns_fds.lock().clone();
        if ns_fds.is_none() {
            if let Some(p) = live_pid {
                let mut opened = OwnedNsFds::open(p);
                if opened.is_none() {
                    // Brief yield spin before sleeping (avoids Tokio's 1 ms timer wheel stall).
                    for attempt in 0..25 {
                        if attempt < 5 {
                            std::thread::yield_now();
                        } else {
                            tokio::time::sleep(std::time::Duration::from_micros(250)).await;
                        }
                        opened = OwnedNsFds::open(p);
                        if opened.is_some() {
                            break;
                        }
                    }
                }
                if let Some(fds) = opened {
                    let arc = Arc::new(fds);
                    *inst.ns_fds.lock() = Some(Arc::clone(&arc));
                    ns_fds = Some(arc);
                }
            }
        }

        let _ = static_landlock_path_fds();
        let pivot_rootfs = inst.pivot_rootfs;
        let seccomp_mode = inst.seccomp_mode;
        let max_pids = inst.resources.max_pids;
        let memory_bytes = inst.resources.memory_mb * 1024 * 1024;
        let workdir_opt = req.workdir.or_else(|| inst.workdir.clone());
        let workdir_c = workdir_opt
            .as_deref()
            .and_then(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .or_else(|| pivot_rootfs.then(|| CString::new("/").unwrap()));
        let box_dir_c = if pivot_rootfs {
            None
        } else {
            Some(
                CString::new(inst.box_dir.as_os_str().as_bytes()).map_err(|_| {
                    CaskError::InvalidSpec("box_dir path contains NUL byte".to_owned())
                })?,
            )
        };

        // Fast path when entering existing namespaces: dispatch through our tiny 1-thread
        // ExecZygote (zero Tokio fork, zero 512 MiB dup_mm, zero TLB shootdowns, 1-syscall setns(pidfd)).
        let out = if let Some(fds) = ns_fds {
            let zygote_out = if fds.pidfd >= 0 && seccomp_mode == SeccompMode::Denylist {
                resolve_executable_path(program).and_then(|resolved_prog| {
                    let pool = self.standby_pool();
                    tokio::task::block_in_place(|| {
                        pool.exec_via_zygote(
                            fds.pidfd,
                            fds.pidfd_flags,
                            &resolved_prog,
                            args,
                            &merged_env,
                            workdir_opt.as_deref(),
                            if pivot_rootfs {
                                None
                            } else {
                                Some(inst.box_dir.as_path())
                            },
                            max_pids,
                            memory_bytes,
                        )
                    })
                    .ok()
                })
            } else {
                None
            };
            if let Some((exit_code, stdout, stderr)) = zygote_out {
                if !stdout.is_empty() {
                    inst.log_ring.push(
                        crate::now_ns(),
                        LogStreamKind::Stdout,
                        Bytes::copy_from_slice(&stdout),
                    );
                }
                if !stderr.is_empty() {
                    inst.log_ring.push(
                        crate::now_ns(),
                        LogStreamKind::Stderr,
                        Bytes::copy_from_slice(&stderr),
                    );
                }
                return Ok(ExecResult {
                    exit_code,
                    stdout,
                    stderr,
                    duration_us: start.elapsed().as_micros() as u64,
                });
            }
            if req.timeout.is_none() {
                use std::os::unix::process::CommandExt;
                let mut cmd = std::process::Command::new(program);
                cmd.args(args)
                    .envs(&merged_env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                // SAFETY: async-signal-safe hook entering live container namespaces via cached `OwnedNsFds`.
                unsafe {
                    cmd.pre_exec(move || {
                        enter_existing_namespaces(
                            &fds,
                            workdir_c.as_deref(),
                            box_dir_c.as_deref(),
                            max_pids,
                            memory_bytes,
                            seccomp_mode,
                        )
                    });
                }
                tokio::task::block_in_place(|| cmd.output())?
            } else {
                let mut cmd = Command::new(program);
                cmd.args(args)
                    .envs(&merged_env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                // SAFETY: async-signal-safe hook entering live container namespaces via cached `OwnedNsFds`.
                unsafe {
                    cmd.pre_exec(move || {
                        enter_existing_namespaces(
                            &fds,
                            workdir_c.as_deref(),
                            box_dir_c.as_deref(),
                            max_pids,
                            memory_bytes,
                            seccomp_mode,
                        )
                    });
                }
                let timeout = req.timeout.unwrap();
                tokio::time::timeout(timeout, cmd.output())
                    .await
                    .map_err(|_| CaskError::Timeout(timeout))??
            }
        } else {
            // Fallback when target PID already exited: spin up matching isolated namespaces.
            // SAFETY: POSIX geteuid/getegid have no preconditions.
            let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
            let uid_map = format!("0 {owner_uid} 1\n");
            let gid_map = format!("0 {group_id} 1\n");
            let hostname = id.as_str().as_bytes().to_vec();
            let overlay_plan = prepare_tmpfs_overlay(&inst.rootfs_path);
            let rootfs_c = CString::new(inst.rootfs_path.as_os_str().as_bytes())
                .map_err(|_| CaskError::InvalidSpec("rootfs path contains NUL byte".to_owned()))?;
            let isolate_net = inst.isolate_net;

            let mut cmd = Command::new(program);
            cmd.args(args)
                .envs(&merged_env)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if !pivot_rootfs {
                if let Some(wd) = &workdir_opt {
                    cmd.current_dir(wd);
                }
            }
            // SAFETY: async-signal-safe hook applying matching Linux namespace + seccomp isolation.
            unsafe {
                cmd.pre_exec(move || {
                    apply_linux_isolation(
                        owner_uid,
                        &uid_map,
                        &gid_map,
                        &hostname,
                        if pivot_rootfs { Some(&rootfs_c) } else { None },
                        overlay_plan.as_ref(),
                        &[],
                        box_dir_c.as_deref(),
                        isolate_net,
                        None,
                        None,
                        max_pids,
                        memory_bytes,
                        seccomp_mode,
                    )
                });
            }
            if let Some(timeout) = req.timeout {
                tokio::time::timeout(timeout, cmd.output())
                    .await
                    .map_err(|_| CaskError::Timeout(timeout))??
            } else {
                cmd.output().await?
            }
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
        if let Some(pid) = inst.pid {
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
        if let Some(pid) = inst.pid {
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
        let mut handle = inst.child.lock().await;
        match &mut *handle {
            NsChildHandle::Tokio(child) => {
                if let Ok(Some(status)) = child.try_wait() {
                    return Ok(status.code());
                }
                #[cfg(target_os = "linux")]
                if let Some(ref slot) = inst.cgroup_slot {
                    slot.kill_all();
                }
                if let Some(pid) = child.id() {
                    // SAFETY: send SIGKILL to child process group so no sub-processes leak.
                    unsafe {
                        libc::kill(-pid.cast_signed(), libc::SIGKILL);
                    }
                }
                let status = child.wait().await.ok();
                Ok(status.and_then(|s| s.code()))
            }
            #[cfg(target_os = "linux")]
            NsChildHandle::RawPid { pid, exited } => {
                if let Some(code) = *exited {
                    return Ok(Some(code));
                }
                let p = *pid;
                if let Some(ref slot) = inst.cgroup_slot {
                    slot.kill_all();
                }
                let code = if let Some(pool) = self.standby_pool.get() {
                    pool.stop_and_wait_pid(p)
                } else {
                    unsafe {
                        libc::kill(-p, libc::SIGKILL);
                        libc::kill(p, libc::SIGKILL);
                        let mut status: libc::c_int = 0;
                        let rc = libc::waitpid(p, &raw mut status, 0);
                        if rc == p {
                            decode_wait_status(status)
                        } else {
                            -1
                        }
                    }
                };
                *exited = Some(code);
                Ok(Some(code))
            }
        }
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
/// ready for `pivot_root(2)` using a pre-resolved `overlay_lower` (zero duplicate file reads).
#[cfg(target_os = "linux")]
fn is_pivotable_rootfs_with_lower(rootfs_path: &Path, overlay_lower: Option<&Path>) -> bool {
    let has_bins = |p: &Path| {
        p.is_dir()
            && (p.join("bin").is_dir() || p.join("usr/bin").is_dir() || p.join("sbin").is_dir())
    };
    if let Some(lower) = overlay_lower {
        return has_bins(lower);
    }
    has_bins(rootfs_path)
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
    let lower = read_overlay_lower(rootfs_path)?;
    prepare_tmpfs_overlay_with_lower(rootfs_path, &lower)
}

#[cfg(target_os = "linux")]
fn prepare_tmpfs_overlay_with_lower(rootfs_path: &Path, lower: &Path) -> Option<TmpfsOverlayPlan> {
    use std::ffi::CString;
    if !rootfs_path.is_dir() {
        let _ = std::fs::create_dir_all(rootfs_path);
    }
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

/// Pre-opened `/proc/<pid>/ns/*` file descriptors for zero-overhead `setns(2)` entry into a live container.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OwnedNsFds {
    entries: [(libc::c_int, libc::c_int); 5],
    len: usize,
    pidfd: libc::c_int,
    pidfd_flags: libc::c_int,
}

#[cfg(target_os = "linux")]
fn host_ns_inodes() -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    static HOST_NS: std::sync::OnceLock<(u64, u64, u64)> = std::sync::OnceLock::new();
    *HOST_NS.get_or_init(|| {
        let mnt = std::fs::metadata("/proc/self/ns/mnt").map_or(0, |m| m.ino());
        let user = std::fs::metadata("/proc/self/ns/user").map_or(0, |m| m.ino());
        let net = std::fs::metadata("/proc/self/ns/net").map_or(0, |m| m.ino());
        (mnt, user, net)
    })
}

#[cfg(target_os = "linux")]
impl OwnedNsFds {
    fn open(pid: u32) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let (self_mnt, self_user, self_net) = host_ns_inodes();
        // Verify the target has actually unshared its mount namespace (not still in host mnt ns).
        let target_mnt = std::fs::metadata(format!("/proc/{pid}/ns/mnt")).ok()?.ino();
        if self_mnt == target_mnt {
            return None;
        }
        let target_user = std::fs::metadata(format!("/proc/{pid}/ns/user"))
            .ok()?
            .ino();
        let target_net = std::fs::metadata(format!("/proc/{pid}/ns/net"))
            .ok()
            .map(|m| m.ino());

        let mut pidfd_flags = libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        if target_user != self_user {
            pidfd_flags |= libc::CLONE_NEWUSER;
        }
        if target_net.is_some_and(|ino| ino != self_net) {
            pidfd_flags |= libc::CLONE_NEWNET;
        }
        // Linux 5.8+ single-syscall `setns(pidfd, flags)` fast path (SYS_pidfd_open = 434).
        let pidfd =
            unsafe { libc::syscall(libc::SYS_pidfd_open, pid.cast_signed(), 0u32) } as libc::c_int;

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
            if pidfd >= 0 {
                unsafe {
                    libc::close(pidfd);
                }
            }
            return None;
        }
        if !push_ns("mnt", libc::CLONE_NEWNS)
            || !push_ns("uts", libc::CLONE_NEWUTS)
            || !push_ns("ipc", libc::CLONE_NEWIPC)
        {
            for &(fd, _) in &entries[..len] {
                if fd >= 0 {
                    unsafe {
                        libc::close(fd);
                    }
                }
            }
            if pidfd >= 0 {
                unsafe {
                    libc::close(pidfd);
                }
            }
            return None;
        }
        if target_net.is_some_and(|ino| ino != self_net) {
            let _ = push_ns("net", libc::CLONE_NEWNET);
        }

        Some(Self {
            entries,
            len,
            pidfd,
            pidfd_flags,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for OwnedNsFds {
    fn drop(&mut self) {
        if self.pidfd >= 0 {
            unsafe {
                libc::close(self.pidfd);
            }
        }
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
    seccomp_mode: SeccompMode,
) -> std::io::Result<()> {
    // SAFETY: standard POSIX setpgid in freshly forked child before exec.
    unsafe {
        let _ = libc::setpgid(0, 0);
    }
    // Try single-syscall Linux 5.8+ `setns(pidfd, flags)` first; fall back to per-namespace FDs.
    let entered = if fds.pidfd >= 0 {
        unsafe { libc::setns(fds.pidfd, fds.pidfd_flags) == 0 }
    } else {
        false
    };
    if !entered {
        for &(fd, flag) in &fds.entries[..fds.len] {
            // SAFETY: valid pre-opened namespace FD and matching CLONE_NEW* flag.
            if unsafe { libc::setns(fd, flag) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    if let Some(wd) = workdir {
        // SAFETY: valid pre-allocated CStr workdir inside target mount namespace.
        let _ = unsafe { libc::chdir(wd.as_ptr()) };
    }
    apply_rlimits(max_pids, memory_bytes);
    // SAFETY: PR_SET_NO_NEW_PRIVS is required before Landlock and seccomp installation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if let Some(rw) = landlock_rw_dir {
        apply_landlock_sandbox(rw)?;
    }
    install_seccomp(seccomp_mode)?;
    Ok(())
}

/// Applies process rlimits, `PR_SET_NO_NEW_PRIVS`, and the Box's seccomp-BPF filter.
///
/// Used by `PtyRunner` so interactive `cask shell` sessions inherit the same confinement as `exec`.
#[cfg(target_os = "linux")]
pub(crate) fn apply_seccomp_and_rlimits(
    max_pids: u32,
    memory_bytes: u64,
    seccomp_mode: SeccompMode,
) -> std::io::Result<()> {
    apply_rlimits(max_pids, memory_bytes);
    // SAFETY: PR_SET_NO_NEW_PRIVS is required before unprivileged seccomp installation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    install_seccomp(seccomp_mode)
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
    drop_dangerous_capabilities()?;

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
        apply_landlock_sandbox(rw)?;
    }
    install_seccomp(seccomp_mode)?;

    Ok(())
}

/// Drops dangerous host/kernel Linux capabilities from the capability bounding set (`PR_CAPBSET_DROP`).
#[cfg(target_os = "linux")]
fn drop_dangerous_capabilities() -> std::io::Result<()> {
    // CAP_DAC_READ_SEARCH=2, CAP_SYS_MODULE=16, CAP_SYS_RAWIO=17, CAP_SYS_PTRACE=19,
    // CAP_SYS_PACCT=20, CAP_SYS_ADMIN=21, CAP_SYS_BOOT=22, CAP_SYS_NICE=23,
    // CAP_SYS_RESOURCE=24, CAP_SYS_TIME=25, CAP_MKNOD=27, CAP_MAC_OVERRIDE=32,
    // CAP_MAC_ADMIN=33, CAP_SYSLOG=34, CAP_PERFMON=38, CAP_BPF=39
    const DROP_CAPS: &[libc::c_ulong] = &[
        2, 16, 17, 19, 20, 21, 22, 23, 24, 25, 27, 32, 33, 34, 38, 39,
    ];
    for &cap in DROP_CAPS {
        // SAFETY: PR_CAPBSET_DROP is an async-signal-safe prctl call.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            // EINVAL means the kernel does not know this capability number (older kernel);
            // EPERM means we lack CAP_SETPCAP (unprivileged outside a userns).
            if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EPERM)) {
                return Err(err);
            }
        }
    }
    Ok(())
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

#[cfg(target_os = "linux")]
#[inline]
fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}
