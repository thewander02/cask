//! Pre-isolated Linux namespace standby worker pool and single-thread ExecZygote fast path.

#[cfg(target_os = "linux")]
use super::cgroup::CgroupSlot;
#[cfg(target_os = "linux")]
use super::landlock::{
    apply_landlock_with_fds, create_base_landlock_ruleset, finish_landlock_ruleset,
};
#[cfg(target_os = "linux")]
use super::log_pump::create_log_pipe;
#[cfg(target_os = "linux")]
use super::seccomp::install_seccomp_bpf;
#[cfg(target_os = "linux")]
use super::{
    apply_rlimits, bring_up_loopback_raw, decode_wait_status, drop_dangerous_capabilities,
    write_proc_raw,
};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Arc;

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct NsStandbyWorker {
    pid: libc::pid_t,
    sock_fd: libc::c_int,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct NsStandbyPool {
    target: usize,
    standby_zygote_pid: libc::pid_t,
    standby_zygote_fd: parking_lot::Mutex<libc::c_int>,
    exec_zygote_pid: libc::pid_t,
    exec_zygote_fd: parking_lot::Mutex<libc::c_int>,
    workers: parking_lot::Mutex<Vec<NsStandbyWorker>>,
    last_acquire_ns: std::sync::atomic::AtomicU64,
    shutdown: std::sync::atomic::AtomicBool,
    wake_lock: std::sync::Mutex<()>,
    wake_cv: std::sync::Condvar,
}

#[cfg(target_os = "linux")]
impl NsStandbyPool {
    pub(super) fn start(target: usize) -> Arc<Self> {
        let (owner_uid, group_id) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {owner_uid} 1\n");
        let gid_map = format!("0 {group_id} 1\n");

        // Fork TWO tiny 1-thread Zygotes ONCE (tiny RSS, zero Tokio/Rayon threads, zero parent mm locks):
        //  1) `standby_zygote`: spawns pre-isolated standby workers & reaps their PIDs.
        //  2) `exec_zygote`: handles `LinuxNS::exec()` via single-syscall `setns(pidfd, flags)`.
        let (sz_pid, sz_fd) =
            spawn_standby_zygote(owner_uid, &uid_map, &gid_map).unwrap_or((-1, -1));
        let (ez_pid, ez_fd) = spawn_exec_zygote().unwrap_or((-1, -1));

        let pool = Arc::new(Self {
            target,
            standby_zygote_pid: sz_pid,
            standby_zygote_fd: parking_lot::Mutex::new(sz_fd),
            exec_zygote_pid: ez_pid,
            exec_zygote_fd: parking_lot::Mutex::new(ez_fd),
            workers: parking_lot::Mutex::new(Vec::with_capacity(target)),
            last_acquire_ns: std::sync::atomic::AtomicU64::new(0),
            shutdown: std::sync::atomic::AtomicBool::new(false),
            wake_lock: std::sync::Mutex::new(()),
            wake_cv: std::sync::Condvar::new(),
        });
        if sz_fd >= 0 {
            let bg = Arc::clone(&pool);
            let _ = std::thread::Builder::new()
                .name("cask-ns-standby".to_owned())
                .spawn(move || bg.replenish_loop());
        }
        pool
    }

    pub(super) fn try_acquire(&self) -> Option<NsStandbyWorker> {
        self.last_acquire_ns
            .store(crate::now_ns(), std::sync::atomic::Ordering::Relaxed);
        let w = self.workers.lock().pop();
        if w.is_some() {
            self.wake_cv.notify_one();
        }
        w
    }

    pub(super) fn stop_and_wait_pid(&self, pid: libc::pid_t) -> i32 {
        let fd = self.standby_zygote_fd.lock();
        if *fd < 0 {
            return -1;
        }
        let mut req = [0u8; 5];
        req[0] = b'W';
        req[1..5].copy_from_slice(&pid.to_le_bytes());
        let sent = unsafe { libc::send(*fd, req.as_ptr().cast(), req.len(), libc::MSG_NOSIGNAL) };
        if sent != 5 {
            return -1;
        }
        let mut resp = [0u8; 4];
        let n = unsafe { libc::recv(*fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
        if n == 4 {
            i32::from_le_bytes(resp)
        } else {
            -1
        }
    }

    pub(super) fn try_wait_pid(&self, pid: libc::pid_t) -> Option<i32> {
        let fd = self.standby_zygote_fd.lock();
        if *fd < 0 {
            return None;
        }
        let mut req = [0u8; 5];
        req[0] = b'T';
        req[1..5].copy_from_slice(&pid.to_le_bytes());
        let sent = unsafe { libc::send(*fd, req.as_ptr().cast(), req.len(), libc::MSG_NOSIGNAL) };
        if sent != 5 {
            return None;
        }
        let mut resp = [0u8; 5];
        let n = unsafe { libc::recv(*fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
        if n == 5 && resp[0] == 1 {
            Some(i32::from_le_bytes([resp[1], resp[2], resp[3], resp[4]]))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub(super) fn exec_via_zygote(
        &self,
        pidfd: libc::c_int,
        pidfd_flags: libc::c_int,
        program: &Path,
        args: &[String],
        merged_env: &BTreeMap<String, String>,
        workdir: Option<&Path>,
        landlock_rw_dir: Option<&Path>,
        max_pids: u32,
        memory_bytes: u64,
    ) -> std::io::Result<(i32, Vec<u8>, Vec<u8>)> {
        use std::io::Read as _;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let zfd_guard = self.exec_zygote_fd.lock();
        let zfd = *zfd_guard;
        if zfd < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "exec zygote unavailable",
            ));
        }

        let (stdout_r, stdout_w) = create_pipe_blocking()?;
        let (stderr_r, stderr_w) = create_pipe_blocking()?;

        // Header (24 bytes):
        // [0..4]   pidfd_flags: i32
        // [4..8]   max_pids: u32
        // [8..16]  memory_bytes: u64
        // [16..18] workdir_len: u16
        // [18..20] landlock_len: u16
        // [20..22] argc: u16
        // [22..24] envc: u16
        let mut packet = Vec::with_capacity(4096);
        packet.resize(24, 0);

        let workdir_len = if let Some(wd) = workdir {
            let b = wd.as_os_str().as_bytes();
            packet.extend_from_slice(b);
            packet.push(0);
            b.len() + 1
        } else {
            0
        };
        let landlock_len = if let Some(rw) = landlock_rw_dir {
            let b = rw.as_os_str().as_bytes();
            packet.extend_from_slice(b);
            packet.push(0);
            b.len() + 1
        } else {
            0
        };

        let mut argc = 0usize;
        packet.extend_from_slice(program.as_os_str().as_bytes());
        packet.push(0);
        argc += 1;
        for a in args {
            packet.extend_from_slice(a.as_bytes());
            packet.push(0);
            argc += 1;
        }

        let mut envc = 0usize;
        for (k, v) in std::env::vars_os() {
            if let Some(ks) = k.to_str() {
                if merged_env.contains_key(ks) {
                    continue;
                }
            }
            packet.extend_from_slice(k.as_bytes());
            packet.push(b'=');
            packet.extend_from_slice(v.as_bytes());
            packet.push(0);
            envc += 1;
        }
        for (k, v) in merged_env {
            packet.extend_from_slice(k.as_bytes());
            packet.push(b'=');
            packet.extend_from_slice(v.as_bytes());
            packet.push(0);
            envc += 1;
        }

        if packet.len() > 32768 || argc >= 128 || envc >= 256 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "exec packet exceeds zygote buffer",
            ));
        }
        packet[0..4].copy_from_slice(&pidfd_flags.to_le_bytes());
        packet[4..8].copy_from_slice(&max_pids.to_le_bytes());
        packet[8..16].copy_from_slice(&memory_bytes.to_le_bytes());
        packet[16..18].copy_from_slice(&(workdir_len as u16).to_le_bytes());
        packet[18..20].copy_from_slice(&(landlock_len as u16).to_le_bytes());
        packet[20..22].copy_from_slice(&(argc as u16).to_le_bytes());
        packet[22..24].copy_from_slice(&(envc as u16).to_le_bytes());

        let fds = [pidfd, stdout_w.as_raw_fd(), stderr_w.as_raw_fd()];
        let mut iov = libc::iovec {
            iov_base: packet.as_mut_ptr().cast(),
            iov_len: packet.len(),
        };
        let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<[libc::c_int; 3]>() as u32) };
        let cmsg_space_len =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<[libc::c_int; 3]>() as u32) as usize };
        let mut cmsg_buf = [0u8; 64];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space_len;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = cmsg_len as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<[libc::c_int; 3]>(),
            );
        }

        let sent = unsafe { libc::sendmsg(zfd, &raw const msg, libc::MSG_NOSIGNAL) };
        // Close parent's write ends immediately so stdout_r/stderr_r reach EOF when grandchild exits!
        drop(stdout_w);
        drop(stderr_w);
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut stdout_file = std::fs::File::from(stdout_r);
        let mut stderr_file = std::fs::File::from(stderr_r);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let _ = stdout_file.read_to_end(&mut stdout);
        let _ = stderr_file.read_to_end(&mut stderr);

        let mut code_buf = [0u8; 4];
        let n = unsafe { libc::recv(zfd, code_buf.as_mut_ptr().cast(), 4, 0) };
        if n != 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "exec zygote closed",
            ));
        }
        Ok((i32::from_le_bytes(code_buf), stdout, stderr))
    }

    pub(super) fn shutdown(&self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
        self.wake_cv.notify_all();
        let drained: Vec<NsStandbyWorker> = {
            let mut g = self.workers.lock();
            std::mem::take(&mut *g)
        };
        for w in drained {
            unsafe {
                libc::kill(w.pid, libc::SIGKILL);
                libc::close(w.sock_fd);
            }
        }
        {
            let mut fd = self.standby_zygote_fd.lock();
            if *fd >= 0 {
                unsafe {
                    libc::close(*fd);
                }
                *fd = -1;
            }
        }
        {
            let mut fd = self.exec_zygote_fd.lock();
            if *fd >= 0 {
                unsafe {
                    libc::close(*fd);
                }
                *fd = -1;
            }
        }
        if self.standby_zygote_pid > 0 {
            unsafe {
                libc::kill(self.standby_zygote_pid, libc::SIGKILL);
                let mut status: libc::c_int = 0;
                libc::waitpid(self.standby_zygote_pid, &raw mut status, 0);
            }
        }
        if self.exec_zygote_pid > 0 {
            unsafe {
                libc::kill(self.exec_zygote_pid, libc::SIGKILL);
                let mut status: libc::c_int = 0;
                libc::waitpid(self.exec_zygote_pid, &raw mut status, 0);
            }
        }
    }

    fn spawn_one_via_zygote(&self) -> Option<NsStandbyWorker> {
        let fd = self.standby_zygote_fd.lock();
        if *fd < 0 {
            return None;
        }
        let req = [b'S'];
        if unsafe { libc::send(*fd, req.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) } != 1 {
            return None;
        }
        let mut pid_buf = [0u8; 4];
        let mut iov = libc::iovec {
            iov_base: pid_buf.as_mut_ptr().cast(),
            iov_len: pid_buf.len(),
        };
        let mut cmsg_space = [0u8; 64];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space.len();
        let n = unsafe { libc::recvmsg(*fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n != 4 {
            return None;
        }
        let pid = libc::pid_t::from_le_bytes(pid_buf);
        if pid <= 0 {
            return None;
        }
        let mut sock_fd = -1 as libc::c_int;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        (&raw mut sock_fd).cast::<u8>(),
                        std::mem::size_of::<libc::c_int>(),
                    );
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
            }
        }
        if sock_fd < 0 {
            return None;
        }
        Some(NsStandbyWorker { pid, sock_fd })
    }

    fn replenish_loop(&self) {
        loop {
            if self.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let current_len = self.workers.lock().len();
            if current_len >= self.target {
                let guard = self
                    .wake_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = self
                    .wake_cv
                    .wait_timeout(guard, std::time::Duration::from_millis(250));
                continue;
            }
            // Quiet-period debounce (50 ms) after any active acquire while pool still has headroom:
            // prevents background netns creation from contending on rtnl_lock during tight bursts!
            let last_acq = self
                .last_acquire_ns
                .load(std::sync::atomic::Ordering::Relaxed);
            if current_len > 0 && last_acq > 0 {
                let elapsed_ns = crate::now_ns().saturating_sub(last_acq);
                if elapsed_ns < 50_000_000 {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    continue;
                }
            }
            let mut consecutive_failures = 0usize;
            while self.workers.lock().len() < self.target {
                if self.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let last = self
                    .last_acquire_ns
                    .load(std::sync::atomic::Ordering::Relaxed);
                if !self.workers.lock().is_empty()
                    && last > 0
                    && crate::now_ns().saturating_sub(last) < 50_000_000
                {
                    break;
                }
                if let Some(worker) = self.spawn_one_via_zygote() {
                    consecutive_failures = 0;
                    if self.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                        unsafe {
                            libc::kill(worker.pid, libc::SIGKILL);
                            libc::close(worker.sock_fd);
                        }
                        return;
                    }
                    self.workers.lock().push(worker);
                } else {
                    consecutive_failures += 1;
                    if consecutive_failures >= 3 {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn create_pipe_blocking() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe {
        (
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        )
    })
}

#[cfg(target_os = "linux")]
fn spawn_standby_zygote(
    owner_uid: libc::uid_t,
    uid_map: &str,
    gid_map: &str,
) -> Option<(libc::pid_t, libc::c_int)> {
    let mut sv = [-1 as libc::c_int; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    let parent_fd = sv[0];
    let child_fd = sv[1];
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(parent_fd);
            libc::close(child_fd);
        }
        return None;
    }
    if pid == 0 {
        unsafe {
            standby_zygote_main(child_fd, owner_uid, uid_map, gid_map);
        }
    }
    unsafe {
        libc::close(child_fd);
    }
    Some((pid, parent_fd))
}

#[cfg(target_os = "linux")]
unsafe fn standby_zygote_main(
    ctrl_fd: libc::c_int,
    owner_uid: libc::uid_t,
    uid_map: &str,
    gid_map: &str,
) -> ! {
    const SYS_CLOSE_RANGE: libc::c_long = 436;
    let zfd = if ctrl_fd == 3 {
        3
    } else {
        if libc::dup2(ctrl_fd, 3) < 0 {
            libc::_exit(118);
        }
        3
    };
    if libc::syscall(SYS_CLOSE_RANGE, 4u32, u32::MAX, 0u32) != 0 {
        for fd in 4..1024 {
            libc::close(fd);
        }
    }

    let mut req_buf = [0u8; 16];
    loop {
        let n = libc::recv(zfd, req_buf.as_mut_ptr().cast(), req_buf.len(), 0);
        if n <= 0 {
            libc::_exit(0);
        }
        match req_buf[0] {
            b'S' => {
                let mut sv = [-1 as libc::c_int; 2];
                if libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                ) != 0
                {
                    let fail = (-1i32).to_le_bytes();
                    let _ = libc::send(zfd, fail.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
                    continue;
                }
                let w_parent = sv[0];
                let w_child = sv[1];
                let wpid = libc::fork();
                if wpid < 0 {
                    libc::close(w_parent);
                    libc::close(w_child);
                    let fail = (-1i32).to_le_bytes();
                    let _ = libc::send(zfd, fail.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
                    continue;
                }
                if wpid == 0 {
                    standby_worker_child_main(w_child, owner_uid, uid_map, gid_map);
                }
                libc::close(w_child);
                let mut ready = 0u8;
                let rn = libc::recv(w_parent, (&raw mut ready).cast(), 1, 0);
                if rn == 1 && ready == b'R' {
                    let pid_bytes = wpid.to_le_bytes();
                    let mut iov = libc::iovec {
                        iov_base: pid_bytes.as_ptr().cast_mut().cast(),
                        iov_len: 4,
                    };
                    let cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32);
                    let cmsg_space_len =
                        libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize;
                    let mut cmsg_buf = [0u8; 64];
                    let mut msg: libc::msghdr = std::mem::zeroed();
                    msg.msg_iov = &raw mut iov;
                    msg.msg_iovlen = 1;
                    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
                    msg.msg_controllen = cmsg_space_len;
                    let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                    (*cmsg).cmsg_level = libc::SOL_SOCKET;
                    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                    (*cmsg).cmsg_len = cmsg_len as _;
                    std::ptr::copy_nonoverlapping(
                        (&raw const w_parent).cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        std::mem::size_of::<libc::c_int>(),
                    );
                    let _ = libc::sendmsg(zfd, &raw const msg, libc::MSG_NOSIGNAL);
                    libc::close(w_parent);
                } else {
                    libc::close(w_parent);
                    libc::kill(wpid, libc::SIGKILL);
                    let mut st: libc::c_int = 0;
                    libc::waitpid(wpid, &raw mut st, 0);
                    let fail = (-1i32).to_le_bytes();
                    let _ = libc::send(zfd, fail.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
                }
            }
            b'W' if n >= 5 => {
                let target_pid =
                    libc::pid_t::from_le_bytes([req_buf[1], req_buf[2], req_buf[3], req_buf[4]]);
                let mut status: libc::c_int = 0;
                let mut rc = libc::waitpid(target_pid, &raw mut status, libc::WNOHANG);
                if rc == 0 {
                    libc::kill(-target_pid, libc::SIGKILL);
                    libc::kill(target_pid, libc::SIGKILL);
                    rc = libc::waitpid(target_pid, &raw mut status, 0);
                }
                let code = if rc == target_pid {
                    decode_wait_status(status)
                } else {
                    -1
                };
                let resp = code.to_le_bytes();
                let _ = libc::send(zfd, resp.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
            }
            b'T' if n >= 5 => {
                let target_pid =
                    libc::pid_t::from_le_bytes([req_buf[1], req_buf[2], req_buf[3], req_buf[4]]);
                let mut status: libc::c_int = 0;
                let rc = libc::waitpid(target_pid, &raw mut status, libc::WNOHANG);
                let mut resp = [0u8; 5];
                if rc == target_pid {
                    resp[0] = 1;
                    resp[1..5].copy_from_slice(&decode_wait_status(status).to_le_bytes());
                }
                let _ = libc::send(zfd, resp.as_ptr().cast(), 5, libc::MSG_NOSIGNAL);
            }
            _ => {}
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_exec_zygote() -> Option<(libc::pid_t, libc::c_int)> {
    let mut sv = [-1 as libc::c_int; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    let parent_fd = sv[0];
    let child_fd = sv[1];
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(parent_fd);
            libc::close(child_fd);
        }
        return None;
    }
    if pid == 0 {
        unsafe {
            exec_zygote_main(child_fd);
        }
    }
    unsafe {
        libc::close(child_fd);
    }
    Some((pid, parent_fd))
}

#[cfg(target_os = "linux")]
#[allow(clippy::large_stack_arrays)]
unsafe fn exec_zygote_main(ctrl_fd: libc::c_int) -> ! {
    const SYS_CLOSE_RANGE: libc::c_long = 436;
    let zfd = if ctrl_fd == 3 {
        3
    } else {
        if libc::dup2(ctrl_fd, 3) < 0 {
            libc::_exit(118);
        }
        3
    };
    if libc::syscall(SYS_CLOSE_RANGE, 4u32, u32::MAX, 0u32) != 0 {
        for fd in 4..1024 {
            libc::close(fd);
        }
    }

    // Open the 10 static Landlock system path FDs ONCE inside this tiny 1-thread ExecZygote!
    let ll_paths: [(&std::ffi::CStr, bool); 10] = [
        (c"/usr", false),
        (c"/bin", false),
        (c"/sbin", false),
        (c"/lib", false),
        (c"/lib64", false),
        (c"/etc", false),
        (c"/dev", false),
        (c"/proc", false),
        (c"/sys", false),
        (c"/tmp", true),
    ];
    let mut ll_fds = [(-1 as libc::c_int, false); 10];
    for (dst, (p, is_rw)) in ll_fds.iter_mut().zip(ll_paths.iter()) {
        *dst = (
            libc::open(p.as_ptr(), libc::O_PATH | libc::O_CLOEXEC),
            *is_rw,
        );
    }

    let mut msg_buf = [0u8; 32768];
    let mut cmsg_space = [0u8; 64];

    loop {
        let mut iov = libc::iovec {
            iov_base: msg_buf.as_mut_ptr().cast(),
            iov_len: msg_buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space.len();
        let n = libc::recvmsg(zfd, &raw mut msg, libc::MSG_CMSG_CLOEXEC);
        if n <= 0 {
            libc::_exit(0);
        }
        let total = n as usize;
        let mut recv_fds = [-1 as libc::c_int; 3];
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    recv_fds.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of::<[libc::c_int; 3]>(),
                );
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
        let pidfd = recv_fds[0];
        let stdout_w = recv_fds[1];
        let stderr_w = recv_fds[2];

        if total < 24 || pidfd < 0 {
            for fd in recv_fds {
                if fd >= 0 {
                    libc::close(fd);
                }
            }
            let fail = (-1i32).to_le_bytes();
            let _ = libc::send(zfd, fail.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
            continue;
        }

        let gpid = libc::fork();
        if gpid == 0 {
            let pidfd_flags = i32::from_le_bytes([msg_buf[0], msg_buf[1], msg_buf[2], msg_buf[3]]);
            let max_pids = u32::from_le_bytes([msg_buf[4], msg_buf[5], msg_buf[6], msg_buf[7]]);
            let memory_bytes = u64::from_le_bytes([
                msg_buf[8],
                msg_buf[9],
                msg_buf[10],
                msg_buf[11],
                msg_buf[12],
                msg_buf[13],
                msg_buf[14],
                msg_buf[15],
            ]);
            let workdir_len = u16::from_le_bytes([msg_buf[16], msg_buf[17]]) as usize;
            let landlock_len = u16::from_le_bytes([msg_buf[18], msg_buf[19]]) as usize;
            let argc = u16::from_le_bytes([msg_buf[20], msg_buf[21]]) as usize;
            let envc = u16::from_le_bytes([msg_buf[22], msg_buf[23]]) as usize;

            let _ = libc::setpgid(0, 0);
            if libc::setns(pidfd, pidfd_flags) != 0 {
                libc::_exit(126);
            }
            let mut pos = 24usize;
            if pos + workdir_len + landlock_len > total {
                libc::_exit(124);
            }
            if workdir_len > 0 {
                let _ = libc::chdir(msg_buf.as_ptr().add(pos).cast());
                pos += workdir_len;
            }
            let landlock_ptr = if landlock_len > 0 {
                let p = &msg_buf[pos..pos + landlock_len];
                pos += landlock_len;
                std::ffi::CStr::from_bytes_with_nul(p).ok()
            } else {
                None
            };

            apply_rlimits(max_pids, memory_bytes);
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(124);
            }
            if let Some(rw_c) = landlock_ptr {
                apply_landlock_with_fds(&ll_fds, rw_c);
            }
            if install_seccomp_bpf().is_err() {
                libc::_exit(124);
            }

            let mut argv_ptrs = [std::ptr::null::<libc::c_char>(); 128];
            if argc == 0 || argc >= argv_ptrs.len() {
                libc::_exit(125);
            }
            for slot in argv_ptrs.iter_mut().take(argc) {
                if pos >= total {
                    libc::_exit(125);
                }
                *slot = msg_buf.as_ptr().add(pos).cast();
                while pos < total && msg_buf[pos] != 0 {
                    pos += 1;
                }
                if pos >= total {
                    libc::_exit(125);
                }
                pos += 1;
            }
            let mut envp_ptrs = [std::ptr::null::<libc::c_char>(); 256];
            if envc >= envp_ptrs.len() {
                libc::_exit(125);
            }
            for slot in envp_ptrs.iter_mut().take(envc) {
                if pos >= total {
                    libc::_exit(125);
                }
                *slot = msg_buf.as_ptr().add(pos).cast();
                while pos < total && msg_buf[pos] != 0 {
                    pos += 1;
                }
                if pos >= total {
                    libc::_exit(125);
                }
                pos += 1;
            }

            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if devnull >= 0 {
                let _ = libc::dup2(devnull, 0);
            }
            if stdout_w >= 0 {
                let _ = libc::dup2(stdout_w, 1);
            }
            if stderr_w >= 0 {
                let _ = libc::dup2(stderr_w, 2);
            }
            let _ = libc::syscall(SYS_CLOSE_RANGE, 3u32, u32::MAX, 0u32);
            libc::execve(argv_ptrs[0], argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            libc::_exit(127);
        }

        // Zygote parent closes passed FDs immediately so caller's pipe read reaches EOF on child exit!
        for fd in recv_fds {
            if fd >= 0 {
                libc::close(fd);
            }
        }
        let code = if gpid > 0 {
            let mut status: libc::c_int = 0;
            let rc = libc::waitpid(gpid, &raw mut status, 0);
            if rc == gpid {
                decode_wait_status(status)
            } else {
                -1
            }
        } else {
            -1
        };
        let resp = code.to_le_bytes();
        let _ = libc::send(zfd, resp.as_ptr().cast(), 4, libc::MSG_NOSIGNAL);
    }
}

/// Async-signal-safe standby child entrypoint (zero heap allocation, zero mutexes).
#[cfg(target_os = "linux")]
#[allow(clippy::large_stack_arrays)]
unsafe fn standby_worker_child_main(
    ctrl_fd: libc::c_int,
    euid: libc::uid_t,
    uid_map: &str,
    gid_map: &str,
) -> ! {
    const SYS_CLOSE_RANGE: libc::c_long = 436;
    // 1. Move ctrl_fd to FD 3 and immediately close EVERY inherited FD >= 4 via Linux 5.9+ `close_range`
    // so this standby worker NEVER holds open pipes/sockets created concurrently by parent threads!
    let ctrl_fd = if ctrl_fd == 3 {
        3
    } else {
        if libc::dup2(ctrl_fd, 3) < 0 {
            libc::_exit(119);
        }
        3
    };
    if libc::syscall(SYS_CLOSE_RANGE, 4u32, u32::MAX, 0u32) != 0 {
        for fd in 4..1024 {
            libc::close(fd);
        }
    }

    let _ = libc::setpgid(0, 0);
    let mut flags = libc::CLONE_NEWNS
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWNET;
    if euid != 0 {
        flags |= libc::CLONE_NEWUSER;
    }
    if libc::unshare(flags) != 0 && libc::unshare(flags & !libc::CLONE_NEWCGROUP) != 0 {
        libc::_exit(120);
    }
    if euid != 0
        && (write_proc_raw(c"/proc/self/setgroups", b"deny\n").is_err()
            || write_proc_raw(c"/proc/self/uid_map", uid_map.as_bytes()).is_err()
            || write_proc_raw(c"/proc/self/gid_map", gid_map.as_bytes()).is_err())
    {
        libc::_exit(121);
    }
    bring_up_loopback_raw();
    if libc::mount(
        std::ptr::null(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        libc::_exit(122);
    }
    if drop_dangerous_capabilities().is_err() {
        libc::_exit(122);
    }
    // Pre-build the base Landlock LSM ruleset (all 10 static system dirs) in the background
    // so the hot launch path only adds the 1 per-Box rw_dir rule + restrict_self!
    let base_landlock_fd = create_base_landlock_ruleset();
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || install_seccomp_bpf().is_err() {
        libc::_exit(122);
    }

    // Notify parent we are isolated, JIT'd, and ready to exec in microseconds.
    let ready = b'R';
    if libc::send(ctrl_fd, (&raw const ready).cast(), 1, 0) != 1 {
        libc::_exit(123);
    }

    // Receive packed binary launch frame + [stdout_w, stderr_w] FDs via SCM_RIGHTS.
    let mut msg_buf = [0u8; 32768];
    let mut iov = libc::iovec {
        iov_base: msg_buf.as_mut_ptr().cast(),
        iov_len: msg_buf.len(),
    };
    let mut cmsg_space = [0u8; 64];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_space.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space.len();

    let n = libc::recvmsg(ctrl_fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC);
    if n < 22 {
        libc::_exit(0);
    }
    let total = n as usize;

    let mut stdio_fds = [-1 as libc::c_int; 2];
    let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
    while !cmsg.is_null() {
        if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
            let data = libc::CMSG_DATA(cmsg);
            std::ptr::copy_nonoverlapping(
                data,
                stdio_fds.as_mut_ptr().cast::<u8>(),
                std::mem::size_of::<[libc::c_int; 2]>(),
            );
            break;
        }
        cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
    }

    // Header layout (22 bytes):
    // [0..4]   max_pids: u32
    // [4..12]  memory_bytes: u64
    // [12..14] hostname_len: u16
    // [14..16] workdir_len: u16 (includes NUL if > 0)
    // [16..18] landlock_rw_len: u16 (includes NUL if > 0)
    // [18..20] argc: u16
    // [20..22] envc: u16
    let max_pids = u32::from_le_bytes([msg_buf[0], msg_buf[1], msg_buf[2], msg_buf[3]]);
    let memory_bytes = u64::from_le_bytes([
        msg_buf[4],
        msg_buf[5],
        msg_buf[6],
        msg_buf[7],
        msg_buf[8],
        msg_buf[9],
        msg_buf[10],
        msg_buf[11],
    ]);
    let hostname_len = u16::from_le_bytes([msg_buf[12], msg_buf[13]]) as usize;
    let workdir_len = u16::from_le_bytes([msg_buf[14], msg_buf[15]]) as usize;
    let landlock_len = u16::from_le_bytes([msg_buf[16], msg_buf[17]]) as usize;
    let argc = u16::from_le_bytes([msg_buf[18], msg_buf[19]]) as usize;
    let envc = u16::from_le_bytes([msg_buf[20], msg_buf[21]]) as usize;

    let mut pos = 22usize;
    if pos + hostname_len + workdir_len + landlock_len > total {
        libc::_exit(124);
    }
    if hostname_len > 0 {
        let _ = libc::sethostname(msg_buf.as_ptr().add(pos).cast(), hostname_len.min(64));
        pos += hostname_len;
    }
    if workdir_len > 0 {
        let _ = libc::chdir(msg_buf.as_ptr().add(pos).cast());
        pos += workdir_len;
    }
    let landlock_ptr = if landlock_len > 0 {
        let p = &msg_buf[pos..pos + landlock_len];
        pos += landlock_len;
        std::ffi::CStr::from_bytes_with_nul(p).ok()
    } else {
        None
    };

    apply_rlimits(max_pids, memory_bytes);
    if let Some(rw_c) = landlock_ptr {
        finish_landlock_ruleset(base_landlock_fd, rw_c);
    } else if base_landlock_fd >= 0 {
        libc::close(base_landlock_fd);
    }

    let mut argv_ptrs = [std::ptr::null::<libc::c_char>(); 128];
    if argc == 0 || argc >= argv_ptrs.len() {
        libc::_exit(125);
    }
    for slot in argv_ptrs.iter_mut().take(argc) {
        if pos >= total {
            libc::_exit(125);
        }
        *slot = msg_buf.as_ptr().add(pos).cast();
        while pos < total && msg_buf[pos] != 0 {
            pos += 1;
        }
        if pos >= total {
            libc::_exit(125);
        }
        pos += 1;
    }

    let mut envp_ptrs = [std::ptr::null::<libc::c_char>(); 256];
    if envc >= envp_ptrs.len() {
        libc::_exit(125);
    }
    for slot in envp_ptrs.iter_mut().take(envc) {
        if pos >= total {
            libc::_exit(125);
        }
        *slot = msg_buf.as_ptr().add(pos).cast();
        while pos < total && msg_buf[pos] != 0 {
            pos += 1;
        }
        if pos >= total {
            libc::_exit(125);
        }
        pos += 1;
    }

    // Wire up stdin -> /dev/null and stdout/stderr -> received pipe FDs.
    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
    if devnull >= 0 {
        let _ = libc::dup2(devnull, 0);
        if stdio_fds[0] < 0 {
            let _ = libc::dup2(devnull, 1);
        }
        if stdio_fds[1] < 0 {
            let _ = libc::dup2(devnull, 2);
        }
        if devnull > 2 {
            libc::close(devnull);
        }
    }
    if stdio_fds[0] >= 0 {
        let _ = libc::dup2(stdio_fds[0], 1);
        if stdio_fds[0] > 2 {
            libc::close(stdio_fds[0]);
        }
    }
    if stdio_fds[1] >= 0 {
        let _ = libc::dup2(stdio_fds[1], 2);
        if stdio_fds[1] > 2 {
            libc::close(stdio_fds[1]);
        }
    }
    libc::close(ctrl_fd);

    libc::execve(argv_ptrs[0], argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
    libc::_exit(127);
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::needless_pass_by_value
)]
pub(super) fn dispatch_standby_worker(
    worker: NsStandbyWorker,
    program: &Path,
    args: &[String],
    spec_env: &BTreeMap<String, String>,
    box_id: &str,
    profile_str: &str,
    workdir: Option<&Path>,
    box_dir: &Path,
    max_pids: u32,
    memory_bytes: u64,
    cgroup_slot: Option<&CgroupSlot>,
) -> std::io::Result<(libc::pid_t, std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let (stdout_r, stdout_w) = create_log_pipe()?;
    let (stderr_r, stderr_w) = create_log_pipe()?;

    // Assign worker PID to cgroup BEFORE waking it to execve!
    if let Some(slot) = cgroup_slot {
        slot.assign_pid(worker.pid as u32);
    }

    let mut packet = Vec::with_capacity(4096);
    packet.resize(22, 0);

    let host_bytes = box_id.as_bytes();
    let host_len = host_bytes.len().min(64);
    packet.extend_from_slice(&host_bytes[..host_len]);

    let workdir_len = if let Some(wd) = workdir {
        let b = wd.as_os_str().as_bytes();
        packet.extend_from_slice(b);
        packet.push(0);
        b.len() + 1
    } else {
        0
    };

    let box_dir_b = box_dir.as_os_str().as_bytes();
    packet.extend_from_slice(box_dir_b);
    packet.push(0);
    let landlock_len = box_dir_b.len() + 1;

    let mut argc = 0usize;
    packet.extend_from_slice(program.as_os_str().as_bytes());
    packet.push(0);
    argc += 1;
    for a in args {
        packet.extend_from_slice(a.as_bytes());
        packet.push(0);
        argc += 1;
    }

    let mut envc = 0usize;
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str() {
            if spec_env.contains_key(ks) || ks == "CASK_BOX_ID" || ks == "CASK_PROFILE" {
                continue;
            }
        }
        packet.extend_from_slice(k.as_bytes());
        packet.push(b'=');
        packet.extend_from_slice(v.as_bytes());
        packet.push(0);
        envc += 1;
    }
    for (k, v) in spec_env {
        if k == "CASK_BOX_ID" || k == "CASK_PROFILE" {
            continue;
        }
        packet.extend_from_slice(k.as_bytes());
        packet.push(b'=');
        packet.extend_from_slice(v.as_bytes());
        packet.push(0);
        envc += 1;
    }
    packet.extend_from_slice(b"CASK_BOX_ID=");
    packet.extend_from_slice(box_id.as_bytes());
    packet.push(0);
    envc += 1;
    packet.extend_from_slice(b"CASK_PROFILE=");
    packet.extend_from_slice(profile_str.as_bytes());
    packet.push(0);
    envc += 1;

    if packet.len() > 32768 || argc >= 128 || envc >= 256 {
        unsafe {
            libc::kill(worker.pid, libc::SIGKILL);
            libc::close(worker.sock_fd);
            let mut st: libc::c_int = 0;
            libc::waitpid(worker.pid, &raw mut st, 0);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "launch packet exceeds standby buffer",
        ));
    }

    packet[0..4].copy_from_slice(&max_pids.to_le_bytes());
    packet[4..12].copy_from_slice(&memory_bytes.to_le_bytes());
    packet[12..14].copy_from_slice(&(host_len as u16).to_le_bytes());
    packet[14..16].copy_from_slice(&(workdir_len as u16).to_le_bytes());
    packet[16..18].copy_from_slice(&(landlock_len as u16).to_le_bytes());
    packet[18..20].copy_from_slice(&(argc as u16).to_le_bytes());
    packet[20..22].copy_from_slice(&(envc as u16).to_le_bytes());

    let fds = [stdout_w.as_raw_fd(), stderr_w.as_raw_fd()];
    let mut iov = libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: packet.len(),
    };
    let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<[libc::c_int; 2]>() as u32) };
    let cmsg_space_len =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<[libc::c_int; 2]>() as u32) as usize };
    let mut cmsg_buf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space_len;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<[libc::c_int; 2]>(),
        );
    }

    let sent = unsafe { libc::sendmsg(worker.sock_fd, &raw const msg, libc::MSG_NOSIGNAL) };
    unsafe {
        libc::close(worker.sock_fd);
    }
    if sent < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::kill(worker.pid, libc::SIGKILL);
            let mut st: libc::c_int = 0;
            libc::waitpid(worker.pid, &raw mut st, 0);
        }
        return Err(err);
    }
    Ok((worker.pid, stdout_r, stderr_r))
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_executable_path(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if program.contains('/') {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(program);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
