use crate::error::{CaskError, Result};
use crate::runtime::CaskRuntime;
use crate::spec::BoxId;
#[cfg(target_os = "linux")]
use std::ffi::CStr;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Allocates a POSIX pseudoterminal master/slave pair (`posix_openpt` + `grantpt` + `unlockpt`).
#[cfg(unix)]
pub fn open_pty_pair(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
    // SAFETY: standard POSIX PTY allocation sequence with error checks.
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if master < 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }
        let master_fd = OwnedFd::from_raw_fd(master);
        if libc::grantpt(master_fd.as_raw_fd()) != 0 || libc::unlockpt(master_fd.as_raw_fd()) != 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }
        let slave = {
            #[cfg(target_os = "linux")]
            {
                let mut buf = [0 as libc::c_char; 128];
                if libc::ptsname_r(master_fd.as_raw_fd(), buf.as_mut_ptr(), buf.len()) != 0 {
                    return Err(CaskError::Io(std::io::Error::last_os_error()));
                }
                libc::open(
                    buf.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let name_ptr = libc::ptsname(master_fd.as_raw_fd());
                if name_ptr.is_null() {
                    return Err(CaskError::Io(std::io::Error::last_os_error()));
                }
                libc::open(name_ptr, libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC)
            }
        };
        if slave < 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }
        let slave_fd = OwnedFd::from_raw_fd(slave);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws);
        Ok((master_fd, slave_fd))
    }
}

/// Interactive and programmatic PTY runner supporting live `setns(2)` entry into running LinuxNS Boxes.
#[derive(Debug)]
pub struct PtyRunner;

impl PtyRunner {
    /// Runs a command attached to a real controlling PTY (for `cask bench` verification or automated TTY jobs)
    /// and returns `(exit_code, captured_pty_output)`.
    #[cfg(unix)]
    pub fn run_captured(
        rt: &CaskRuntime,
        id: &BoxId,
        cmd_args: &[String],
        input_bytes: Option<&[u8]>,
    ) -> Result<(i32, Vec<u8>)> {
        let status = rt.status(id)?;
        let spec = rt.spec(id)?;
        let program = cmd_args
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("pty command cannot be empty".to_owned()))?;
        let args = &cmd_args[1..];
        let (master_fd, slave_fd) = open_pty_pair(100, 30)?;
        let slave_raw = slave_fd.as_raw_fd();
        let target_pid = status.pid;
        #[cfg(target_os = "linux")]
        let (max_pids, memory_bytes, seccomp_mode) = (
            spec.resources.max_pids,
            spec.resources.memory_mb * 1024 * 1024,
            spec.seccomp_mode,
        );
        #[cfg(not(target_os = "linux"))]
        let _ = spec;

        let mut cmd = Command::new(program);
        cmd.args(args).env("TERM", "xterm-256color").env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );

        #[cfg(target_os = "linux")]
        let ns_fds = target_pid.and_then(open_live_ns_fds);
        #[cfg(not(target_os = "linux"))]
        let _ = target_pid;

        // SAFETY: async-signal-safe PTY setup (`setsid` + `TIOCSCTTY` + `dup2` stdin/out/err),
        // optional `setns(2)` entry into a live container's namespaces, and rlimit/seccomp confinement.
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                if let Some(ref fds) = ns_fds {
                    for &(fd, flag) in &fds.entries[..fds.len] {
                        if libc::setns(fd, flag) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    let _ = libc::chdir(c"/".as_ptr());
                }
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[cfg(target_os = "macos")]
                let tiocsctty: libc::c_ulong = libc::c_ulong::from(libc::TIOCSCTTY);
                #[cfg(not(target_os = "macos"))]
                let tiocsctty = libc::TIOCSCTTY;
                let _ = libc::ioctl(slave_raw, tiocsctty, 0);
                libc::dup2(slave_raw, 0);
                libc::dup2(slave_raw, 1);
                libc::dup2(slave_raw, 2);
                if slave_raw > 2 {
                    libc::close(slave_raw);
                }
                #[cfg(target_os = "linux")]
                crate::backend::linux_ns::apply_seccomp_and_rlimits(
                    max_pids,
                    memory_bytes,
                    seccomp_mode,
                )?;
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        drop(slave_fd);

        let mut master_file = std::fs::File::from(master_fd);
        if let Some(inp) = input_bytes {
            let _ = master_file.write_all(inp);
            let _ = master_file.flush();
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match master_file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        let exit = child.wait()?.code().unwrap_or(-1);
        Ok((exit, out))
    }

    /// Launches an interactive terminal session (`cask shell <id>`) forwarding host stdin/stdout
    /// in raw termios mode and restoring terminal settings cleanly on exit.
    #[cfg(unix)]
    pub fn run_interactive(rt: &CaskRuntime, id: &BoxId, cmd_args: &[String]) -> Result<i32> {
        let status = rt.status(id)?;
        let spec = rt.spec(id)?;
        let program = cmd_args
            .first()
            .ok_or_else(|| CaskError::InvalidSpec("shell command cannot be empty".to_owned()))?;
        let args = &cmd_args[1..];
        let (cols, rows) = detect_terminal_size();
        let (master_fd, slave_fd) = open_pty_pair(cols, rows)?;
        let slave_raw = slave_fd.as_raw_fd();
        let target_pid = status.pid;
        #[cfg(target_os = "linux")]
        let (max_pids, memory_bytes, seccomp_mode) = (
            spec.resources.max_pids,
            spec.resources.memory_mb * 1024 * 1024,
            spec.seccomp_mode,
        );
        #[cfg(not(target_os = "linux"))]
        let _ = spec;

        let mut cmd = Command::new(program);
        cmd.args(args)
            .env(
                "TERM",
                std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned()),
            )
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            );

        #[cfg(target_os = "linux")]
        let ns_fds = target_pid.and_then(open_live_ns_fds);
        #[cfg(not(target_os = "linux"))]
        let _ = target_pid;

        // SAFETY: standard PTY slave promotion + optional `setns(2)` container namespace entry + seccomp.
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                if let Some(ref fds) = ns_fds {
                    for &(fd, flag) in &fds.entries[..fds.len] {
                        if libc::setns(fd, flag) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    let _ = libc::chdir(c"/".as_ptr());
                }
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[cfg(target_os = "macos")]
                let tiocsctty: libc::c_ulong = libc::c_ulong::from(libc::TIOCSCTTY);
                #[cfg(not(target_os = "macos"))]
                let tiocsctty = libc::TIOCSCTTY;
                let _ = libc::ioctl(slave_raw, tiocsctty, 0);
                libc::dup2(slave_raw, 0);
                libc::dup2(slave_raw, 1);
                libc::dup2(slave_raw, 2);
                if slave_raw > 2 {
                    libc::close(slave_raw);
                }
                #[cfg(target_os = "linux")]
                crate::backend::linux_ns::apply_seccomp_and_rlimits(
                    max_pids,
                    memory_bytes,
                    seccomp_mode,
                )?;
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        drop(slave_fd);

        let _raw_guard = RawTermiosGuard::enter();
        let master_raw = master_fd.as_raw_fd();
        let master_dup = unsafe { libc::dup(master_raw) };
        let writer_thread = if master_dup >= 0 {
            let mut m_write = unsafe { std::fs::File::from_raw_fd(master_dup) };
            Some(std::thread::spawn(move || {
                let mut stdin = std::io::stdin().lock();
                let mut buf = [0u8; 1024];
                while let Ok(n) = stdin.read(&mut buf) {
                    if n == 0 || m_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = m_write.flush();
                }
            }))
        } else {
            None
        };

        let mut m_read = std::fs::File::from(master_fd);
        let mut stdout = std::io::stdout().lock();
        let mut buf = [0u8; 4096];
        while let Ok(n) = m_read.read(&mut buf) {
            if n == 0 || stdout.write_all(&buf[..n]).is_err() {
                break;
            }
            let _ = stdout.flush();
        }
        let code = child.wait()?.code().unwrap_or(0);
        drop(writer_thread);
        Ok(code)
    }
}

#[cfg(unix)]
struct RawTermiosGuard {
    orig: Option<libc::termios>,
}

#[cfg(unix)]
impl RawTermiosGuard {
    fn enter() -> Self {
        // SAFETY: querying and enabling raw mode on stdin TTY if interactive.
        unsafe {
            if libc::isatty(0) != 1 {
                return Self { orig: None };
            }
            let mut orig = std::mem::zeroed::<libc::termios>();
            if libc::tcgetattr(0, &raw mut orig) != 0 {
                return Self { orig: None };
            }
            let mut raw = orig;
            libc::cfmakeraw(&raw mut raw);
            let _ = libc::tcsetattr(0, libc::TCSANOW, &raw const raw);
            Self { orig: Some(orig) }
        }
    }
}

#[cfg(unix)]
impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.orig {
            // SAFETY: restoring saved original stdin termios settings.
            unsafe {
                let _ = libc::tcsetattr(0, libc::TCSANOW, &raw const orig);
            }
        }
    }
}

#[cfg(unix)]
fn detect_terminal_size() -> (u16, u16) {
    // SAFETY: TIOCGWINSZ query on stdout.
    unsafe {
        let mut ws = std::mem::zeroed::<libc::winsize>();
        if libc::ioctl(1, libc::TIOCGWINSZ, &raw mut ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (120, 36)
}

#[cfg(target_os = "linux")]
struct LiveNsFds {
    entries: [(RawFd, libc::c_int); 4],
    len: usize,
}

#[cfg(target_os = "linux")]
impl Drop for LiveNsFds {
    fn drop(&mut self) {
        for &(fd, _) in &self.entries[..self.len] {
            if fd >= 0 {
                // SAFETY: closing owned namespace FDs.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn open_live_ns_fds(pid: u32) -> Option<LiveNsFds> {
    use std::os::unix::fs::MetadataExt;
    let self_mnt = std::fs::metadata("/proc/self/ns/mnt").ok()?.ino();
    let target_mnt = std::fs::metadata(format!("/proc/{pid}/ns/mnt")).ok()?.ino();
    if self_mnt == target_mnt {
        return None;
    }
    let self_user = std::fs::metadata("/proc/self/ns/user").ok()?.ino();
    let target_user = std::fs::metadata(format!("/proc/{pid}/ns/user"))
        .ok()?
        .ino();

    let mut entries = [(-1, 0); 4];
    let mut len = 0usize;
    let mut push = |name: &str, flag: libc::c_int| -> bool {
        let Ok(c) = std::ffi::CString::new(format!("/proc/{pid}/ns/{name}")) else {
            return false;
        };
        let ptr: &CStr = &c;
        // SAFETY: opening `/proc/<pid>/ns/*` with O_RDONLY | O_CLOEXEC.
        let fd = unsafe { libc::open(ptr.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return false;
        }
        entries[len] = (fd, flag);
        len += 1;
        true
    };

    if target_user != self_user && !push("user", libc::CLONE_NEWUSER) {
        return None;
    }
    if !push("mnt", libc::CLONE_NEWNS)
        || !push("uts", libc::CLONE_NEWUTS)
        || !push("ipc", libc::CLONE_NEWIPC)
    {
        for &(fd, _) in &entries[..len] {
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
        return None;
    }
    Some(LiveNsFds { entries, len })
}
