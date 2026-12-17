//! Shared Linux epoll log pump draining container stdout/stderr pipes into `LogRingBuffer`.

#[cfg(target_os = "linux")]
use crate::protocol::LogStreamKind;
#[cfg(target_os = "linux")]
use bytes::Bytes;
#[cfg(target_os = "linux")]
use dashmap::DashMap;
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Creates a `(read_end, write_end)` pipe where `read_end` is `O_CLOEXEC | O_NONBLOCK`
/// and `write_end` is `O_CLOEXEC` (safe to pass to `Stdio::from` or `SCM_RIGHTS`).
#[cfg(target_os = "linux")]
pub(crate) fn create_log_pipe() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: valid 2-element array passed to pipe2(O_CLOEXEC).
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Make read end non-blocking for the shared epoll log pump.
    unsafe {
        let flags = libc::fcntl(fds[0], libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        Ok((
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        ))
    }
}

/// Registers a non-blocking pipe read end on a single shared background Linux `epoll` thread
/// that drains stdout/stderr straight into `LogRingBuffer` — zero per-Box `tokio::spawn` tasks
/// and zero per-Box 16 KiB async Future allocations.
#[cfg(target_os = "linux")]
pub(crate) fn register_log_pipe(
    read_fd: std::os::fd::OwnedFd,
    kind: LogStreamKind,
    ring: Arc<crate::telemetry::LogRingBuffer>,
) {
    use std::os::fd::IntoRawFd;

    struct LogPump {
        epfd: libc::c_int,
        entries: Arc<DashMap<libc::c_int, (LogStreamKind, Arc<crate::telemetry::LogRingBuffer>)>>,
    }

    static PUMP: std::sync::OnceLock<LogPump> = std::sync::OnceLock::new();
    let pump = PUMP.get_or_init(|| {
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        let entries: Arc<
            DashMap<libc::c_int, (LogStreamKind, Arc<crate::telemetry::LogRingBuffer>)>,
        > = Arc::new(DashMap::new());
        if epfd >= 0 {
            let entries_bg = Arc::clone(&entries);
            let _ = std::thread::Builder::new()
                .name("cask-log-pump".to_owned())
                .spawn(move || {
                    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = unsafe { libc::epoll_wait(epfd, events.as_mut_ptr(), 64, -1) };
                        if n < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        for ev in &events[..n as usize] {
                            let fd = ev.u64 as libc::c_int;
                            let mut closed = false;
                            if let Some(entry) = entries_bg.get(&fd) {
                                let (stream_kind, ring_ref) = entry.value();
                                loop {
                                    let r = unsafe {
                                        libc::read(fd, buf.as_mut_ptr().cast(), buf.len())
                                    };
                                    match r.cmp(&0) {
                                        std::cmp::Ordering::Greater => {
                                            ring_ref.push(
                                                crate::now_ns(),
                                                *stream_kind,
                                                Bytes::copy_from_slice(&buf[..r as usize]),
                                            );
                                        }
                                        std::cmp::Ordering::Equal => {
                                            closed = true;
                                            break;
                                        }
                                        std::cmp::Ordering::Less => {
                                            let e = std::io::Error::last_os_error();
                                            if e.kind() == std::io::ErrorKind::WouldBlock {
                                                break;
                                            }
                                            closed = true;
                                            break;
                                        }
                                    }
                                }
                            } else {
                                closed = true;
                            }
                            if closed
                                || (ev.events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0
                                    && ev.events & libc::EPOLLIN as u32 == 0)
                            {
                                entries_bg.remove(&fd);
                                unsafe {
                                    libc::epoll_ctl(
                                        epfd,
                                        libc::EPOLL_CTL_DEL,
                                        fd,
                                        std::ptr::null_mut(),
                                    );
                                    libc::close(fd);
                                }
                            }
                        }
                    }
                });
        }
        LogPump { epfd, entries }
    });

    let raw = read_fd.into_raw_fd();
    if pump.epfd < 0 {
        unsafe {
            libc::close(raw);
        }
        return;
    }
    pump.entries.insert(raw, (kind, ring));
    let mut ev = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32,
        u64: raw as u64,
    };
    if unsafe { libc::epoll_ctl(pump.epfd, libc::EPOLL_CTL_ADD, raw, &raw mut ev) } != 0 {
        pump.entries.remove(&raw);
        unsafe {
            libc::close(raw);
        }
    }
}
