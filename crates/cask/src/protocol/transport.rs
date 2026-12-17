use crate::error::{CaskError, Result};
use crate::protocol::wire::{Frame, FrameHeader, FLAG_CRC32C, HEADER_LEN, MAX_PAYLOAD_LEN};
use bytes::{Buf, BytesMut};
use std::io::IoSlice;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const INITIAL_BUF_CAP: usize = 4 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 256 * 1024;

/// Default guest `AF_VSOCK` port used by `cask-init` for binary control frames.
pub const DEFAULT_VSOCK_PORT: u32 = 5000;

/// Buffered zero-copy binary stream running over `AF_UNIX`, `AF_VSOCK`, or `virtio-serial`.
#[derive(Debug)]
pub struct WireStream<S> {
    inner: S,
    read_buf: BytesMut,
    write_buf: BytesMut,
}

impl<S> WireStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
            write_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        }
    }

    pub fn with_read_buf(inner: S, read_buf: BytesMut) -> Self {
        Self {
            inner,
            read_buf,
            write_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        }
    }

    /// Encodes and flushes a single frame immediately.
    /// Fast-paths zero-payload frames on the stack and uses vectored I/O for large payloads
    /// so `write_buf` never copies multi-megabyte buffers.
    pub async fn send_frame(&mut self, frame: &Frame) -> Result<()> {
        if frame.payload.is_empty() {
            let mut hdr = [0u8; HEADER_LEN];
            FrameHeader {
                op: frame.op,
                flags: frame.flags,
                stream_id: frame.stream_id,
                payload_len: 0,
                checksum: 0,
            }
            .encode_into(&mut hdr);
            self.inner.write_all(&hdr).await?;
            return Ok(());
        }
        if frame.payload.len() > 512 {
            if frame.payload.len() > MAX_PAYLOAD_LEN {
                return Err(CaskError::Protocol(format!(
                    "payload size {} exceeds max {MAX_PAYLOAD_LEN}",
                    frame.payload.len()
                )));
            }
            let checksum = if (frame.flags & FLAG_CRC32C) != 0 {
                crc32fast::hash(&frame.payload)
            } else {
                0
            };
            let mut hdr = [0u8; HEADER_LEN];
            FrameHeader {
                op: frame.op,
                flags: frame.flags,
                stream_id: frame.stream_id,
                payload_len: frame.payload.len() as u32,
                checksum,
            }
            .encode_into(&mut hdr);
            write_vectored_pair(&mut self.inner, &hdr, &frame.payload).await?;
            return Ok(());
        }
        self.write_buf.clear();
        frame.encode_into(&mut self.write_buf)?;
        self.inner.write_all(&self.write_buf).await?;
        Ok(())
    }

    /// Queues a frame into the write buffer without flushing (for batching high-rate log/control traffic).
    pub fn queue_frame(&mut self, frame: &Frame) -> Result<()> {
        frame.encode_into(&mut self.write_buf)
    }

    /// Flushes all queued frames in one syscall.
    pub async fn flush_queued(&mut self) -> Result<()> {
        if !self.write_buf.is_empty() {
            self.inner.write_all(&self.write_buf).await?;
            self.write_buf.clear();
            if self.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
                self.write_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
            }
        }
        Ok(())
    }

    /// Reads the next complete binary frame, returning `Ok(None)` on clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<Frame>> {
        loop {
            if let Some(frame) = Frame::decode_from(&mut self.read_buf)? {
                if self.read_buf.is_empty() {
                    if self.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
                        self.read_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
                    } else {
                        self.read_buf.clear();
                    }
                }
                return Ok(Some(frame));
            }
            if let Some(total) = Frame::peek_total_len(&self.read_buf)? {
                let needed = total.saturating_sub(self.read_buf.len());
                if self.read_buf.capacity() - self.read_buf.len() < needed {
                    self.read_buf.reserve(needed);
                }
            } else if self.read_buf.capacity() - self.read_buf.len() < 1024 {
                self.read_buf.reserve(INITIAL_BUF_CAP);
            }
            let n = self.inner.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(CaskError::Protocol(
                    "unexpected EOF mid-frame on control channel".to_owned(),
                ));
            }
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

/// Host-side UDS listener accepting connections from `cask-init` (directly or via Cloud Hypervisor/Firecracker vsock mux).
#[derive(Debug)]
pub struct WireServer {
    path: PathBuf,
    listener: UnixListener,
}

impl WireServer {
    pub fn bind(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        Ok(Self { path, listener })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn accept(&self) -> Result<WireStream<UnixStream>> {
        let (stream, _) = self.listener.accept().await?;
        Ok(WireStream::new(stream))
    }
}

impl Drop for WireServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Client connector for `cask-init` or host-side vsock UDS endpoints.
#[derive(Debug)]
pub struct WireClient;

impl WireClient {
    /// Connects to a host Unix socket (or Cloud Hypervisor / Firecracker vsock proxy socket).
    pub async fn connect_uds(path: &Path) -> Result<WireStream<UnixStream>> {
        let stream = UnixStream::connect(path).await?;
        Ok(WireStream::new(stream))
    }

    /// Connects to a Firecracker / Cloud Hypervisor host-side vsock UDS multiplexer and performs `CONNECT <port>\n`.
    pub async fn connect_vsock_mux(
        uds_path: &Path,
        guest_port: u32,
    ) -> Result<WireStream<UnixStream>> {
        let mut stream = UnixStream::connect(uds_path).await?;
        let handshake = format!("CONNECT {guest_port}\n");
        stream.write_all(handshake.as_bytes()).await?;
        let mut buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
        let nl_pos = loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                break pos;
            }
            if buf.len() >= 256 {
                return Err(CaskError::Protocol(
                    "vsock mux greeting exceeded 256 bytes".to_owned(),
                ));
            }
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(CaskError::Protocol(
                    "vsock mux closed during CONNECT".to_owned(),
                ));
            }
        };
        let line = std::str::from_utf8(&buf[..=nl_pos])
            .map_err(|e| CaskError::Protocol(format!("invalid vsock mux greeting: {e}")))?;
        if !line.starts_with("OK ") {
            return Err(CaskError::Protocol(format!(
                "vsock mux rejected port {guest_port}: {}",
                line.trim()
            )));
        }
        buf.advance(nl_pos + 1);
        Ok(WireStream::with_read_buf(stream, buf))
    }

    /// Connects directly to a Linux KVM guest over native kernel `AF_VSOCK` (`cid`, `port`).
    #[cfg(target_os = "linux")]
    pub async fn connect_vsock(cid: u32, port: u32) -> Result<WireStream<VsockStream>> {
        let stream = VsockStream::connect(cid, port).await?;
        Ok(WireStream::new(stream))
    }
}

/// Native Linux `AF_VSOCK` async listener (`VMADDR_CID_ANY` or explicit CID) backed by Tokio `AsyncFd`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct VsockListener {
    inner: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    port: u32,
}

#[cfg(target_os = "linux")]
impl VsockListener {
    /// Binds an `AF_VSOCK` stream socket to `(cid, port)` (e.g. `libc::VMADDR_CID_ANY`, `5000`).
    pub fn bind(cid: u32, port: u32) -> Result<Self> {
        use std::os::fd::{FromRawFd, OwnedFd};

        // SAFETY: creating a standard Linux AF_VSOCK non-blocking stream socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is freshly created and uniquely owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;

        // SAFETY: `addr` is a properly initialized `sockaddr_vm` matching `AF_VSOCK`.
        let bind_rc = unsafe {
            libc::bind(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: listening on a bound AF_VSOCK stream socket.
        let listen_rc = unsafe { libc::listen(fd, 128) };
        if listen_rc != 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: `owned` is a uniquely owned non-blocking socket fd.
        let inner = unsafe { tokio::io::unix::AsyncFd::register(owned) }
            .map_err(|e| CaskError::Io(e.into()))?;
        Ok(Self { inner, port })
    }

    pub const fn port(&self) -> u32 {
        self.port
    }

    /// Accepts an incoming `AF_VSOCK` connection and wraps it in a `WireStream<VsockStream>`.
    pub async fn accept(&self) -> Result<(WireStream<VsockStream>, u32)> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| {
                let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                // SAFETY: `accept4` on valid listening AF_VSOCK fd with properly sized peer struct.
                let client_fd = unsafe {
                    libc::accept4(
                        inner.as_raw_fd(),
                        (&raw mut peer).cast::<libc::sockaddr>(),
                        &raw mut len,
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if client_fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: `client_fd` is newly accepted and uniquely owned.
                let owned = unsafe { OwnedFd::from_raw_fd(client_fd) };
                Ok((owned, peer.svm_cid))
            }) {
                Ok(Ok((owned, peer_cid))) => {
                    let stream = VsockStream::from_owned_fd(owned)?;
                    return Ok((WireStream::new(stream), peer_cid));
                }
                Ok(Err(e)) => return Err(CaskError::Io(e)),
                Err(_would_block) => {}
            }
        }
    }
}

/// Async non-blocking Linux `AF_VSOCK` stream backed by Tokio `AsyncFd`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct VsockStream {
    inner: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> Result<Self> {
        // SAFETY: `fd` is a uniquely owned non-blocking socket fd.
        let inner = unsafe { tokio::io::unix::AsyncFd::register(fd) }
            .map_err(|e| CaskError::Io(e.into()))?;
        Ok(Self { inner })
    }

    /// Connects asynchronously to a remote vsock peer `(cid, port)`.
    pub async fn connect(cid: u32, port: u32) -> Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: creating a non-blocking AF_VSOCK stream socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(CaskError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: uniquely owned freshly created fd.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;

        // SAFETY: non-blocking connect on valid AF_VSOCK socket.
        let rc = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        let in_progress = if rc == 0 {
            false
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINPROGRESS) {
                true
            } else {
                return Err(CaskError::Io(err));
            }
        };

        let stream = Self::from_owned_fd(owned)?;
        if in_progress {
            let _ = stream.inner.writable().await?;
            let mut so_err: libc::c_int = 0;
            let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: querying SO_ERROR after async connect readiness.
            let g_rc = unsafe {
                libc::getsockopt(
                    stream.inner.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&raw mut so_err).cast::<libc::c_void>(),
                    &raw mut opt_len,
                )
            };
            if g_rc != 0 {
                return Err(CaskError::Io(std::io::Error::last_os_error()));
            }
            if so_err != 0 {
                return Err(CaskError::Io(std::io::Error::from_raw_os_error(so_err)));
            }
        }
        Ok(stream)
    }
}

#[cfg(target_os = "linux")]
impl AsyncRead for VsockStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::os::fd::AsRawFd;

        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };

            // SAFETY: reading directly into uninitialized buffer avoids 64 KiB memset(0) per poll;
            // we only pass initialized bytes forward via `assume_init(n)` on `Ok(n)`.
            let unfilled = unsafe { buf.unfilled_mut() };
            match guard.try_io(|inner| {
                // SAFETY: reading directly into uninitialized buffer avoids 64 KiB memset(0) per poll.
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        unfilled.as_mut_ptr().cast::<libc::c_void>(),
                        unfilled.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    // SAFETY: kernel initialized the first `n` bytes of `unfilled`.
                    unsafe {
                        buf.assume_init(n);
                    }
                    buf.advance(n);
                    return std::task::Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return std::task::Poll::Ready(Err(e)),
                Err(_would_block) => {}
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for VsockStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::os::fd::AsRawFd;

        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };

            match guard.try_io(|inner| {
                // SAFETY: writing valid immutable byte slice to non-blocking AF_VSOCK fd.
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        buf.as_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => return std::task::Poll::Ready(Ok(n)),
                Ok(Err(e)) => return std::task::Poll::Ready(Err(e)),
                Err(_would_block) => {}
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::os::fd::AsRawFd;
        // SAFETY: standard shutdown(SHUT_WR) on owned socket fd.
        unsafe {
            let _ = libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

async fn write_vectored_pair<W: AsyncWrite + Unpin>(
    writer: &mut W,
    a: &[u8],
    b: &[u8],
) -> std::io::Result<()> {
    let mut a_off = 0usize;
    let mut b_off = 0usize;
    while a_off < a.len() || b_off < b.len() {
        let n = if a_off < a.len() && b_off < b.len() {
            let bufs = [IoSlice::new(&a[a_off..]), IoSlice::new(&b[b_off..])];
            writer.write_vectored(&bufs).await?
        } else if a_off < a.len() {
            writer.write(&a[a_off..]).await?
        } else {
            writer.write(&b[b_off..]).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored returned 0",
            ));
        }
        let a_rem = a.len() - a_off;
        if n <= a_rem {
            a_off += n;
        } else {
            a_off = a.len();
            b_off += n - a_rem;
        }
    }
    Ok(())
}
