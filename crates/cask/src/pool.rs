use crate::error::Result;
use crate::network::IpamManager;
use crate::protocol::transport::{WireClient, WireStream};
use crate::protocol::wire::{ExecPayload, ExecResultPayload, Frame, OpCode};
use crate::spec::{BoxId, ExecRequest, ExecResult, Profile};
use crate::storage::cow::clone_path;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

/// Pre-materialized Box slot ready for instant sub-millisecond claim.
#[derive(Debug)]
pub struct WarmSlot {
    pub id: BoxId,
    pub profile: Profile,
    pub box_dir: PathBuf,
    pub rootfs_path: PathBuf,
    pub control_socket: PathBuf,
    pub assigned_ip: Ipv4Addr,
    pub prepared_us: u64,
}

/// Statistics for the sharded warm pool.
#[derive(Clone, Copy, Debug, Default)]
pub struct PoolStats {
    pub hits: u64,
    pub misses: u64,
    pub prepared: u64,
}

/// Sharded per-profile warm pool that pre-clones CoW rootfs directories and pre-allocates IPs
/// so Box acquisition takes single-digit microseconds.
#[derive(Debug)]
pub struct WarmPool {
    pool_dir: PathBuf,
    slots: DashMap<Profile, Mutex<VecDeque<WarmSlot>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    prepared: AtomicU64,
}

impl WarmPool {
    pub fn open(pool_dir: impl Into<PathBuf>) -> Result<Self> {
        let pool_dir = pool_dir.into();
        std::fs::create_dir_all(&pool_dir)?;
        Ok(Self {
            pool_dir,
            slots: DashMap::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prepared: AtomicU64::new(0),
        })
    }

    /// Pre-warms `count` Box slots for `profile` using O(1) CoW cloning and lock-free IPAM.
    pub fn prewarm(
        &self,
        profile: Profile,
        count: usize,
        template_rootfs: Option<&Path>,
        ipam: &IpamManager,
        network_id: &str,
        cidr: &str,
    ) -> Result<usize> {
        let mut created = 0usize;
        for _ in 0..count {
            let start = Instant::now();
            let id = BoxId::generate();
            let box_dir = self.pool_dir.join(id.as_str());
            let rootfs_path = box_dir.join("rootfs");
            let control_socket = box_dir.join("control.sock");
            std::fs::create_dir_all(&box_dir)?;
            if let Some(tpl) = template_rootfs {
                let _ = clone_path(tpl, &rootfs_path)?;
            } else {
                std::fs::create_dir_all(&rootfs_path)?;
            }
            let assigned_ip = ipam.allocate(network_id, cidr)?;
            let slot = WarmSlot {
                id,
                profile,
                box_dir,
                rootfs_path,
                control_socket,
                assigned_ip,
                prepared_us: start.elapsed().as_micros() as u64,
            };

            let queue = self
                .slots
                .entry(profile)
                .or_insert_with(|| Mutex::new(VecDeque::with_capacity(count)));
            queue.lock().push_back(slot);
            self.prepared.fetch_add(1, Ordering::Relaxed);
            created += 1;
        }
        Ok(created)
    }

    /// Acquires a pre-warmed slot in O(1) time.
    #[inline]
    pub fn acquire(&self, profile: Profile) -> Option<WarmSlot> {
        if let Some(entry) = self.slots.get(&profile) {
            if let Some(slot) = entry.lock().pop_front() {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(slot);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn available(&self, profile: Profile) -> usize {
        self.slots.get(&profile).map_or(0, |q| q.lock().len())
    }

    pub fn stats(&self) -> PoolStats {
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            prepared: self.prepared.load(Ordering::Relaxed),
        }
    }
}

/// Pre-booted `cask-init` standby worker holding an already-open binary UDS channel.
#[derive(Debug)]
pub struct StandbyWorker {
    pub id: BoxId,
    pub socket_path: PathBuf,
    stream: tokio::sync::Mutex<WireStream<UnixStream>>,
    child: tokio::sync::Mutex<Child>,
    next_stream_id: AtomicU32,
}

impl StandbyWorker {
    /// Boots a standby `cask-init` worker and waits until its binary wire socket is connected.
    pub async fn spawn(init_bin: &Path, work_dir: &Path) -> Result<Self> {
        let id = BoxId::generate();
        let worker_dir = work_dir.join(id.as_str());
        std::fs::create_dir_all(&worker_dir)?;
        let socket_path = worker_dir.join("standby.sock");
        let _ = std::fs::remove_file(&socket_path);

        let child = Command::new(init_bin)
            .arg("--socket")
            .arg(&socket_path)
            .arg("--box-id")
            .arg(id.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Ok(s) = WireClient::connect_uds(&socket_path).await {
                break s;
            }
            if Instant::now() >= deadline {
                return Err(crate::error::CaskError::Timeout(Duration::from_secs(2)));
            }
            tokio::time::sleep(Duration::from_micros(200)).await;
        };

        Ok(Self {
            id,
            socket_path,
            stream: tokio::sync::Mutex::new(stream),
            child: tokio::sync::Mutex::new(child),
            next_stream_id: AtomicU32::new(1),
        })
    }

    /// Executes a command over the already-open binary control channel with zero container startup latency.
    pub async fn exec(&self, req: ExecRequest) -> Result<ExecResult> {
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let payload = ExecPayload {
            command: req.command,
            workdir: req.workdir.map(|p| p.to_string_lossy().into_owned()),
            env: req.env,
        };
        let mut stream = self.stream.lock().await;
        stream
            .send_frame(&Frame::new(OpCode::Exec, sid, payload.encode_binary()))
            .await?;

        loop {
            let Some(resp) = stream.recv_frame().await? else {
                return Err(crate::error::CaskError::Protocol(
                    "standby worker closed wire channel".to_owned(),
                ));
            };
            if resp.op == OpCode::ExecResult && resp.stream_id == sid {
                let res = ExecResultPayload::decode_binary(&resp.payload)?;
                return Ok(ExecResult {
                    exit_code: res.exit_code,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    duration_us: res.duration_us,
                });
            }
            if resp.op == OpCode::Error && resp.stream_id == sid {
                return Err(crate::error::CaskError::Process(
                    String::from_utf8_lossy(&resp.payload).into_owned(),
                ));
            }
        }
    }

    /// Sends a lightweight binary `Ping` -> `Pong` health probe over the wire channel.
    pub async fn ping(&self) -> Result<u64> {
        let start = Instant::now();
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let mut stream = self.stream.lock().await;
        stream
            .send_frame(&Frame::new(OpCode::Ping, sid, bytes::Bytes::new()))
            .await?;
        let Some(resp) = stream.recv_frame().await? else {
            return Err(crate::error::CaskError::Protocol(
                "standby worker closed during ping".to_owned(),
            ));
        };
        if resp.op != OpCode::Pong {
            return Err(crate::error::CaskError::Protocol(format!(
                "expected Pong, got {:?}",
                resp.op
            )));
        }
        Ok(start.elapsed().as_nanos() as u64)
    }

    pub async fn shutdown(&self) {
        {
            let mut stream = self.stream.lock().await;
            let _ = stream
                .send_frame(&Frame::new(OpCode::Shutdown, 0, bytes::Bytes::new()))
                .await;
        }
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Pool of hot-standby `cask-init` workers for sub-millisecond warm execution.
#[derive(Debug)]
pub struct StandbyWorkerPool {
    workers: Vec<Arc<StandbyWorker>>,
    cursor: AtomicU64,
}

impl StandbyWorkerPool {
    pub async fn start(init_bin: &Path, work_dir: &Path, size: usize) -> Result<Self> {
        std::fs::create_dir_all(work_dir)?;
        let mut workers = Vec::with_capacity(size);
        for _ in 0..size.max(1) {
            workers.push(Arc::new(StandbyWorker::spawn(init_bin, work_dir).await?));
        }
        Ok(Self {
            workers,
            cursor: AtomicU64::new(0),
        })
    }

    #[inline]
    pub fn pick(&self) -> Arc<StandbyWorker> {
        let idx = (self.cursor.fetch_add(1, Ordering::Relaxed) as usize) % self.workers.len();
        Arc::clone(&self.workers[idx])
    }

    pub async fn shutdown_all(&self) {
        for w in &self.workers {
            w.shutdown().await;
        }
    }
}
