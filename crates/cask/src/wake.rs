use crate::error::{CaskError, Result};
use crate::network::TapDeviceSpec;
use crate::runtime::CaskRuntime;
use crate::snapshot::{MappedSnapshot, SnapshotCompression};
use crate::spec::{now_ms, BackendKind, BoxId, BoxState};
use dashmap::DashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Notify;

#[derive(Debug)]
enum FrozenTarget {
    DemandPagedCaskSnap {
        snapshot_id: String,
    },
    CloudHypervisorVm {
        snap_dir: PathBuf,
        box_dir: PathBuf,
        tap: Option<TapDeviceSpec>,
        vsock_socket: PathBuf,
    },
    FirecrackerVm {
        snapshot_path: PathBuf,
        mem_file_path: PathBuf,
        box_dir: PathBuf,
        tap: Option<TapDeviceSpec>,
        vsock_socket: PathBuf,
        diff: bool,
    },
}

#[derive(Debug)]
struct WakeEntry {
    target: FrozenTarget,
    last_activity_ms: AtomicU64,
    waking: AtomicBool,
    wake_notify: Arc<Notify>,
    wake_count: AtomicU64,
    last_error: parking_lot::Mutex<Option<String>>,
}

/// Telemetry returned by a scale-to-zero wake operation.
#[derive(Clone, Copy, Debug)]
pub struct WakeOutcome {
    pub was_frozen: bool,
    pub coalesced: bool,
    pub wake_latency_us: u64,
}

/// Single-flight Scale-to-Zero controller unifying `CaskRuntime`, `SnapshotEngine`,
/// Cloud Hypervisor (`/api/v1/vm.snapshot` + `/api/v1/vm.restore`), and Firecracker
/// (`/snapshot/create` + `/snapshot/load`).
///
/// Freezes idle `Profile::Web` Boxes to 0 MB active RAM and transparently wakes them on demand
/// (with TAP + vsock reconnect on hardware KVM microVMs). Concurrent requests arriving while a
/// Box is waking coalesce onto a single restore via `tokio::sync::Notify`.
#[derive(Debug)]
pub struct WakeController {
    runtime: Arc<CaskRuntime>,
    entries: DashMap<BoxId, Arc<WakeEntry>>,
    total_freezes: AtomicU64,
    total_wakes: AtomicU64,
    total_coalesced: AtomicU64,
}

impl WakeController {
    pub fn new(runtime: Arc<CaskRuntime>) -> Self {
        Self {
            runtime,
            entries: DashMap::new(),
            total_freezes: AtomicU64::new(0),
            total_wakes: AtomicU64::new(0),
            total_coalesced: AtomicU64::new(0),
        }
    }

    /// Freezes a running hardware microVM (`CloudHypervisor` or `Firecracker`) directly via its
    /// native hypervisor snapshot API, freeing 100% of active VM RAM while preserving full guest state.
    pub async fn freeze_vm(&self, id: &BoxId) -> Result<String> {
        let status = self.runtime.status(id)?;
        let box_dir = self.runtime.box_dir(id)?;
        let snapshot_id = format!("vmwake-{}-{}", id.as_str(), now_ms());
        let snap_root = self
            .runtime
            .data_dir()
            .join("vm-snapshots")
            .join(&snapshot_id);
        std::fs::create_dir_all(&snap_root)?;

        match status.backend {
            BackendKind::CloudHypervisor => {
                let (vsock_socket, tap) = self
                    .runtime
                    .cloud_hypervisor()
                    .instance_endpoints(id)
                    .unwrap_or_else(|| (box_dir.join("vsock.sock"), None));
                self.runtime
                    .cloud_hypervisor()
                    .snapshot_vm(id, &snap_root)
                    .await?;
                let _ = self.runtime.stop(id).await?;
                self.runtime.mark_box_state(id, BoxState::Frozen, None);

                self.entries.insert(
                    id.clone(),
                    Arc::new(WakeEntry {
                        target: FrozenTarget::CloudHypervisorVm {
                            snap_dir: snap_root,
                            box_dir,
                            tap,
                            vsock_socket,
                        },
                        last_activity_ms: AtomicU64::new(now_ms()),
                        waking: AtomicBool::new(false),
                        wake_notify: Arc::new(Notify::new()),
                        wake_count: AtomicU64::new(0),
                        last_error: parking_lot::Mutex::new(None),
                    }),
                );
                self.total_freezes.fetch_add(1, Ordering::Relaxed);
                Ok(snapshot_id)
            }
            BackendKind::Firecracker => {
                let (vsock_socket, tap) = self
                    .runtime
                    .firecracker()
                    .instance_endpoints(id)
                    .unwrap_or_else(|| (box_dir.join("fc-vsock.sock"), None));
                let snapshot_path = snap_root.join("vmstate.snap");
                let mem_file_path = snap_root.join("memory.mem");
                self.runtime
                    .firecracker()
                    .create_snapshot(id, &snapshot_path, &mem_file_path, false)
                    .await?;
                let _ = self.runtime.stop(id).await?;
                self.runtime.mark_box_state(id, BoxState::Frozen, None);

                self.entries.insert(
                    id.clone(),
                    Arc::new(WakeEntry {
                        target: FrozenTarget::FirecrackerVm {
                            snapshot_path,
                            mem_file_path,
                            box_dir,
                            tap,
                            vsock_socket,
                            diff: false,
                        },
                        last_activity_ms: AtomicU64::new(now_ms()),
                        waking: AtomicBool::new(false),
                        wake_notify: Arc::new(Notify::new()),
                        wake_count: AtomicU64::new(0),
                        last_error: parking_lot::Mutex::new(None),
                    }),
                );
                self.total_freezes.fetch_add(1, Ordering::Relaxed);
                Ok(snapshot_id)
            }
            _ => self.freeze(id, &[]).await,
        }
    }

    /// Freezes a running Box into a demand-paged `.casksnap` and stops its active process/VM.
    pub async fn freeze(&self, id: &BoxId, memory_image: &[u8]) -> Result<String> {
        let snapshot_id = format!("wake-{}-{}", id.as_str(), now_ms());
        let _info = self.runtime.snapshot(
            id,
            &snapshot_id,
            memory_image,
            SnapshotCompression::RawDemandPaged,
        )?;
        let _ = self.runtime.stop(id).await?;
        self.runtime.mark_box_state(id, BoxState::Frozen, None);

        self.entries.insert(
            id.clone(),
            Arc::new(WakeEntry {
                target: FrozenTarget::DemandPagedCaskSnap {
                    snapshot_id: snapshot_id.clone(),
                },
                last_activity_ms: AtomicU64::new(now_ms()),
                waking: AtomicBool::new(false),
                wake_notify: Arc::new(Notify::new()),
                wake_count: AtomicU64::new(0),
                last_error: parking_lot::Mutex::new(None),
            }),
        );
        self.total_freezes.fetch_add(1, Ordering::Relaxed);
        Ok(snapshot_id)
    }

    /// Ensures `id` is running, performing a single-flight restore if frozen
    /// (Cloud Hypervisor `/api/v1/vm.restore`, Firecracker `/snapshot/load`, or `.casksnap` mmap).
    pub async fn ensure_awake(&self, id: &BoxId) -> Result<(WakeOutcome, Option<MappedSnapshot>)> {
        let start = Instant::now();

        if let Ok(status) = self.runtime.status(id) {
            if status.state == BoxState::Running {
                if let Some(entry) = self.entries.get(id) {
                    entry.last_activity_ms.store(now_ms(), Ordering::Relaxed);
                }
                return Ok((
                    WakeOutcome {
                        was_frozen: false,
                        coalesced: false,
                        wake_latency_us: start.elapsed().as_micros() as u64,
                    },
                    None,
                ));
            }
        }

        let entry = self
            .entries
            .get(id)
            .ok_or_else(|| CaskError::BoxNotFound(id.to_string()))?
            .clone();

        // Single-flight gate: register waiter BEFORE compare_exchange to prevent lost-wakeup deadlocks.
        let notified = entry.wake_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if entry
            .waking
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            if entry.waking.load(Ordering::Acquire) {
                notified.await;
            }
            if let Some(err_msg) = entry.last_error.lock().clone() {
                return Err(CaskError::Snapshot(err_msg));
            }
            self.total_coalesced.fetch_add(1, Ordering::Relaxed);
            return Ok((
                WakeOutcome {
                    was_frozen: true,
                    coalesced: true,
                    wake_latency_us: start.elapsed().as_micros() as u64,
                },
                None,
            ));
        }

        let wake_res: Result<Option<MappedSnapshot>> = match &entry.target {
            FrozenTarget::DemandPagedCaskSnap { snapshot_id } => self
                .runtime
                .restore_demand_paged_in_place(snapshot_id, id)
                .await
                .map(|(_status, mapped)| Some(mapped)),
            FrozenTarget::CloudHypervisorVm {
                snap_dir,
                box_dir,
                tap,
                vsock_socket,
            } => {
                let res = self
                    .runtime
                    .cloud_hypervisor()
                    .restore_vm(id, snap_dir, box_dir, tap.clone(), vsock_socket.clone())
                    .await;
                res.map(|started| {
                    self.runtime
                        .mark_box_state(id, BoxState::Running, started.pid);
                    None
                })
            }
            FrozenTarget::FirecrackerVm {
                snapshot_path,
                mem_file_path,
                box_dir,
                tap,
                vsock_socket,
                diff,
            } => {
                let res = self
                    .runtime
                    .firecracker()
                    .load_snapshot(
                        id,
                        snapshot_path,
                        mem_file_path,
                        box_dir,
                        tap.clone(),
                        vsock_socket.clone(),
                        *diff,
                    )
                    .await;
                res.map(|started| {
                    self.runtime
                        .mark_box_state(id, BoxState::Running, started.pid);
                    None
                })
            }
        };

        *entry.last_error.lock() = wake_res.as_ref().err().map(ToString::to_string);
        entry.waking.store(false, Ordering::Release);
        entry.last_activity_ms.store(now_ms(), Ordering::Relaxed);
        entry.wake_count.fetch_add(1, Ordering::Relaxed);
        entry.wake_notify.notify_waiters();

        let mapped = wake_res?;
        self.total_wakes.fetch_add(1, Ordering::Relaxed);
        Ok((
            WakeOutcome {
                was_frozen: true,
                coalesced: false,
                wake_latency_us: start.elapsed().as_micros() as u64,
            },
            mapped,
        ))
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.total_freezes.load(Ordering::Relaxed),
            self.total_wakes.load(Ordering::Relaxed),
            self.total_coalesced.load(Ordering::Relaxed),
        )
    }
}
