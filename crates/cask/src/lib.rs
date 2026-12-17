//! # Cask — Modular Hybrid Container & MicroVM Runtime
//!
//! Cask is a standalone, zero-daemon Rust runtime library unifying lightweight container
//! ergonomics (websites, APIs, ephemeral builds) with hardware-isolated microVM & full VM
//! capabilities (databases, custom Linux OS guests).
//!
//! ## Key Subsystems
//! - [`spec`] — Declarative [`BoxSpec`], workload [`Profile`]s (`Web`, `Database`, `FullVm`, `Builder`),
//!   and composable [`ModuleSet`] flags.
//! - [`storage`] — O(1) Copy-on-Write cloning (`APFS clonefile`, Linux `FICLONE`, `zfs clone`),
//!   multi-core SIMD BLAKE3 CAS, and native OCI image unpacking with zero `dockerd`.
//! - [`protocol`] — Zero-copy 20-byte binary wire framing (`CASK` v1) over `AF_VSOCK` / `AF_UNIX`.
//! - [`snapshot`] — 4 KiB-aligned demand-paged `mmap` `.casksnap` checkpoints, parallel LZ4 compression,
//!   and incremental dirty-page diffing.
//! - [`network`] — Lock-free atomic bitmap CIDR IPAM, pure `nftables` TAP fabric, and async L4 wake proxy.
//! - [`backend`] — Pluggable backends: Cloud Hypervisor, Firecracker, Linux Namespaces/cgroups v2, and Native Sandbox.
//! - [`pool`] — Sharded warm pools and hot-standby `cask-init` workers for sub-millisecond warm execution.
//!
//! ## Quick Example
//!
//! ```
//! # #[cfg(feature = "runtime")]
//! # {
//! use cask_runtime::{BackendKind, BoxId, BoxSpec, Profile};
//!
//! let spec = BoxSpec::builder(Profile::Web)
//!     .id(BoxId::new("web-demo").unwrap())
//!     .backend(BackendKind::Auto)
//!     .command(["/bin/true"])
//!     .build()
//!     .unwrap();
//! assert_eq!(spec.profile, Profile::Web);
//! # }
//! ```

#[cfg(feature = "runtime")]
pub mod api;
#[cfg(feature = "runtime")]
pub mod backend;
#[cfg(feature = "runtime")]
pub mod capability;
#[cfg(feature = "runtime")]
pub mod compose;
#[cfg(feature = "runtime")]
pub mod daemon;
pub mod error;
#[cfg(feature = "runtime")]
pub mod network;
#[cfg(feature = "runtime")]
pub mod pool;
pub mod protocol;
#[cfg(feature = "runtime")]
pub mod pty;
#[cfg(feature = "runtime")]
pub mod runtime;
#[cfg(feature = "runtime")]
pub mod snapshot;
#[cfg(feature = "runtime")]
pub mod spec;
#[cfg(feature = "runtime")]
pub mod storage;
#[cfg(feature = "runtime")]
pub mod telemetry;
#[cfg(feature = "runtime")]
pub mod wake;

#[cfg(feature = "runtime")]
pub use api::CaskApiServer;
#[cfg(feature = "runtime")]
pub use capability::{CowStrategy, HostCapabilities};
#[cfg(feature = "runtime")]
pub use compose::{ServiceSpec, StackOrchestrator, StackSpec, StackUpReport};
#[cfg(feature = "runtime")]
pub use daemon::{CaskDaemon, DaemonClient, DaemonRequest, DaemonResponse};
pub use error::{CaskError, Result};
#[cfg(feature = "runtime")]
pub use pty::PtyRunner;
#[cfg(feature = "runtime")]
pub use runtime::{BoxResourceStats, CaskRuntime, RuntimeConfig};
#[cfg(feature = "runtime")]
pub use spec::{
    BackendKind, BoxId, BoxSpec, BoxSpecBuilder, BoxState, BoxStatus, ExecRequest, ExecResult,
    ImageSource, ModuleSet, NetworkSpec, PortMapping, PortProtocol, Profile, ResourceLimits,
    RestartPolicy, SeccompMode, VolumeMount, WakePolicy,
};
#[cfg(feature = "runtime")]
pub use wake::{WakeController, WakeOutcome};

/// Returns current UNIX timestamp in nanoseconds (available in minimal guest builds too).
pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}
