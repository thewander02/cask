use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Unified result alias for all Cask runtime operations.
pub type Result<T> = std::result::Result<T, CaskError>;

/// Structured error type covering every subsystem in Cask.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CaskError {
    #[error("invalid specification: {0}")]
    InvalidSpec(String),

    #[error("box not found: {0}")]
    BoxNotFound(String),

    #[error("box already exists: {0}")]
    BoxAlreadyExists(String),

    #[error("invalid state transition for box {id}: {from} -> {to}")]
    InvalidState {
        id: String,
        from: String,
        to: String,
    },

    #[error("backend unavailable ({backend}): {reason}")]
    BackendUnavailable { backend: String, reason: String },

    #[error("hypervisor API error ({vmm} {endpoint}): status {status}: {body}")]
    HypervisorApi {
        vmm: &'static str,
        endpoint: String,
        status: u16,
        body: String,
    },

    #[error("storage error at {path}: {message}")]
    Storage { path: PathBuf, message: String },

    #[error("OCI image error: {0}")]
    Oci(String),

    #[error("snapshot error: {0}")]
    Snapshot(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("ipam pool exhausted for subnet {0}")]
    IpamExhausted(String),

    #[error("process execution failed: {0}")]
    Process(String),

    #[error("operation timed out after {0:?}")]
    Timeout(std::time::Duration),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

impl CaskError {
    pub fn storage(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::Storage {
            path: path.into(),
            message: message.into(),
        }
    }
}
