use crate::error::Result;
use crate::storage::cow::clone_path;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Content-addressed store statistics.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct CasStats {
    pub puts: u64,
    pub hits: u64,
    pub bytes_ingested: u64,
    pub bytes_deduplicated: u64,
}

/// High-throughput BLAKE3 Content-Addressed Store backed by CoW cloning.
///
/// Uses SIMD + Rayon parallel BLAKE3 hashing (5–15+ GB/s on modern CPUs)
/// instead of Docker's single-threaded SHA-256 layer pipeline.
#[derive(Debug)]
pub struct ContentStore {
    root: PathBuf,
    puts: AtomicU64,
    hits: AtomicU64,
    bytes_ingested: AtomicU64,
    bytes_deduplicated: AtomicU64,
}

impl ContentStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("blobs"))?;
        Ok(Self {
            root,
            puts: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            bytes_ingested: AtomicU64::new(0),
            bytes_deduplicated: AtomicU64::new(0),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Computes a parallel BLAKE3 hex digest of an in-memory buffer.
    pub fn hash_bytes(data: &[u8]) -> String {
        let mut hasher = blake3::Hasher::new();
        if data.len() >= 256 * 1024 {
            hasher.update_rayon(data);
        } else {
            hasher.update(data);
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Computes a parallel mmap-backed BLAKE3 hex digest of a file on disk.
    pub fn hash_file(path: &Path) -> Result<String> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_mmap_rayon(path)?;
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Stores raw bytes under their BLAKE3 digest, deduplicating automatically.
    pub fn put_bytes(&self, data: &[u8]) -> Result<(String, PathBuf)> {
        let digest = Self::hash_bytes(data);
        let blob_path = self.blob_path(&digest);
        self.puts.fetch_add(1, Ordering::Relaxed);
        if blob_path.exists() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.bytes_deduplicated
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            return Ok((digest, blob_path));
        }
        if let Some(parent) = blob_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = blob_path.with_extension("tmp");
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &blob_path)?;
        self.bytes_ingested
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok((digest, blob_path))
    }

    /// Stores a file on disk via O(1) CoW cloning into the CAS under its BLAKE3 digest.
    pub fn put_file(&self, src: &Path) -> Result<(String, PathBuf)> {
        let meta = fs::metadata(src)?;
        let digest = Self::hash_file(src)?;
        let blob_path = self.blob_path(&digest);
        self.puts.fetch_add(1, Ordering::Relaxed);
        if blob_path.exists() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.bytes_deduplicated
                .fetch_add(meta.len(), Ordering::Relaxed);
            return Ok((digest, blob_path));
        }
        if let Some(parent) = blob_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = clone_path(src, &blob_path)?;
        self.bytes_ingested.fetch_add(meta.len(), Ordering::Relaxed);
        Ok((digest, blob_path))
    }

    pub fn blob_path(&self, digest: &str) -> PathBuf {
        let prefix = digest.get(0..2).unwrap_or("00");
        self.root.join("blobs").join(prefix).join(digest)
    }

    pub fn exists(&self, digest: &str) -> bool {
        self.blob_path(digest).exists()
    }

    pub fn stats(&self) -> CasStats {
        CasStats {
            puts: self.puts.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            bytes_ingested: self.bytes_ingested.load(Ordering::Relaxed),
            bytes_deduplicated: self.bytes_deduplicated.load(Ordering::Relaxed),
        }
    }
}
