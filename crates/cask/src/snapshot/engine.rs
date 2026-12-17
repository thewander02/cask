use crate::error::{CaskError, Result};
use crate::spec::{now_ms, BoxId, BoxSpec, Profile};
use crate::storage::cow::clone_path;
use memmap2::{Mmap, MmapMut, MmapOptions};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

const SNAP_MAGIC: [u8; 8] = *b"CSKSNAP1";
const SNAP_VERSION: u32 = 1;
/// 4 KiB alignment enabling direct zero-copy `mmap` of VM/Box memory regions.
pub const SNAPSHOT_PAGE_SIZE: usize = 4096;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCompression {
    /// Raw 4 KiB page-aligned memory region for instant O(1) demand-paged `mmap` restore.
    RawDemandPaged = 1,
    /// Parallel chunked LZ4 compression for compact cold storage.
    Lz4Parallel = 2,
    /// Incremental dirty-page diff against a parent memory buffer.
    IncrementalDirty = 3,
    /// SIMD zero-page elision + parallel LZ4 compression + anonymous zero-page `mmap` restore.
    SparseLz4Parallel = 4,
}

impl SnapshotCompression {
    const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::RawDemandPaged),
            2 => Some(Self::Lz4Parallel),
            3 => Some(Self::IncrementalDirty),
            4 => Some(Self::SparseLz4Parallel),
            _ => None,
        }
    }
}

/// Metadata persisted inside every `.casksnap` archive.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub snapshot_id: String,
    pub box_id: BoxId,
    pub profile: Profile,
    pub spec: BoxSpec,
    pub parent_snapshot_id: Option<String>,
    pub rootfs_clone_path: Option<PathBuf>,
    pub vcpu_state: BTreeMap<String, String>,
    pub created_at_ms: u64,
}

/// Summary returned after creating or restoring a snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub snapshot_id: String,
    pub path: PathBuf,
    pub mode: SnapshotCompression,
    pub memory_size_bytes: u64,
    pub stored_payload_bytes: u64,
    pub dirty_pages: u64,
    pub total_pages: u64,
    pub duration_us: u64,
}

/// Demand-paged memory-mapped handle returned on instant restore.
#[derive(Debug)]
pub struct MappedSnapshot {
    pub metadata: SnapshotMetadata,
    pub mode: SnapshotCompression,
    pub memory_size: usize,
    pub restore_us: u64,
    mmap: Mmap,
    mem_offset: usize,
}

impl MappedSnapshot {
    /// Zero-copy slice directly into the demand-paged memory region.
    #[inline]
    pub fn memory_slice(&self) -> &[u8] {
        &self.mmap[self.mem_offset..self.mem_offset + self.memory_size]
    }

    /// Touches `hot_pages` pages to simulate/measure realistic warm working-set faulting.
    pub fn fault_working_set(&self, hot_pages: usize) -> u64 {
        let slice = self.memory_slice();
        let max_pages = slice.len() / SNAPSHOT_PAGE_SIZE;
        let count = hot_pages.min(max_pages);
        let mut acc = 0u64;
        for page in 0..count {
            let offset = page * SNAPSHOT_PAGE_SIZE;
            acc = acc.wrapping_add(u64::from(slice[offset]));
        }
        acc
    }
}

/// High-performance snapshot engine supporting:
/// 1. 4 KiB-aligned `mmap` demand-paged snapshots (sub-100 µs restore even for 256 MiB+ RAM).
/// 2. Multi-core Rayon + LZ4 chunk compression (multi-GB/s cold checkpoints).
/// 3. Parallel dirty-page incremental snapshots (only writes changed 4 KiB pages).
/// 4. Atomic CoW rootfs/volume cloning alongside memory state.
#[derive(Debug)]
pub struct SnapshotEngine {
    root: PathBuf,
}

impl SnapshotEngine {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn snapshot_path(&self, snapshot_id: &str) -> PathBuf {
        let safe_id: String = snapshot_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let safe_id = safe_id.trim_matches('.');
        let name = if safe_id.is_empty() {
            "invalid"
        } else {
            safe_id
        };
        self.root.join(format!("{name}.casksnap"))
    }

    pub fn rootfs_snapshot_path(&self, snapshot_id: &str) -> PathBuf {
        let safe_id: String = snapshot_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let safe_id = safe_id.trim_matches('.');
        let name = if safe_id.is_empty() {
            "invalid"
        } else {
            safe_id
        };
        self.root.join(format!("{name}.rootfs"))
    }

    /// Captures a complete Box checkpoint: O(1) CoW rootfs clone + memory/state `.casksnap`.
    pub fn capture(
        &self,
        snapshot_id: &str,
        mut metadata: SnapshotMetadata,
        rootfs_source: Option<&Path>,
        memory: &[u8],
        mode: SnapshotCompression,
    ) -> Result<SnapshotInfo> {
        let start = Instant::now();
        snapshot_id.clone_into(&mut metadata.snapshot_id);
        metadata.created_at_ms = now_ms();

        if let Some(src) = rootfs_source {
            if src.exists() {
                let dst = self.rootfs_snapshot_path(snapshot_id);
                let _ = clone_path(src, &dst)?;
                metadata.rootfs_clone_path = Some(dst);
            }
        }

        let meta_bytes = serde_json::to_vec(&metadata)?;
        let meta_aligned_len = align_up(meta_bytes.len(), SNAPSHOT_PAGE_SIZE);
        let payload_offset = SNAPSHOT_PAGE_SIZE + meta_aligned_len;

        let path = self.snapshot_path(snapshot_id);
        let total_pages = (memory.len().div_ceil(SNAPSHOT_PAGE_SIZE)) as u64;

        let (stored_payload_bytes, dirty_pages) = match mode {
            SnapshotCompression::RawDemandPaged => {
                let total_file_len = payload_offset + memory.len();
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&path)?;
                file.set_len(total_file_len as u64)?;
                // SAFETY: exclusive newly created file sized to `total_file_len`.
                let mut mmap = unsafe { MmapMut::map_mut(&file)? };

                write_header(
                    &mut mmap[0..SNAPSHOT_PAGE_SIZE],
                    mode,
                    memory.len() as u64,
                    meta_bytes.len() as u64,
                    payload_offset as u64,
                    memory.len() as u64,
                    total_pages,
                );
                mmap[SNAPSHOT_PAGE_SIZE..SNAPSHOT_PAGE_SIZE + meta_bytes.len()]
                    .copy_from_slice(&meta_bytes);
                mmap[payload_offset..payload_offset + memory.len()].copy_from_slice(memory);
                mmap.flush_async()?;
                (memory.len() as u64, total_pages)
            }
            SnapshotCompression::Lz4Parallel => {
                // Split memory into 1 MiB chunks and compress in parallel across all cores.
                const CHUNK_SIZE: usize = 1024 * 1024;
                let chunks: Vec<Vec<u8>> = memory
                    .par_chunks(CHUNK_SIZE)
                    .map(lz4_flex::compress_prepend_size)
                    .collect();

                let mut payload =
                    Vec::with_capacity(chunks.iter().map(|c| c.len() + 4).sum::<usize>() + 4);
                payload.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
                for c in &chunks {
                    payload.extend_from_slice(&(c.len() as u32).to_le_bytes());
                    payload.extend_from_slice(c);
                }

                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path)?;
                let mut header = [0u8; SNAPSHOT_PAGE_SIZE];
                write_header(
                    &mut header,
                    mode,
                    memory.len() as u64,
                    meta_bytes.len() as u64,
                    payload_offset as u64,
                    payload.len() as u64,
                    total_pages,
                );
                file.write_all(&header)?;
                file.write_all(&meta_bytes)?;
                let pad = meta_aligned_len - meta_bytes.len();
                if pad > 0 {
                    file.write_all(&vec![0u8; pad])?;
                }
                file.write_all(&payload)?;
                (payload.len() as u64, total_pages)
            }
            SnapshotCompression::SparseLz4Parallel => {
                const PAGES_PER_BLOCK: usize = 64;
                // Scan 4 KiB pages across all cores using 128-bit SIMD chunks, elide all-zero pages,
                // and LZ4-compress non-zero pages in parallel chunks of 64 pages (256 KiB).
                let non_zero_indices: Vec<u32> = memory
                    .par_chunks(SNAPSHOT_PAGE_SIZE)
                    .enumerate()
                    .filter_map(|(i, page)| (!is_zero_page_simd(page)).then_some(i as u32))
                    .collect();
                let nz_count = non_zero_indices.len();

                let blocks: Vec<Vec<u8>> = non_zero_indices
                    .par_chunks(PAGES_PER_BLOCK)
                    .map(|idx_slice| {
                        let mut raw = Vec::with_capacity(idx_slice.len() * SNAPSHOT_PAGE_SIZE);
                        for &pidx in idx_slice {
                            let off = (pidx as usize) * SNAPSHOT_PAGE_SIZE;
                            let end = (off + SNAPSHOT_PAGE_SIZE).min(memory.len());
                            raw.extend_from_slice(&memory[off..end]);
                        }
                        lz4_flex::compress_prepend_size(&raw)
                    })
                    .collect();

                let mut payload = Vec::with_capacity(
                    8 + nz_count * 4 + blocks.iter().map(|b| b.len() + 4).sum::<usize>(),
                );
                payload.extend_from_slice(&(nz_count as u32).to_le_bytes());
                payload.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
                for &pidx in &non_zero_indices {
                    payload.extend_from_slice(&pidx.to_le_bytes());
                }
                for b in &blocks {
                    payload.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    payload.extend_from_slice(b);
                }

                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path)?;
                let mut header = [0u8; SNAPSHOT_PAGE_SIZE];
                write_header(
                    &mut header,
                    mode,
                    memory.len() as u64,
                    meta_bytes.len() as u64,
                    payload_offset as u64,
                    payload.len() as u64,
                    nz_count as u64,
                );
                file.write_all(&header)?;
                file.write_all(&meta_bytes)?;
                let pad = meta_aligned_len - meta_bytes.len();
                if pad > 0 {
                    file.write_all(&vec![0u8; pad])?;
                }
                file.write_all(&payload)?;
                (payload.len() as u64, nz_count as u64)
            }
            SnapshotCompression::IncrementalDirty => {
                return Err(CaskError::Snapshot(
                    "use capture_incremental() for IncrementalDirty mode".to_owned(),
                ));
            }
        };

        Ok(SnapshotInfo {
            snapshot_id: snapshot_id.to_owned(),
            path,
            mode,
            memory_size_bytes: memory.len() as u64,
            stored_payload_bytes,
            dirty_pages,
            total_pages,
            duration_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Captures an incremental dirty-page snapshot by parallel-diffing 4 KiB pages against `base_memory`.
    pub fn capture_incremental(
        &self,
        snapshot_id: &str,
        mut metadata: SnapshotMetadata,
        base_memory: &[u8],
        current_memory: &[u8],
    ) -> Result<SnapshotInfo> {
        let start = Instant::now();
        if base_memory.len() != current_memory.len() {
            return Err(CaskError::Snapshot(format!(
                "incremental diff size mismatch: base {} != current {}",
                base_memory.len(),
                current_memory.len()
            )));
        }

        let total_pages = current_memory.len() / SNAPSHOT_PAGE_SIZE;
        let dirty_indices: Vec<u32> = (0..total_pages)
            .into_par_iter()
            .filter_map(|page_idx| {
                let off = page_idx * SNAPSHOT_PAGE_SIZE;
                let a = &base_memory[off..off + SNAPSHOT_PAGE_SIZE];
                let b = &current_memory[off..off + SNAPSHOT_PAGE_SIZE];
                if a == b {
                    None
                } else {
                    Some(page_idx as u32)
                }
            })
            .collect();

        snapshot_id.clone_into(&mut metadata.snapshot_id);
        metadata.created_at_ms = now_ms();
        let meta_bytes = serde_json::to_vec(&metadata)?;
        let meta_aligned_len = align_up(meta_bytes.len(), SNAPSHOT_PAGE_SIZE);
        let payload_offset = SNAPSHOT_PAGE_SIZE + meta_aligned_len;

        // Wire layout: [dirty_count: u32][indices: u32 * N][raw_pages: 4096 * N]
        let payload_len = 4 + dirty_indices.len() * (4 + SNAPSHOT_PAGE_SIZE);
        let total_file_len = payload_offset + payload_len;
        let path = self.snapshot_path(snapshot_id);

        let mut buf = vec![0u8; total_file_len];
        write_header(
            &mut buf[0..SNAPSHOT_PAGE_SIZE],
            SnapshotCompression::IncrementalDirty,
            current_memory.len() as u64,
            meta_bytes.len() as u64,
            payload_offset as u64,
            payload_len as u64,
            dirty_indices.len() as u64,
        );
        buf[SNAPSHOT_PAGE_SIZE..SNAPSHOT_PAGE_SIZE + meta_bytes.len()].copy_from_slice(&meta_bytes);

        let payload_dst = &mut buf[payload_offset..total_file_len];
        payload_dst[0..4].copy_from_slice(&(dirty_indices.len() as u32).to_le_bytes());
        let indices_end = 4 + dirty_indices.len() * 4;
        for (i, &idx) in dirty_indices.iter().enumerate() {
            let off = 4 + i * 4;
            payload_dst[off..off + 4].copy_from_slice(&idx.to_le_bytes());
        }
        payload_dst[indices_end..]
            .par_chunks_exact_mut(SNAPSHOT_PAGE_SIZE)
            .zip(dirty_indices.par_iter())
            .for_each(|(dst_page, &idx)| {
                let src_off = (idx as usize) * SNAPSHOT_PAGE_SIZE;
                dst_page.copy_from_slice(&current_memory[src_off..src_off + SNAPSHOT_PAGE_SIZE]);
            });

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        file.write_all(&buf)?;

        Ok(SnapshotInfo {
            snapshot_id: snapshot_id.to_owned(),
            path,
            mode: SnapshotCompression::IncrementalDirty,
            memory_size_bytes: current_memory.len() as u64,
            stored_payload_bytes: payload_len as u64,
            dirty_pages: dirty_indices.len() as u64,
            total_pages: total_pages as u64,
            duration_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Restores a `SparseLz4Parallel` snapshot directly into a demand-zeroed anonymous `MmapMut`
    /// so untouched zero pages consume zero physical RAM and zero fault latency.
    pub fn restore_sparse_lz4(
        &self,
        snapshot_id: &str,
    ) -> Result<(SnapshotMetadata, MmapMut, u64, usize)> {
        const PAGES_PER_BLOCK: usize = 64;
        let start = Instant::now();
        let path = self.snapshot_path(snapshot_id);
        let file = File::open(&path)?;
        // SAFETY: read-only mapping of immutable snapshot file.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        if mmap.len() < SNAPSHOT_PAGE_SIZE {
            return Err(CaskError::Snapshot("truncated sparse snapshot".to_owned()));
        }
        let parsed = parse_header(&mmap[0..SNAPSHOT_PAGE_SIZE])?;
        if parsed.mode != SnapshotCompression::SparseLz4Parallel {
            return Err(CaskError::Snapshot(format!(
                "snapshot {snapshot_id} is {:?}, not SparseLz4Parallel",
                parsed.mode
            )));
        }
        let state_len = usize::try_from(parsed.state_len).map_err(|_| {
            CaskError::Snapshot("sparse snapshot metadata length overflow".to_owned())
        })?;
        let meta_end = SNAPSHOT_PAGE_SIZE.checked_add(state_len).ok_or_else(|| {
            CaskError::Snapshot("sparse snapshot metadata offset overflow".to_owned())
        })?;
        let meta_bytes = mmap
            .get(SNAPSHOT_PAGE_SIZE..meta_end)
            .ok_or_else(|| CaskError::Snapshot("truncated sparse snapshot metadata".to_owned()))?;
        let metadata: SnapshotMetadata = serde_json::from_slice(meta_bytes)?;

        let payload_offset = usize::try_from(parsed.payload_offset).map_err(|_| {
            CaskError::Snapshot("sparse snapshot payload offset overflow".to_owned())
        })?;
        let payload_len = usize::try_from(parsed.payload_len).map_err(|_| {
            CaskError::Snapshot("sparse snapshot payload length overflow".to_owned())
        })?;
        let payload_end = payload_offset.checked_add(payload_len).ok_or_else(|| {
            CaskError::Snapshot("sparse snapshot payload end overflow".to_owned())
        })?;
        let payload = mmap
            .get(payload_offset..payload_end)
            .ok_or_else(|| CaskError::Snapshot("truncated sparse snapshot payload".to_owned()))?;
        if payload.len() < 8 {
            return Err(CaskError::Snapshot(
                "corrupt sparse snapshot header".to_owned(),
            ));
        }
        let nz_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        let block_count = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
        let idx_bytes = nz_count.checked_mul(4).ok_or_else(|| {
            CaskError::Snapshot("sparse snapshot index count overflow".to_owned())
        })?;
        let idx_end = 8usize.checked_add(idx_bytes).ok_or_else(|| {
            CaskError::Snapshot("sparse snapshot index table overflow".to_owned())
        })?;
        if idx_end > payload.len() {
            return Err(CaskError::Snapshot(
                "truncated sparse index table".to_owned(),
            ));
        }
        let mem_len = usize::try_from(parsed.memory_size)
            .map_err(|_| CaskError::Snapshot("sparse snapshot memory size overflow".to_owned()))?;
        let max_pages = mem_len.div_ceil(SNAPSHOT_PAGE_SIZE);
        let mut indices = Vec::with_capacity(nz_count);
        let mut seen_pages = std::collections::HashSet::with_capacity(nz_count);
        for i in 0..nz_count {
            let off = 8 + i * 4;
            let pidx = u32::from_le_bytes(payload[off..off + 4].try_into().unwrap());
            if (pidx as usize) >= max_pages {
                return Err(CaskError::Snapshot(format!(
                    "sparse snapshot page index {pidx} out of bounds (max {max_pages})"
                )));
            }
            if !seen_pages.insert(pidx) {
                return Err(CaskError::Snapshot(format!(
                    "sparse snapshot contains duplicate page index {pidx}"
                )));
            }
            indices.push(pidx);
        }
        let mut blocks = Vec::with_capacity(block_count);
        let mut cursor = idx_end;
        for _ in 0..block_count {
            let blen_bytes = payload
                .get(cursor..cursor.saturating_add(4))
                .ok_or_else(|| CaskError::Snapshot("truncated sparse block len".to_owned()))?;
            let blen = u32::from_le_bytes(blen_bytes.try_into().unwrap()) as usize;
            cursor += 4;
            let block_end = cursor
                .checked_add(blen)
                .ok_or_else(|| CaskError::Snapshot("sparse block length overflow".to_owned()))?;
            let block = payload
                .get(cursor..block_end)
                .ok_or_else(|| CaskError::Snapshot("truncated sparse block data".to_owned()))?;
            blocks.push(block);
            cursor = block_end;
        }

        let expected_blocks = nz_count.div_ceil(PAGES_PER_BLOCK);
        if block_count > expected_blocks {
            return Err(CaskError::Snapshot(format!(
                "sparse snapshot block_count {block_count} exceeds expected {expected_blocks}"
            )));
        }
        let max_block_bytes = PAGES_PER_BLOCK * SNAPSHOT_PAGE_SIZE;
        let mut out = MmapMut::map_anon(mem_len)?;
        let out_ptr = out.as_mut_ptr() as usize;

        // Decompress all non-zero blocks across CPU cores in parallel directly into their target page offsets.
        blocks
            .par_iter()
            .enumerate()
            .try_for_each(|(b_idx, &comp)| -> Result<()> {
                let first_i = b_idx * PAGES_PER_BLOCK;
                if first_i >= nz_count {
                    return Err(CaskError::Snapshot(
                        "sparse block index out of range".to_owned(),
                    ));
                }
                let last_i = (first_i + PAGES_PER_BLOCK).min(nz_count);
                let declared_len = comp
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .ok_or_else(|| CaskError::Snapshot("truncated sparse LZ4 header".to_owned()))?
                    as usize;
                if declared_len > max_block_bytes {
                    return Err(CaskError::Snapshot(format!(
                        "sparse LZ4 block size {declared_len} exceeds limit {max_block_bytes}"
                    )));
                }
                let raw = lz4_flex::decompress_size_prepended(comp)
                    .map_err(|e| CaskError::Snapshot(format!("sparse LZ4 decode failed: {e}")))?;
                let mut src_off = 0usize;
                for &pidx in &indices[first_i..last_i] {
                    let dst_off = (pidx as usize) * SNAPSHOT_PAGE_SIZE;
                    let copy_len = SNAPSHOT_PAGE_SIZE
                        .min(mem_len.saturating_sub(dst_off))
                        .min(raw.len().saturating_sub(src_off));
                    if copy_len > 0 {
                        // SAFETY: every `pidx` in `indices` is strictly unique and within `mem_len`.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                raw.as_ptr().add(src_off),
                                (out_ptr as *mut u8).add(dst_off),
                                copy_len,
                            );
                        }
                    }
                    src_off += copy_len;
                }
                Ok(())
            })?;

        Ok((metadata, out, start.elapsed().as_micros() as u64, nz_count))
    }

    /// Lists all `.casksnap` checkpoints stored in this snapshot directory.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        let mut list = Vec::new();
        if !self.root.is_dir() {
            return Ok(list);
        }
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("casksnap") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(mut f) = File::open(&path) else {
                continue;
            };
            let mut hdr = [0u8; SNAPSHOT_PAGE_SIZE];
            if f.read_exact(&mut hdr).is_err() {
                continue;
            }
            if let Ok(parsed) = parse_header(&hdr) {
                list.push(SnapshotInfo {
                    snapshot_id: stem.to_owned(),
                    path,
                    mode: parsed.mode,
                    memory_size_bytes: parsed.memory_size,
                    stored_payload_bytes: parsed.payload_len,
                    dirty_pages: parsed.dirty_pages,
                    total_pages: parsed.memory_size.div_ceil(SNAPSHOT_PAGE_SIZE as u64),
                    duration_us: 0,
                });
            }
        }
        list.sort_by(|a, b| a.snapshot_id.cmp(&b.snapshot_id));
        Ok(list)
    }

    /// Restores a `RawDemandPaged` snapshot in O(1) via `mmap(MAP_PRIVATE)` (zero full-file copy).
    pub fn restore_demand_paged(&self, snapshot_id: &str) -> Result<MappedSnapshot> {
        let start = Instant::now();
        let path = self.snapshot_path(snapshot_id);
        let file = File::open(&path)?;
        // SAFETY: read-only private mapping of immutable snapshot file.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        if mmap.len() < SNAPSHOT_PAGE_SIZE {
            return Err(CaskError::Snapshot("truncated snapshot file".to_owned()));
        }

        let parsed = parse_header(&mmap[0..SNAPSHOT_PAGE_SIZE])?;
        if parsed.mode != SnapshotCompression::RawDemandPaged {
            return Err(CaskError::Snapshot(format!(
                "snapshot {snapshot_id} is {:?}, not RawDemandPaged",
                parsed.mode
            )));
        }
        let state_len = usize::try_from(parsed.state_len)
            .map_err(|_| CaskError::Snapshot("snapshot metadata length overflow".to_owned()))?;
        let meta_end = SNAPSHOT_PAGE_SIZE
            .checked_add(state_len)
            .ok_or_else(|| CaskError::Snapshot("snapshot metadata offset overflow".to_owned()))?;
        let meta_bytes = mmap
            .get(SNAPSHOT_PAGE_SIZE..meta_end)
            .ok_or_else(|| CaskError::Snapshot("truncated snapshot metadata".to_owned()))?;
        let metadata: SnapshotMetadata = serde_json::from_slice(meta_bytes)?;

        let mem_offset = usize::try_from(parsed.payload_offset)
            .map_err(|_| CaskError::Snapshot("snapshot payload offset overflow".to_owned()))?;
        let memory_size = usize::try_from(parsed.memory_size)
            .map_err(|_| CaskError::Snapshot("snapshot memory size overflow".to_owned()))?;
        let payload_end = mem_offset
            .checked_add(memory_size)
            .ok_or_else(|| CaskError::Snapshot("snapshot payload end overflow".to_owned()))?;
        if payload_end > mmap.len() {
            return Err(CaskError::Snapshot(
                "truncated demand-paged snapshot memory".to_owned(),
            ));
        }

        Ok(MappedSnapshot {
            metadata,
            mode: parsed.mode,
            memory_size,
            restore_us: start.elapsed().as_micros() as u64,
            mmap,
            mem_offset,
        })
    }

    /// Decompresses an `Lz4Parallel` snapshot across all CPU cores directly into a single
    /// pre-allocated buffer (zero intermediate chunk allocations, zero post-copy).
    pub fn restore_lz4(&self, snapshot_id: &str) -> Result<(SnapshotMetadata, Vec<u8>, u64)> {
        const CHUNK_SIZE: usize = 1024 * 1024;
        let start = Instant::now();
        let path = self.snapshot_path(snapshot_id);
        let file = File::open(&path)?;
        // SAFETY: read-only mapping of immutable snapshot file avoids extra read() copy.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        if mmap.len() < SNAPSHOT_PAGE_SIZE {
            return Err(CaskError::Snapshot("truncated LZ4 snapshot".to_owned()));
        }
        let parsed = parse_header(&mmap[0..SNAPSHOT_PAGE_SIZE])?;
        if parsed.mode != SnapshotCompression::Lz4Parallel {
            return Err(CaskError::Snapshot(format!(
                "snapshot {snapshot_id} is {:?}, not Lz4Parallel",
                parsed.mode
            )));
        }

        let state_len = usize::try_from(parsed.state_len)
            .map_err(|_| CaskError::Snapshot("LZ4 snapshot metadata length overflow".to_owned()))?;
        let meta_end = SNAPSHOT_PAGE_SIZE.checked_add(state_len).ok_or_else(|| {
            CaskError::Snapshot("LZ4 snapshot metadata offset overflow".to_owned())
        })?;
        let meta_bytes = mmap
            .get(SNAPSHOT_PAGE_SIZE..meta_end)
            .ok_or_else(|| CaskError::Snapshot("truncated LZ4 snapshot metadata".to_owned()))?;
        let metadata: SnapshotMetadata = serde_json::from_slice(meta_bytes)?;

        let payload_offset = usize::try_from(parsed.payload_offset)
            .map_err(|_| CaskError::Snapshot("LZ4 snapshot payload offset overflow".to_owned()))?;
        let payload_len = usize::try_from(parsed.payload_len)
            .map_err(|_| CaskError::Snapshot("LZ4 snapshot payload length overflow".to_owned()))?;
        let payload_end = payload_offset
            .checked_add(payload_len)
            .ok_or_else(|| CaskError::Snapshot("LZ4 snapshot payload end overflow".to_owned()))?;
        let payload = mmap
            .get(payload_offset..payload_end)
            .ok_or_else(|| CaskError::Snapshot("truncated LZ4 snapshot payload".to_owned()))?;
        if payload.len() < 4 {
            return Err(CaskError::Snapshot("corrupt LZ4 chunk header".to_owned()));
        }
        let chunk_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        let mut slices = Vec::with_capacity(chunk_count);
        let mut cursor = 4usize;
        for _ in 0..chunk_count {
            if cursor + 4 > payload.len() {
                return Err(CaskError::Snapshot("truncated LZ4 chunk length".to_owned()));
            }
            let clen = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            if cursor + clen > payload.len() {
                return Err(CaskError::Snapshot("truncated LZ4 chunk data".to_owned()));
            }
            slices.push(&payload[cursor..cursor + clen]);
            cursor += clen;
        }

        let mem_len = parsed.memory_size as usize;
        let mut out = vec![0u8; mem_len];
        #[cfg(target_os = "linux")]
        if mem_len >= 2 * 1024 * 1024 {
            // Hint Linux THP (2 MiB hugepages) to cut minor page faults by 512x during parallel LZ4 restore.
            // SAFETY: `out.as_mut_ptr()` points to `mem_len` allocated bytes; `madvise` is advisory.
            unsafe {
                let _ = libc::madvise(out.as_mut_ptr().cast(), mem_len, libc::MADV_HUGEPAGE);
            }
        }
        out.par_chunks_mut(CHUNK_SIZE)
            .zip(slices.par_iter())
            .try_for_each(|(dst_chunk, &src_chunk)| {
                if src_chunk.len() < 4 {
                    return Err(CaskError::Snapshot("truncated LZ4 size prefix".to_owned()));
                }
                lz4_flex::block::decompress_into(&src_chunk[4..], dst_chunk)
                    .map_err(|e| CaskError::Snapshot(format!("LZ4 decode failed: {e}")))?;
                Ok(())
            })?;

        Ok((metadata, out, start.elapsed().as_micros() as u64))
    }

    /// Applies an `IncrementalDirty` snapshot onto a mutable memory buffer in-place.
    pub fn apply_incremental(
        &self,
        snapshot_id: &str,
        target_memory: &mut [u8],
    ) -> Result<(SnapshotMetadata, u64, u64)> {
        let start = Instant::now();
        let path = self.snapshot_path(snapshot_id);
        let file = File::open(&path)?;
        // SAFETY: read-only mapping of immutable incremental snapshot.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        if mmap.len() < SNAPSHOT_PAGE_SIZE {
            return Err(CaskError::Snapshot(
                "truncated incremental snapshot file".to_owned(),
            ));
        }
        let parsed = parse_header(&mmap[0..SNAPSHOT_PAGE_SIZE])?;
        if parsed.mode != SnapshotCompression::IncrementalDirty {
            return Err(CaskError::Snapshot(format!(
                "snapshot {snapshot_id} is {:?}, not IncrementalDirty",
                parsed.mode
            )));
        }
        let state_len = usize::try_from(parsed.state_len).map_err(|_| {
            CaskError::Snapshot("incremental snapshot metadata length overflow".to_owned())
        })?;
        let meta_end = SNAPSHOT_PAGE_SIZE.checked_add(state_len).ok_or_else(|| {
            CaskError::Snapshot("incremental snapshot metadata offset overflow".to_owned())
        })?;
        let meta_bytes = mmap.get(SNAPSHOT_PAGE_SIZE..meta_end).ok_or_else(|| {
            CaskError::Snapshot("truncated incremental snapshot metadata".to_owned())
        })?;
        let metadata: SnapshotMetadata = serde_json::from_slice(meta_bytes)?;

        let payload_offset = usize::try_from(parsed.payload_offset).map_err(|_| {
            CaskError::Snapshot("incremental snapshot payload offset overflow".to_owned())
        })?;
        let payload = mmap.get(payload_offset..).ok_or_else(|| {
            CaskError::Snapshot("truncated incremental snapshot payload".to_owned())
        })?;
        if payload.len() < 4 {
            return Err(CaskError::Snapshot(
                "corrupt incremental snapshot header".to_owned(),
            ));
        }
        let dirty_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        let indices_bytes = dirty_count.checked_mul(4).ok_or_else(|| {
            CaskError::Snapshot("incremental snapshot dirty count overflow".to_owned())
        })?;
        let indices_end = 4usize.checked_add(indices_bytes).ok_or_else(|| {
            CaskError::Snapshot("incremental snapshot index table overflow".to_owned())
        })?;
        if indices_end > payload.len() {
            return Err(CaskError::Snapshot(
                "truncated incremental snapshot index table".to_owned(),
            ));
        }
        let pages_start = indices_end;

        for i in 0..dirty_count {
            let idx_off = 4 + i * 4;
            let page_idx =
                u32::from_le_bytes(payload[idx_off..idx_off + 4].try_into().unwrap()) as usize;
            let Some(dst_off) = page_idx.checked_mul(SNAPSHOT_PAGE_SIZE) else {
                continue;
            };
            let Some(src_off) = i
                .checked_mul(SNAPSHOT_PAGE_SIZE)
                .and_then(|o| pages_start.checked_add(o))
            else {
                continue;
            };
            let Some(dst_end) = dst_off.checked_add(SNAPSHOT_PAGE_SIZE) else {
                continue;
            };
            let Some(src_end) = src_off.checked_add(SNAPSHOT_PAGE_SIZE) else {
                continue;
            };
            if dst_end <= target_memory.len() && src_end <= payload.len() {
                target_memory[dst_off..dst_end].copy_from_slice(&payload[src_off..src_end]);
            }
        }

        Ok((
            metadata,
            dirty_count as u64,
            start.elapsed().as_micros() as u64,
        ))
    }

    /// Reads snapshot metadata without loading memory pages.
    pub fn inspect(&self, snapshot_id: &str) -> Result<SnapshotMetadata> {
        let path = self.snapshot_path(snapshot_id);
        let mut file = File::open(&path)?;
        let mut header = [0u8; SNAPSHOT_PAGE_SIZE];
        file.read_exact(&mut header)?;
        let parsed = parse_header(&header)?;
        let mut meta_buf = vec![0u8; parsed.state_len as usize];
        file.read_exact(&mut meta_buf)?;
        Ok(serde_json::from_slice(&meta_buf)?)
    }

    /// Lists all available snapshot IDs in the engine directory.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "casksnap") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    ids.push(stem.to_owned());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Removes a snapshot and its associated CoW rootfs clone.
    pub fn delete(&self, snapshot_id: &str) -> Result<()> {
        let snap = self.snapshot_path(snapshot_id);
        if snap.exists() {
            fs::remove_file(snap)?;
        }
        let rootfs = self.rootfs_snapshot_path(snapshot_id);
        if rootfs.exists() {
            if rootfs.is_dir() {
                fs::remove_dir_all(rootfs)?;
            } else {
                fs::remove_file(rootfs)?;
            }
        }
        Ok(())
    }
}

struct ParsedHeader {
    mode: SnapshotCompression,
    memory_size: u64,
    state_len: u64,
    payload_offset: u64,
    payload_len: u64,
    dirty_pages: u64,
}

fn write_header(
    buf: &mut [u8],
    mode: SnapshotCompression,
    memory_size: u64,
    state_len: u64,
    payload_offset: u64,
    payload_len: u64,
    dirty_pages: u64,
) {
    buf.fill(0);
    buf[0..8].copy_from_slice(&SNAP_MAGIC);
    buf[8..12].copy_from_slice(&SNAP_VERSION.to_le_bytes());
    buf[12..16].copy_from_slice(&(mode as u32).to_le_bytes());
    buf[16..20].copy_from_slice(&(SNAPSHOT_PAGE_SIZE as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&memory_size.to_le_bytes());
    buf[32..40].copy_from_slice(&state_len.to_le_bytes());
    buf[40..48].copy_from_slice(&payload_offset.to_le_bytes());
    buf[48..56].copy_from_slice(&payload_len.to_le_bytes());
    buf[56..64].copy_from_slice(&dirty_pages.to_le_bytes());
}

fn parse_header(buf: &[u8]) -> Result<ParsedHeader> {
    if buf.len() < 64 || buf[0..8] != SNAP_MAGIC {
        return Err(CaskError::Snapshot(
            "invalid .casksnap magic header".to_owned(),
        ));
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != SNAP_VERSION {
        return Err(CaskError::Snapshot(format!(
            "unsupported snapshot version {version}"
        )));
    }
    let mode_raw = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    let mode = SnapshotCompression::from_u32(mode_raw)
        .ok_or_else(|| CaskError::Snapshot(format!("unknown snapshot mode {mode_raw}")))?;
    let memory_size = u64::from_le_bytes(buf[24..32].try_into().unwrap());
    let state_len = u64::from_le_bytes(buf[32..40].try_into().unwrap());
    let payload_offset = u64::from_le_bytes(buf[40..48].try_into().unwrap());
    let payload_len = u64::from_le_bytes(buf[48..56].try_into().unwrap());
    let dirty_pages = u64::from_le_bytes(buf[56..64].try_into().unwrap());
    Ok(ParsedHeader {
        mode,
        memory_size,
        state_len,
        payload_offset,
        payload_len,
        dirty_pages,
    })
}

/// Fast 128-bit SIMD-friendly zero-page check (compiles to SSE2/AVX2 `pcmpeqb`/`ptest` on x86_64).
#[inline]
fn is_zero_page_simd(page: &[u8]) -> bool {
    let chunks = page.chunks_exact(16);
    let rem = chunks.remainder();
    for c in chunks {
        if u128::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

#[inline]
const fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}
