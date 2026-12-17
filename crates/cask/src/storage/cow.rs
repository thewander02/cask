use crate::error::{CaskError, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Actual Copy-on-Write mechanism used by a clone operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowMethod {
    ApfsClonefile,
    LinuxFiclone,
    ZfsClone,
    PortableFallback,
}

/// Telemetry returned by a CoW clone operation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct CowCloneResult {
    pub method: CowMethod,
    pub duration_us: u64,
}

/// Performs an O(1) Copy-on-Write clone of a file or directory tree.
///
/// - On macOS (APFS): calls `clonefile(2)` directly, cloning entire directory trees or
///   multi-gigabyte raw database volumes in microseconds without copying data blocks.
/// - On Linux (Btrfs/XFS): uses `ioctl(FICLONE)` per file with recursive directory cloning.
/// - Automatically falls back to a fast recursive copy if the filesystem rejects CoW.
pub fn clone_path(src: &Path, dst: &Path) -> Result<CowCloneResult> {
    let start = Instant::now();
    if !src.exists() {
        return Err(CaskError::storage(src, "clone source does not exist"));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        if dst.is_dir() {
            fs::remove_dir_all(dst)?;
        } else {
            fs::remove_file(dst)?;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if apfs_clonefile(src, dst).is_ok() {
            return Ok(CowCloneResult {
                method: CowMethod::ApfsClonefile,
                duration_us: start.elapsed().as_micros() as u64,
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        if linux_reflink_tree(src, dst).is_ok() {
            return Ok(CowCloneResult {
                method: CowMethod::LinuxFiclone,
                duration_us: start.elapsed().as_micros() as u64,
            });
        }
    }

    portable_copy_tree(src, dst)?;
    Ok(CowCloneResult {
        method: CowMethod::PortableFallback,
        duration_us: start.elapsed().as_micros() as u64,
    })
}

/// Creates a sparse raw block volume of `size_bytes` in O(1) time (zero physical blocks allocated until written).
pub fn create_sparse_volume(path: &Path, size_bytes: u64) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.set_len(size_bytes)?;
    Ok(())
}

/// Clones a ZFS snapshot (`pool/ds@snap`) into a new dataset/zvol on Linux hosts with ZFS.
pub fn zfs_clone_snapshot(snapshot: &str, target_dataset: &str) -> Result<CowCloneResult> {
    let start = Instant::now();
    let status = std::process::Command::new("zfs")
        .args(["clone", snapshot, target_dataset])
        .status()?;
    if !status.success() {
        return Err(CaskError::storage(
            target_dataset,
            format!("zfs clone {snapshot} -> {target_dataset} failed with {status}"),
        ));
    }
    Ok(CowCloneResult {
        method: CowMethod::ZfsClone,
        duration_us: start.elapsed().as_micros() as u64,
    })
}

#[cfg(target_os = "macos")]
fn apfs_clonefile(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
            -> libc::c_int;
    }

    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;

    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated C strings.
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn linux_reflink_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

    // Linux `FICLONE` ioctl number: `_IOW(0x94, 9, int)` = 0x4004_9409
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let src_file = File::open(src)?;
    let mode = src_file.metadata()?.mode() & 0o7777;
    let dst_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(dst)?;
    // SAFETY: valid open file descriptors passed to Linux FICLONE ioctl.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(dst);
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_reflink_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    use rayon::prelude::*;

    let meta = fs::symlink_metadata(src)?;
    if meta.is_file() {
        return linux_reflink_file(src, dst);
    }
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        let entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
        if entries.len() >= 8 {
            entries.par_iter().try_for_each(|entry| {
                let ftype = entry.file_type()?;
                let src_child = entry.path();
                let dst_child = dst.join(entry.file_name());
                if ftype.is_file() {
                    linux_reflink_file(&src_child, &dst_child)
                } else if ftype.is_symlink() {
                    let target = fs::read_link(&src_child)?;
                    std::os::unix::fs::symlink(target, &dst_child)
                } else if ftype.is_dir() {
                    linux_reflink_tree(&src_child, &dst_child)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "unsupported file type for reflink",
                    ))
                }
            })?;
        } else {
            for entry in entries {
                let ftype = entry.file_type()?;
                let src_child = entry.path();
                let dst_child = dst.join(entry.file_name());
                if ftype.is_file() {
                    linux_reflink_file(&src_child, &dst_child)?;
                } else if ftype.is_symlink() {
                    let target = fs::read_link(&src_child)?;
                    std::os::unix::fs::symlink(target, &dst_child)?;
                } else if ftype.is_dir() {
                    linux_reflink_tree(&src_child, &dst_child)?;
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "unsupported file type for reflink",
                    ));
                }
            }
        }
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported file type for reflink",
    ))
}

fn portable_copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_file() {
        fs::copy(src, dst)?;
        return Ok(());
    }
    #[cfg(unix)]
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            portable_copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    let _ = File::create(dst)?;
    Ok(())
}

/// Native ZFS dataset & zvol lifecycle driver for stateful database & VM storage pools.
#[derive(Debug)]
pub struct ZfsVolumeDriver;

impl ZfsVolumeDriver {
    pub fn create_dataset(dataset: &str, quota_mb: Option<u64>) -> Result<()> {
        validate_zfs_name(dataset)?;
        let mut args = vec!["create", "-p"];
        let quota_arg;
        if let Some(mb) = quota_mb {
            quota_arg = format!("quota={mb}M");
            args.push("-o");
            args.push(&quota_arg);
        }
        args.push(dataset);
        run_zfs(&args)
    }

    pub fn create_zvol(dataset: &str, size_mb: u64) -> Result<()> {
        validate_zfs_name(dataset)?;
        let size_arg = format!("{size_mb}M");
        run_zfs(&["create", "-p", "-s", "-V", &size_arg, dataset])
    }

    pub fn snapshot(dataset: &str, snap_name: &str) -> Result<String> {
        validate_zfs_name(dataset)?;
        validate_zfs_name(snap_name)?;
        let full = format!("{dataset}@{snap_name}");
        run_zfs(&["snapshot", &full])?;
        Ok(full)
    }

    pub fn clone_snapshot(snapshot_full: &str, target_dataset: &str) -> Result<()> {
        validate_zfs_name(target_dataset)?;
        run_zfs(&["clone", "-p", snapshot_full, target_dataset])
    }

    pub fn resize_zvol(dataset: &str, new_size_mb: u64) -> Result<()> {
        validate_zfs_name(dataset)?;
        let prop = format!("volsize={new_size_mb}M");
        run_zfs(&["set", &prop, dataset])
    }

    pub fn destroy(dataset: &str, recursive: bool) -> Result<()> {
        validate_zfs_name(dataset)?;
        if recursive {
            run_zfs(&["destroy", "-r", dataset])
        } else {
            run_zfs(&["destroy", dataset])
        }
    }
}

fn validate_zfs_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return Err(CaskError::Storage {
            path: PathBuf::from(name),
            message: format!("invalid ZFS dataset name '{name}'"),
        });
    }
    Ok(())
}

fn run_zfs(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("zfs")
        .args(args)
        .output()
        .map_err(|e| CaskError::Storage {
            path: PathBuf::from("zfs"),
            message: format!("failed to invoke zfs {args:?}: {e}"),
        })?;
    if !out.status.success() {
        return Err(CaskError::Storage {
            path: PathBuf::from("zfs"),
            message: format!(
                "zfs {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}
