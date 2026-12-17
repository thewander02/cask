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
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if dst_meta.is_dir() {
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
        match linux_reflink_tree(src, dst) {
            Ok(()) => {
                return Ok(CowCloneResult {
                    method: CowMethod::LinuxFiclone,
                    duration_us: start.elapsed().as_micros() as u64,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CaskError::storage(src, "clone source does not exist"));
            }
            Err(_) => {}
        }
    }

    if !src.exists() {
        return Err(CaskError::storage(src, "clone source does not exist"));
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
const FICLONE: libc::c_ulong = 0x4004_9409;

#[cfg(target_os = "linux")]
fn linux_reflink_file_at(
    src_dir_fd: libc::c_int,
    dst_dir_fd: libc::c_int,
    name: &std::ffi::CStr,
) -> std::io::Result<()> {
    // SAFETY: valid directory FDs and NUL-terminated entry name passed to Linux openat/fstat/ioctl.
    unsafe {
        let src_fd = libc::openat(
            src_dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if src_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut st: libc::stat = std::mem::zeroed();
        let mode = if libc::fstat(src_fd, &raw mut st) == 0 {
            st.st_mode & 0o7777
        } else {
            0o644
        };
        let dst_fd = libc::openat(
            dst_dir_fd,
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            mode,
        );
        if dst_fd < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(src_fd);
            return Err(err);
        }
        let rc = libc::ioctl(dst_fd, FICLONE, src_fd);
        libc::close(src_fd);
        libc::close(dst_fd);
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            libc::unlinkat(dst_dir_fd, name.as_ptr(), 0);
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_reflink_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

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
fn linux_reflink_dir_fd(src_dir_fd: libc::c_int, dst_dir_fd: libc::c_int) -> std::io::Result<()> {
    use rayon::prelude::*;
    use std::ffi::{CStr, CString};

    // Clone directory entries via raw `fdopendir`/`readdir` + `openat`/`mkdirat` (zero PathBuf
    // allocations, zero full-path dentry walks). Files in the SAME directory run sequentially on
    // one thread to avoid 12-thread VFS `i_rwsem` / Btrfs delayed-inode contention; subdirectories
    // are cloned in parallel across cores!
    let dup_fd = unsafe { libc::fcntl(src_dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }

    let mut reg_files: Vec<CString> = Vec::new();
    let mut subdirs: Vec<(libc::c_int, libc::c_int)> = Vec::new();
    let mut link_buf = [0u8; 4096];
    let mut iter_err: Option<std::io::Error> = None;

    loop {
        // SAFETY: `dirp` is a valid DIR* owned exclusively by this function.
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            break;
        }
        let name_cstr = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
        let name_bytes = name_cstr.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let mut dtype = unsafe { (*dent).d_type };
        if dtype == libc::DT_UNKNOWN {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    src_dir_fd,
                    name_cstr.as_ptr(),
                    &raw mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                dtype = match st.st_mode & libc::S_IFMT {
                    libc::S_IFREG => libc::DT_REG,
                    libc::S_IFDIR => libc::DT_DIR,
                    libc::S_IFLNK => libc::DT_LNK,
                    _ => libc::DT_UNKNOWN,
                };
            }
        }
        match dtype {
            libc::DT_REG => {
                if let Ok(owned) = CString::new(name_bytes) {
                    reg_files.push(owned);
                }
            }
            libc::DT_LNK => {
                let n = unsafe {
                    libc::readlinkat(
                        src_dir_fd,
                        name_cstr.as_ptr(),
                        link_buf.as_mut_ptr().cast(),
                        link_buf.len() - 1,
                    )
                };
                if n < 0 {
                    iter_err = Some(std::io::Error::last_os_error());
                    break;
                }
                let n = n as usize;
                link_buf[n] = 0;
                if unsafe {
                    libc::symlinkat(
                        link_buf.as_ptr().cast(),
                        dst_dir_fd,
                        name_cstr.as_ptr(),
                    )
                } != 0
                {
                    iter_err = Some(std::io::Error::last_os_error());
                    break;
                }
            }
            libc::DT_DIR => {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let mode = if unsafe {
                    libc::fstatat(
                        src_dir_fd,
                        name_cstr.as_ptr(),
                        &raw mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                {
                    (st.st_mode & 0o7777) | 0o700
                } else {
                    0o755
                };
                if unsafe { libc::mkdirat(dst_dir_fd, name_cstr.as_ptr(), mode) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::AlreadyExists {
                        iter_err = Some(err);
                        break;
                    }
                }
                let child_src = unsafe {
                    libc::openat(
                        src_dir_fd,
                        name_cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child_src < 0 {
                    iter_err = Some(std::io::Error::last_os_error());
                    break;
                }
                let child_dst = unsafe {
                    libc::openat(
                        dst_dir_fd,
                        name_cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child_dst < 0 {
                    let err = std::io::Error::last_os_error();
                    unsafe { libc::close(child_src) };
                    iter_err = Some(err);
                    break;
                }
                subdirs.push((child_src, child_dst));
            }
            _ => {
                let _ = CString::new(name_bytes);
                iter_err = Some(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unsupported file type for reflink",
                ));
                break;
            }
        }
    }

    unsafe { libc::closedir(dirp) };

    if let Some(err) = iter_err {
        for (s, d) in subdirs {
            unsafe {
                libc::close(s);
                libc::close(d);
            }
        }
        return Err(err);
    }

    // Clone regular files with bounded 4-way parallelism on open dirfds (hits NVMe/Btrfs
    // concurrency sweet spot without 12-thread VFS i_rwsem thrashing or PathBuf allocs).
    let reg_res = if reg_files.len() >= 16 {
        let chunk_sz = reg_files.len().div_ceil(4);
        reg_files.par_chunks(chunk_sz).try_for_each(|chunk| {
            for name in chunk {
                linux_reflink_file_at(src_dir_fd, dst_dir_fd, name)?;
            }
            Ok(())
        })
    } else {
        reg_files
            .iter()
            .try_for_each(|name| linux_reflink_file_at(src_dir_fd, dst_dir_fd, name))
    };
    if let Err(err) = reg_res {
        for (s, d) in subdirs {
            unsafe {
                libc::close(s);
                libc::close(d);
            }
        }
        return Err(err);
    }

    if subdirs.len() >= 2 {
        let res = subdirs.par_iter().try_for_each(|&(s, d)| linux_reflink_dir_fd(s, d));
        for (s, d) in subdirs {
            unsafe {
                libc::close(s);
                libc::close(d);
            }
        }
        res
    } else {
        let mut res = Ok(());
        for (s, d) in subdirs {
            if res.is_ok() {
                res = linux_reflink_dir_fd(s, d);
            }
            unsafe {
                libc::close(s);
                libc::close(d);
            }
        }
        res
    }
}

#[cfg(target_os = "linux")]
fn linux_reflink_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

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
        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;
        let dst_c = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;
        let src_fd = unsafe {
            libc::open(
                src_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if src_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dst_fd = unsafe {
            libc::open(
                dst_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dst_fd < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(src_fd) };
            return Err(err);
        }
        let res = linux_reflink_dir_fd(src_fd, dst_fd);
        unsafe {
            libc::close(src_fd);
            libc::close(dst_fd);
        }
        return res;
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
