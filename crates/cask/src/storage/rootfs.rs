use crate::error::{CaskError, Result};
use crate::spec::BoxSpec;
use crate::storage::cow::{clone_path, create_sparse_volume};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Prepares unpacked OCI rootfs directories for KVM microVM execution (`CloudHypervisor`/`Firecracker`).
///
/// Injects `/sbin/cask-init`, DNS/hosts files, minimal kernel mountpoints, and optionally
/// packages the rootfs into a bootable ext4 raw block image cached for O(1) CoW cloning.
#[derive(Debug, Default)]
pub struct RootfsBuilder;

impl RootfsBuilder {
    /// Injects Cask's minimal guest supervisor and standard Linux rootfs structure into `rootfs_dir`.
    pub fn prepare_guest_rootfs(
        rootfs_dir: &Path,
        spec: &BoxSpec,
        cask_init_bin: Option<&Path>,
    ) -> Result<()> {
        for dir in ["proc", "sys", "dev", "tmp", "run", "etc/cask", "sbin"] {
            fs::create_dir_all(rootfs_dir.join(dir))?;
        }

        // Inject `/sbin/cask-init` via O(1) CoW clone when available.
        if let Some(init_src) = cask_init_bin.filter(|p| p.is_file()) {
            let dst = rootfs_dir.join("sbin/cask-init");
            let _ = clone_path(init_src, &dst)?;
        }

        // Write clean container/VM DNS & hosts config.
        let hosts = format!(
            "127.0.0.1 localhost\n::1 localhost\n{} {}\n",
            spec.network
                .assigned_ip
                .map_or_else(|| "127.0.0.1".to_owned(), |ip| ip.to_string()),
            spec.id
        );
        fs::write(rootfs_dir.join("etc/hosts"), hosts)?;
        fs::write(
            rootfs_dir.join("etc/resolv.conf"),
            "nameserver 1.1.1.1\nnameserver 8.8.8.8\n",
        )?;
        fs::write(
            rootfs_dir.join("etc/cask/spec.json"),
            serde_json::to_vec_pretty(spec)?,
        )?;
        Ok(())
    }

    /// Packs `rootfs_dir` into a bootable ext4 raw block image using `mke2fs`/`mkfs.ext4 -d`.
    pub fn build_ext4_image(rootfs_dir: &Path, output_img: &Path, size_mb: u64) -> Result<PathBuf> {
        create_sparse_volume(output_img, size_mb * 1024 * 1024)?;

        let tool = ["mkfs.ext4", "mke2fs"]
            .into_iter()
            .find(|bin| find_tool(bin).is_some())
            .ok_or_else(|| {
                CaskError::storage(
                    output_img,
                    "mkfs.ext4 / mke2fs not installed (install e2fsprogs to pack ext4 microVM images)",
                )
            })?;

        let status = Command::new(tool)
            .args([
                "-t",
                "ext4",
                "-F",
                "-q",
                "-d",
                &rootfs_dir.to_string_lossy(),
                &output_img.to_string_lossy(),
            ])
            .status()?;

        if !status.success() {
            return Err(CaskError::storage(
                output_img,
                format!("{tool} failed with {status}"),
            ));
        }
        Ok(output_img.to_path_buf())
    }
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}
