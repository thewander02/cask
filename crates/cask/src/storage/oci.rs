use crate::error::{CaskError, Result};
use crate::storage::cas::ContentStore;
use crate::storage::cow::{clone_path, CowCloneResult};
use dashmap::DashMap;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Standard OCI `index.json` structure.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciImageIndex {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub manifests: Vec<OciDescriptor>,
}

/// Standard OCI descriptor entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Standard OCI image manifest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
}

/// Standard OCI runtime config subset.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default)]
    pub config: OciContainerConfig,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OciContainerConfig {
    #[serde(rename = "Entrypoint", default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default)]
    pub env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    pub working_dir: Option<String>,
    #[serde(rename = "User", default)]
    pub user: Option<String>,
}

/// Resolved, unpacked OCI image cached in Cask's CoW rootfs store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedOciImage {
    pub reference: String,
    pub digest: String,
    pub rootfs_path: PathBuf,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<String>,
    pub layer_count: usize,
}

/// Native OCI image importer & CoW rootfs materializer (zero `dockerd` dependency).
#[derive(Debug)]
pub struct OciStore {
    root: PathBuf,
    cas: ContentStore,
    cache: DashMap<String, ResolvedOciImage>,
}

impl OciStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("images").join("chains"))?;
        fs::create_dir_all(root.join("meta"))?;
        let cas = ContentStore::open(root.join("cas"))?;
        Ok(Self {
            root,
            cas,
            cache: DashMap::new(),
        })
    }

    pub fn cas(&self) -> &ContentStore {
        &self.cas
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Looks up a previously pulled/imported OCI image by reference without network I/O.
    pub fn find_cached(&self, reference: &str) -> Option<ResolvedOciImage> {
        if let Some(hit) = self.cache.get(reference) {
            if hit.rootfs_path.exists() {
                return Some(hit.clone());
            }
        }
        let images = self.list_images().ok()?;
        let found = images
            .into_iter()
            .find(|img| img.reference == reference && img.rootfs_path.exists())?;
        self.cache.insert(reference.to_owned(), found.clone());
        Some(found)
    }

    /// Persists a locally built OCI image (from `ImageBuilder`) into the store metadata & cache.
    pub fn register_built_image(&self, image: &ResolvedOciImage) -> Result<()> {
        let key = image
            .digest
            .strip_prefix("blake3:")
            .unwrap_or(&image.digest);
        let meta_path = self.root.join("meta").join(format!("{key}.json"));
        fs::write(&meta_path, serde_json::to_vec_pretty(image)?)?;
        self.cache.insert(image.reference.clone(), image.clone());
        Ok(())
    }

    /// Exports a cached/built OCI image as a portable compressed `.tar.gz` bundle (metadata + rootfs).
    pub fn export_tar(&self, reference: &str, out_path: &Path) -> Result<u64> {
        let img = self.find_cached(reference).ok_or_else(|| {
            CaskError::Oci(format!("image '{reference}' not found in local store"))
        })?;
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = std::io::BufWriter::with_capacity(256 * 1024, File::create(out_path)?);
        let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        tar.follow_symlinks(false);

        let meta_json = serde_json::to_vec_pretty(&img)?;
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(meta_json.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "cask-image.json", &meta_json[..])?;
        tar.append_dir_all("rootfs", &img.rootfs_path)?;
        let gz = tar.into_inner()?;
        let mut f = gz.finish()?;
        std::io::Write::flush(&mut f)?;
        Ok(fs::metadata(out_path)?.len())
    }

    /// Imports a portable `.tar.gz` image bundle created by `export_tar` directly into Cask's store.
    pub fn import_tar(
        &self,
        tar_path: &Path,
        tag_override: Option<&str>,
    ) -> Result<ResolvedOciImage> {
        let raw_bytes = fs::read(tar_path)?;
        let digest_hex = blake3::hash(&raw_bytes).to_hex().to_string();
        let stage_dir = self.root.join("images").join(format!("imp-{digest_hex}"));
        let rootfs_dir = stage_dir.join("rootfs");
        if rootfs_dir.exists() {
            let _ = fs::remove_dir_all(&rootfs_dir);
        }
        fs::create_dir_all(&stage_dir)?;

        let dec = GzDecoder::new(&raw_bytes[..]);
        let mut archive = tar::Archive::new(dec);
        archive.set_preserve_permissions(true);
        archive.unpack(&stage_dir)?;

        let meta_path = stage_dir.join("cask-image.json");
        let mut img: ResolvedOciImage = if meta_path.is_file() {
            serde_json::from_slice(&fs::read(&meta_path)?)?
        } else {
            ResolvedOciImage {
                reference: tag_override.unwrap_or("imported:latest").to_owned(),
                digest: format!("blake3:{digest_hex}"),
                rootfs_path: rootfs_dir.clone(),
                entrypoint: Vec::new(),
                cmd: vec!["/bin/sh".to_owned()],
                env: BTreeMap::new(),
                working_dir: None,
                layer_count: 1,
            }
        };
        if let Some(tag) = tag_override {
            tag.clone_into(&mut img.reference);
        }
        img.digest = format!("blake3:{digest_hex}");
        img.rootfs_path = rootfs_dir;
        self.register_built_image(&img)?;
        Ok(img)
    }

    /// Lists all cached OCI images currently materialized in this store.
    pub fn list_images(&self) -> Result<Vec<ResolvedOciImage>> {
        let mut images = Vec::new();
        let meta_dir = self.root.join("meta");
        if meta_dir.is_dir() {
            for entry in fs::read_dir(meta_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "json") {
                    if let Ok(raw) = fs::read(&path) {
                        if let Ok(img) = serde_json::from_slice::<ResolvedOciImage>(&raw) {
                            images.push(img);
                        }
                    }
                }
            }
        }
        images.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(images)
    }

    /// Imports an OCI image layout directory into Cask's deduplicated CoW rootfs cache.
    /// Subsequent resolves hit the in-memory + on-disk cache in microseconds.
    pub fn import_oci_layout(
        &self,
        layout_dir: &Path,
        reference: &str,
    ) -> Result<ResolvedOciImage> {
        if let Some(hit) = self.cache.get(reference) {
            if hit.rootfs_path.exists() {
                return Ok(hit.clone());
            }
        }

        let index_path = layout_dir.join("index.json");
        let index_raw = fs::read(&index_path)
            .map_err(|e| CaskError::Oci(format!("failed reading {}: {e}", index_path.display())))?;
        let index: OciImageIndex = serde_json::from_slice(&index_raw)?;

        let manifest_desc = index
            .manifests
            .iter()
            .find(|m| {
                m.annotations
                    .get("org.opencontainers.image.ref.name")
                    .is_some_and(|r| r == reference)
            })
            .or_else(|| index.manifests.first())
            .ok_or_else(|| CaskError::Oci("OCI index.json contains no manifests".to_owned()))?;

        let manifest_blob = resolve_oci_blob(layout_dir, &manifest_desc.digest)?;
        let manifest_raw = fs::read(&manifest_blob)?;
        let manifest: OciManifest = serde_json::from_slice(&manifest_raw)?;

        let image_key = ContentStore::hash_bytes(&manifest_raw);
        let meta_path = self.root.join("meta").join(format!("{image_key}.json"));

        if meta_path.exists() {
            if let Ok(meta_raw) = fs::read(&meta_path) {
                if let Ok(resolved) = serde_json::from_slice::<ResolvedOciImage>(&meta_raw) {
                    if resolved.rootfs_path.exists() {
                        self.cache.insert(reference.to_owned(), resolved.clone());
                        return Ok(resolved);
                    }
                }
            }
        }

        let config_blob = resolve_oci_blob(layout_dir, &manifest.config.digest)?;
        let config_raw = fs::read(&config_blob)?;
        let img_cfg: OciImageConfig = serde_json::from_slice(&config_raw)?;

        // Layer-chain CoW deduplication: cache every prefix chain digest so shared base layers
        // (e.g. OS + runtime) are unpacked ONCE per node and cloned O(1) on new app deploys.
        let chains_dir = self.root.join("images").join("chains");
        fs::create_dir_all(&chains_dir)?;
        let mut chain_hasher = blake3::Hasher::new();
        let mut prev_chain_dir: Option<PathBuf> = None;

        for layer in &manifest.layers {
            chain_hasher.update(layer.digest.as_bytes());
            let chain_key = chain_hasher.finalize().to_hex().to_string();
            let layer_cache_dir = chains_dir.join(&chain_key);

            if !layer_cache_dir.exists() {
                let staging = chains_dir.join(format!("{chain_key}.staging"));
                if staging.exists() {
                    fs::remove_dir_all(&staging)?;
                }
                if let Some(prev) = &prev_chain_dir {
                    let _ = clone_path(prev, &staging)?;
                } else {
                    fs::create_dir_all(&staging)?;
                }
                let layer_blob = resolve_oci_blob(layout_dir, &layer.digest)?;
                unpack_layer(&layer_blob, &layer.media_type, &staging)?;
                fs::rename(&staging, &layer_cache_dir)?;
            }
            prev_chain_dir = Some(layer_cache_dir);
        }

        // Reference the immutable content-addressed `final_chain` directly (zero redundant
        // second full-tree CoW clone; each Box gets its own writable clone/overlay on launch).
        let final_rootfs_dir = if let Some(final_chain) = prev_chain_dir {
            final_chain
        } else {
            let empty_dir = self.root.join("images").join(&image_key).join("rootfs");
            fs::create_dir_all(&empty_dir)?;
            empty_dir
        };

        let mut env_map = BTreeMap::new();
        for pair in img_cfg.config.env.unwrap_or_default() {
            if let Some((k, v)) = pair.split_once('=') {
                env_map.insert(k.to_owned(), v.to_owned());
            }
        }

        let resolved = ResolvedOciImage {
            reference: reference.to_owned(),
            digest: image_key,
            rootfs_path: final_rootfs_dir,
            entrypoint: img_cfg.config.entrypoint.unwrap_or_default(),
            cmd: img_cfg.config.cmd.unwrap_or_default(),
            env: env_map,
            working_dir: img_cfg.config.working_dir.filter(|s| !s.is_empty()),
            layer_count: manifest.layers.len(),
        };

        fs::write(&meta_path, serde_json::to_vec(&resolved)?)?;
        self.cache.insert(reference.to_owned(), resolved.clone());
        Ok(resolved)
    }

    /// Imports an OCI image archive tarball (e.g. `skopeo`, `buildctl`, or `docker save` OCI tar)
    /// by unpacking it into a content-addressed layout directory and resolving its rootfs.
    pub fn import_oci_tarball(
        &self,
        tarball_path: &Path,
        reference: &str,
    ) -> Result<ResolvedOciImage> {
        let digest = ContentStore::hash_file(tarball_path)?;
        let layout_dir = self.root.join("layouts").join(&digest);
        if !layout_dir.join("index.json").exists() {
            let staging = self.root.join("layouts").join(format!("{digest}.staging"));
            if staging.exists() {
                fs::remove_dir_all(&staging)?;
            }
            fs::create_dir_all(&staging)?;
            let file = std::io::BufReader::with_capacity(256 * 1024, File::open(tarball_path)?);
            unpack_tar_safely(file, &staging)?;
            if layout_dir.exists() {
                fs::remove_dir_all(&layout_dir)?;
            }
            fs::rename(&staging, &layout_dir)?;
        }
        self.import_oci_layout(&layout_dir, reference)
    }

    /// Instantiates a writable Box rootfs from a cached OCI image via O(1) CoW cloning.
    pub fn materialize_rootfs(
        &self,
        image: &ResolvedOciImage,
        target_rootfs: &Path,
    ) -> Result<CowCloneResult> {
        clone_path(&image.rootfs_path, target_rootfs)
    }

    /// Packages multiple ordered layer directories into a multi-layer standard OCI Image Layout.
    pub fn package_layers_as_oci_layout(
        layer_dirs: &[&Path],
        layout_dir: &Path,
        reference: &str,
        entrypoint: Vec<String>,
        env: Vec<String>,
    ) -> Result<PathBuf> {
        fs::create_dir_all(layout_dir.join("blobs").join("sha256"))?;
        fs::write(
            layout_dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;

        let mut layer_descriptors = Vec::with_capacity(layer_dirs.len());
        for dir in layer_dirs {
            let mut tar_gz = Vec::new();
            {
                let enc = flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::fast());
                let mut builder = tar::Builder::new(enc);
                builder.append_dir_all(".", dir)?;
                let enc = builder.into_inner()?;
                enc.finish()?;
            }
            let digest = write_sha256_blob(layout_dir, &tar_gz)?;
            layer_descriptors.push(OciDescriptor {
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                digest: format!("sha256:{digest}"),
                size: tar_gz.len() as u64,
                annotations: BTreeMap::new(),
            });
        }

        let config = OciImageConfig {
            config: OciContainerConfig {
                entrypoint: Some(entrypoint),
                cmd: None,
                env: Some(env),
                working_dir: Some("/".to_owned()),
                user: None,
            },
        };
        let config_bytes = serde_json::to_vec(&config)?;
        let config_digest = write_sha256_blob(layout_dir, &config_bytes)?;

        let manifest = OciManifest {
            schema_version: 2,
            config: OciDescriptor {
                media_type: "application/vnd.oci.image.config.v1+json".to_owned(),
                digest: format!("sha256:{config_digest}"),
                size: config_bytes.len() as u64,
                annotations: BTreeMap::new(),
            },
            layers: layer_descriptors,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_digest = write_sha256_blob(layout_dir, &manifest_bytes)?;

        let mut annotations = BTreeMap::new();
        annotations.insert(
            "org.opencontainers.image.ref.name".to_owned(),
            reference.to_owned(),
        );
        let index = OciImageIndex {
            schema_version: 2,
            manifests: vec![OciDescriptor {
                media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
                digest: format!("sha256:{manifest_digest}"),
                size: manifest_bytes.len() as u64,
                annotations,
            }],
        };
        fs::write(
            layout_dir.join("index.json"),
            serde_json::to_vec_pretty(&index)?,
        )?;
        Ok(layout_dir.to_path_buf())
    }

    /// Packages an arbitrary directory into a valid standard OCI Image Layout (gzip tar layer).
    pub fn package_dir_as_oci_layout(
        source_dir: &Path,
        layout_dir: &Path,
        reference: &str,
        entrypoint: Vec<String>,
        env: Vec<String>,
    ) -> Result<PathBuf> {
        Self::package_layers_as_oci_layout(&[source_dir], layout_dir, reference, entrypoint, env)
    }
}

fn write_sha256_blob(layout_dir: &Path, bytes: &[u8]) -> Result<String> {
    let digest = hex::encode(Sha256::digest(bytes));
    let dst = layout_dir.join("blobs").join("sha256").join(&digest);
    fs::write(dst, bytes)?;
    Ok(digest)
}

fn resolve_oci_blob(layout_dir: &Path, digest: &str) -> Result<PathBuf> {
    let (algo, hash) = digest
        .split_once(':')
        .ok_or_else(|| CaskError::Oci(format!("malformed OCI digest: {digest}")))?;
    if !matches!(algo, "sha256" | "sha512") {
        return Err(CaskError::Oci(format!(
            "unsupported OCI digest algorithm: {algo}"
        )));
    }
    if hash.is_empty() || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CaskError::Oci(format!("invalid digest hex: {digest}")));
    }
    let path = layout_dir.join("blobs").join(algo).join(hash);
    if !path.is_file() {
        return Err(CaskError::Oci(format!(
            "missing OCI blob {}",
            path.display()
        )));
    }
    Ok(path)
}

const MAX_OCI_LAYER_UNPACK_BYTES: u64 = 512 * 1024 * 1024;

fn unpack_layer(blob_path: &Path, media_type: &str, dest: &Path) -> Result<()> {
    let file = std::io::BufReader::with_capacity(256 * 1024, File::open(blob_path)?);
    if media_type.contains("gzip") {
        let decoder = GzDecoder::new(file);
        unpack_tar_safely(decoder, dest)
    } else if media_type.contains("zstd") {
        let decoder = zstd::stream::read::Decoder::new(file)?;
        unpack_tar_safely(decoder, dest)
    } else {
        unpack_tar_safely(file, dest)
    }
}

fn unpack_tar_safely<R: Read>(reader: R, dest: &Path) -> Result<()> {
    let canonical_dest = fs::canonicalize(dest)?;
    let mut archive = tar::Archive::new(reader);
    let mut total_bytes = 0u64;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_block_special()
            || entry_type.is_character_special()
            || entry_type.is_fifo()
        {
            return Err(CaskError::Oci(
                "special device/FIFO entry forbidden in OCI layer".to_owned(),
            ));
        }
        total_bytes = total_bytes
            .checked_add(entry.header().size()?)
            .ok_or_else(|| CaskError::Oci("OCI layer size overflow".to_owned()))?;
        if total_bytes > MAX_OCI_LAYER_UNPACK_BYTES {
            return Err(CaskError::Oci(format!(
                "OCI layer exceeds {MAX_OCI_LAYER_UNPACK_BYTES} byte limit"
            )));
        }
        let rel_path = entry.path()?.into_owned();
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CaskError::Oci(format!(
                "unsafe path in OCI layer: {}",
                rel_path.display()
            )));
        }

        // Handle OCI whiteout files (`.wh.<name>`), verifying parent stays within `canonical_dest`.
        if let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) {
            if let Some(target_name) = name.strip_prefix(".wh.") {
                if !target_name.is_empty()
                    && !target_name.contains('/')
                    && !target_name.contains('\\')
                    && target_name != ".."
                    && target_name != "."
                {
                    if let Some(parent) = rel_path.parent() {
                        let parent_dir = dest.join(parent);
                        if let Ok(canonical_parent) = fs::canonicalize(&parent_dir) {
                            if canonical_parent.starts_with(&canonical_dest) {
                                let target = canonical_parent.join(target_name);
                                if let Ok(meta) = fs::symlink_metadata(&target) {
                                    if meta.file_type().is_dir() {
                                        let _ = fs::remove_dir_all(&target);
                                    } else {
                                        let _ = fs::remove_file(&target);
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }
        }

        entry.unpack_in(dest)?;
    }
    Ok(())
}
