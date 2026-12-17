use crate::error::{CaskError, Result};
use crate::storage::oci::{OciDescriptor, OciImageIndex, OciManifest, OciStore, ResolvedOciImage};
use futures_util::future::try_join_all;
use futures_util::StreamExt;
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Authentication credentials for a private OCI registry (GHCR, Docker Hub, AWS ECR, GAR, Harbor).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryAuth {
    Anonymous,
    Basic { username: String, password: String },
    BearerToken(String),
}

impl RegistryAuth {
    fn basic_header_value(&self) -> Option<String> {
        match self {
            Self::Basic { username, password } => {
                let raw = format!("{username}:{password}");
                Some(format!("Basic {}", base64_encode(raw.as_bytes())))
            }
            Self::BearerToken(_) | Self::Anonymous => None,
        }
    }
}

/// Credential store resolving per-registry authentication from explicit entries, environment
/// variables (`CASK_REGISTRY_*`, `GHCR_TOKEN`), Docker `~/.docker/config.json` (including
/// `credHelpers` / `credsStore`), and Podman `$XDG_RUNTIME_DIR/containers/auth.json`.
#[derive(Clone, Debug, Default)]
pub struct RegistryCredentials {
    entries: BTreeMap<String, RegistryAuth>,
    cred_helpers: BTreeMap<String, String>,
    creds_store: Option<String>,
    default_auth: Option<RegistryAuth>,
}

impl RegistryCredentials {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, registry: impl Into<String>, auth: RegistryAuth) {
        self.entries
            .insert(normalize_registry_key(&registry.into()), auth);
    }

    pub fn set_default(&mut self, auth: RegistryAuth) {
        self.default_auth = Some(auth);
    }

    /// Loads credentials from standard Docker/Podman config files and environment variables.
    pub fn from_environment_and_docker_config() -> Self {
        let mut store = Self::new();

        // 1. Standard Docker / Podman JSON auth files.
        let mut config_paths = Vec::new();
        if let Ok(docker_cfg) = std::env::var("DOCKER_CONFIG") {
            config_paths.push(PathBuf::from(docker_cfg).join("config.json"));
        }
        if let Ok(home) = std::env::var("HOME") {
            config_paths.push(PathBuf::from(&home).join(".docker/config.json"));
            config_paths.push(PathBuf::from(&home).join(".config/containers/auth.json"));
        }
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            config_paths.push(PathBuf::from(xdg).join("containers/auth.json"));
        }

        for path in config_paths {
            if path.is_file() {
                let _ = store.load_docker_config_file(&path);
            }
        }

        // 2. Environment overrides.
        if let Ok(token) = std::env::var("GHCR_TOKEN") {
            if !token.is_empty() {
                store.insert(
                    "ghcr.io",
                    RegistryAuth::Basic {
                        username: "token".to_owned(),
                        password: token,
                    },
                );
            }
        }
        if let Ok(token) = std::env::var("CASK_REGISTRY_TOKEN") {
            if !token.is_empty() {
                if let Ok(host) = std::env::var("CASK_REGISTRY_HOST") {
                    store.insert(host, RegistryAuth::BearerToken(token));
                } else {
                    store.set_default(RegistryAuth::BearerToken(token));
                }
            }
        }
        if let (Ok(user), Ok(pass)) = (
            std::env::var("CASK_REGISTRY_USER"),
            std::env::var("CASK_REGISTRY_PASS"),
        ) {
            if !user.is_empty() {
                let auth = RegistryAuth::Basic {
                    username: user,
                    password: pass,
                };
                if let Ok(host) = std::env::var("CASK_REGISTRY_HOST") {
                    store.insert(host, auth);
                } else {
                    store.set_default(auth);
                }
            }
        }

        store
    }

    /// Parses a Docker `config.json` / Podman `auth.json` file into this credential store.
    pub fn load_docker_config_file(&mut self, path: &Path) -> Result<()> {
        #[derive(Deserialize)]
        struct DockerAuthEntry {
            auth: Option<String>,
            username: Option<String>,
            password: Option<String>,
        }

        #[derive(Deserialize)]
        struct DockerConfigFile {
            #[serde(default)]
            auths: BTreeMap<String, DockerAuthEntry>,
            #[serde(rename = "credHelpers", default)]
            cred_helpers: BTreeMap<String, String>,
            #[serde(rename = "credsStore")]
            creds_store: Option<String>,
        }

        let raw = fs::read(path)?;
        let cfg: DockerConfigFile = serde_json::from_slice(&raw)?;

        for (raw_key, entry) in cfg.auths {
            let key = normalize_registry_key(&raw_key);
            if let Some(encoded) = entry.auth.filter(|s| !s.is_empty()) {
                if let Some(decoded) = base64_decode(&encoded) {
                    if let Ok(pair) = String::from_utf8(decoded) {
                        if let Some((u, p)) = pair.split_once(':') {
                            self.entries.insert(
                                key,
                                RegistryAuth::Basic {
                                    username: u.to_owned(),
                                    password: p.to_owned(),
                                },
                            );
                            continue;
                        }
                    }
                }
            }
            if let (Some(u), Some(p)) = (entry.username, entry.password) {
                self.entries.insert(
                    key,
                    RegistryAuth::Basic {
                        username: u,
                        password: p,
                    },
                );
            }
        }

        for (raw_key, helper) in cfg.cred_helpers {
            self.cred_helpers
                .insert(normalize_registry_key(&raw_key), helper);
        }
        if let Some(cs) = cfg.creds_store.filter(|s| !s.is_empty()) {
            self.creds_store = Some(cs);
        }

        Ok(())
    }

    /// Resolves authentication for `registry` (e.g. `ghcr.io`, `registry-1.docker.io`).
    pub fn resolve(&self, registry: &str) -> RegistryAuth {
        let key = normalize_registry_key(registry);
        if let Some(auth) = self.entries.get(&key) {
            return auth.clone();
        }
        if let Some(helper) = self.cred_helpers.get(&key).or(self.creds_store.as_ref()) {
            if let Some(auth) = invoke_credential_helper(helper, &key) {
                return auth;
            }
        }
        self.default_auth.clone().unwrap_or(RegistryAuth::Anonymous)
    }
}

/// Parsed OCI image reference (`registry/repository:tag` or `@digest`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciReference {
    pub registry: String,
    pub repository: String,
    pub reference: String,
    pub original: String,
}

impl OciReference {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CaskError::Oci("empty OCI image reference".to_owned()));
        }

        let (name_part, reference) = if let Some((n, d)) = trimmed.split_once('@') {
            (n, d.to_owned())
        } else if let Some(colon_idx) = trimmed.rfind(':') {
            let after_slash = trimmed.rfind('/').is_none_or(|slash| colon_idx > slash);
            if after_slash {
                (&trimmed[..colon_idx], trimmed[colon_idx + 1..].to_owned())
            } else {
                (trimmed, "latest".to_owned())
            }
        } else {
            (trimmed, "latest".to_owned())
        };

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let reg = if first == "docker.io" || first == "index.docker.io" {
                    "registry-1.docker.io".to_owned()
                } else {
                    first.to_owned()
                };
                (reg, rest.to_owned())
            }
            Some(_) => ("registry-1.docker.io".to_owned(), name_part.to_owned()),
            None => (
                "registry-1.docker.io".to_owned(),
                format!("library/{name_part}"),
            ),
        };

        Ok(Self {
            registry,
            repository,
            reference,
            original: trimmed.to_owned(),
        })
    }
}

/// Telemetry returned after pulling an OCI image directly from a remote registry.
#[derive(Clone, Debug)]
pub struct PullReport {
    pub image: ResolvedOciImage,
    pub platform: String,
    pub layers_downloaded: usize,
    pub bytes_downloaded: u64,
    pub duration_ms: u64,
}

/// Telemetry returned after pushing an OCI image to a remote registry via OCI Distribution v2.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PushReport {
    pub reference: String,
    pub manifest_digest: String,
    pub layer_digest: String,
    pub layer_bytes: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManifestList {
    manifests: Vec<PlatformManifestDescriptor>,
}

#[derive(Debug, Deserialize)]
struct PlatformManifestDescriptor {
    digest: String,
    #[serde(default)]
    platform: Option<PlatformInfo>,
}

#[derive(Debug, Deserialize)]
struct PlatformInfo {
    architecture: String,
    os: String,
}

/// Active HTTP `Authorization` header negotiated for a pull session.
#[derive(Clone, Debug)]
enum ActiveAuthHeader {
    Bearer(String),
    Basic(String),
}

impl ActiveAuthHeader {
    fn header_value(&self) -> String {
        match self {
            Self::Bearer(tok) => format!("Bearer {tok}"),
            Self::Basic(val) => val.clone(),
        }
    }
}

/// Native Rust OCI Distribution / Docker Registry HTTP API v2 pull client.
///
/// Pulls public and private OCI images directly into Cask's BLAKE3/CoW `OciStore` with parallel
/// concurrent layer downloads, Bearer & Basic private registry auth (`~/.docker/config.json`,
/// Podman `auth.json`, `credHelpers`, env tokens), multi-arch resolution, and SHA-256 verification.
#[derive(Debug)]
pub struct RegistryClient {
    http: Client,
    credentials: RegistryCredentials,
}

impl RegistryClient {
    pub fn new() -> Result<Self> {
        Self::with_credentials(RegistryCredentials::from_environment_and_docker_config())
    }

    pub fn with_credentials(credentials: RegistryCredentials) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .user_agent("cask-runtime/0.1")
            .build()
            .map_err(|e| CaskError::Oci(format!("failed to initialize HTTP client: {e}")))?;
        Ok(Self { http, credentials })
    }

    /// Pulls `image_ref` directly from its OCI registry into `store`, returning the resolved CoW rootfs.
    pub async fn pull(
        &self,
        store: &OciStore,
        image_ref: &str,
        target_os: &str,
        target_arch: &str,
    ) -> Result<PullReport> {
        let start = Instant::now();
        let parsed = OciReference::parse(image_ref)?;
        let scheme = if parsed.registry.starts_with("localhost")
            || parsed.registry.starts_with("127.0.0.1")
        {
            "http"
        } else {
            "https"
        };
        let base_url = format!("{scheme}://{}/v2/{}", parsed.registry, parsed.repository);
        let reg_auth = self.credentials.resolve(&parsed.registry);
        let initial_header = match &reg_auth {
            RegistryAuth::BearerToken(t) => Some(ActiveAuthHeader::Bearer(t.clone())),
            RegistryAuth::Basic { .. } | RegistryAuth::Anonymous => None,
        };

        // 1. Fetch manifest (or manifest list) with automatic Bearer / Basic auth negotiation.
        let manifest_url = format!("{base_url}/manifests/{}", parsed.reference);
        let (mut active_auth, raw_manifest) = self
            .fetch_manifest_bytes(&manifest_url, initial_header.as_ref(), &reg_auth)
            .await?;

        // 2. Resolve multi-arch OCI Index / Docker Manifest List if applicable.
        let (manifest_bytes, manifest) =
            if let Ok(list) = serde_json::from_slice::<ManifestList>(&raw_manifest) {
                if list.manifests.is_empty() {
                    let parsed_manifest: OciManifest = serde_json::from_slice(&raw_manifest)?;
                    (raw_manifest, parsed_manifest)
                } else {
                    let chosen = list
                        .manifests
                        .iter()
                        .find(|m| {
                            m.platform
                                .as_ref()
                                .is_some_and(|p| p.os == target_os && p.architecture == target_arch)
                        })
                        .or_else(|| list.manifests.first())
                        .ok_or_else(|| {
                            CaskError::Oci(format!(
                                "no matching platform {target_os}/{target_arch} in {image_ref}"
                            ))
                        })?;
                    let sub_url = format!("{base_url}/manifests/{}", chosen.digest);
                    let (new_auth, sub_bytes) = self
                        .fetch_manifest_bytes(&sub_url, active_auth.as_ref(), &reg_auth)
                        .await?;
                    if new_auth.is_some() {
                        active_auth = new_auth;
                    }
                    let parsed_manifest: OciManifest = serde_json::from_slice(&sub_bytes)?;
                    (sub_bytes, parsed_manifest)
                }
            } else {
                let parsed_manifest: OciManifest = serde_json::from_slice(&raw_manifest)?;
                (raw_manifest, parsed_manifest)
            };

        // 3. Stage valid OCI Image Layout directory and download config + all layers in parallel.
        let layout_key = crate::storage::cas::ContentStore::hash_bytes(&manifest_bytes);
        let layout_dir = store.root().join("pulled").join(&layout_key);
        let blobs_dir = layout_dir.join("blobs").join("sha256");
        fs::create_dir_all(&blobs_dir)?;
        fs::write(
            layout_dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;

        let mut download_digests = Vec::with_capacity(1 + manifest.layers.len());
        download_digests.push(manifest.config.digest.clone());
        for layer in &manifest.layers {
            download_digests.push(layer.digest.clone());
        }

        let download_futs = download_digests.into_iter().map(|digest| {
            let base = base_url.clone();
            let auth = active_auth.clone();
            let dir = blobs_dir.clone();
            async move {
                self.download_blob(&base, &digest, auth.as_ref(), &dir)
                    .await
            }
        });
        let sizes = try_join_all(download_futs).await?;
        let bytes_downloaded: u64 = sizes.iter().sum();

        // Write manifest blob + index.json
        let manifest_sha = hex::encode(Sha256::digest(&manifest_bytes));
        fs::write(blobs_dir.join(&manifest_sha), &manifest_bytes)?;
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "org.opencontainers.image.ref.name".to_owned(),
            parsed.original.clone(),
        );
        let index = OciImageIndex {
            schema_version: 2,
            manifests: vec![OciDescriptor {
                media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
                digest: format!("sha256:{manifest_sha}"),
                size: manifest_bytes.len() as u64,
                annotations,
            }],
        };
        fs::write(layout_dir.join("index.json"), serde_json::to_vec(&index)?)?;

        let resolved = store.import_oci_layout(&layout_dir, &parsed.original)?;
        Ok(PullReport {
            layers_downloaded: manifest.layers.len(),
            image: resolved,
            platform: format!("{target_os}/{target_arch}"),
            bytes_downloaded,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Pushes a locally built or cached OCI image (`local_ref`) to any OCI Registry v2 endpoint
    /// (`remote_ref`, e.g. `ghcr.io/org/app:v1` or `127.0.0.1:5000/app:latest`).
    #[allow(clippy::too_many_lines)]
    pub async fn push(
        &self,
        store: &OciStore,
        local_ref: &str,
        remote_ref: &str,
    ) -> Result<PushReport> {
        let start = Instant::now();
        let img = store.find_cached(local_ref).ok_or_else(|| {
            CaskError::Oci(format!(
                "local image '{local_ref}' not found in Cask OCI store"
            ))
        })?;
        let parsed = OciReference::parse(remote_ref)?;
        let scheme = if parsed.registry.starts_with("localhost")
            || parsed.registry.starts_with("127.0.0.1")
        {
            "http"
        } else {
            "https"
        };
        let origin = format!("{scheme}://{}", parsed.registry);
        let base_url = format!("{origin}/v2/{}", parsed.repository);
        let reg_auth = self.credentials.resolve(&parsed.registry);
        let mut active_auth = match &reg_auth {
            RegistryAuth::BearerToken(t) => Some(ActiveAuthHeader::Bearer(t.clone())),
            RegistryAuth::Basic { .. } | RegistryAuth::Anonymous => None,
        };

        // 1. Pack rootfs into a gzip-compressed OCI tar layer + compute uncompressed diff_id & compressed digest.
        let rootfs_clone = img.rootfs_path.clone();
        let (layer_gz, layer_digest, diff_id) = tokio::task::spawn_blocking(move || {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                builder.follow_symlinks(false);
                builder.append_dir_all(".", &rootfs_clone)?;
                builder.finish()?;
            }
            let diff_hash = format!("sha256:{:x}", Sha256::digest(&tar_bytes));
            let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz_enc.write_all(&tar_bytes)?;
            let gz_bytes = gz_enc.finish()?;
            let layer_hash = format!("sha256:{:x}", Sha256::digest(&gz_bytes));
            Ok::<_, CaskError>((gz_bytes, layer_hash, diff_hash))
        })
        .await
        .map_err(|e| CaskError::Oci(format!("layer archive task failed: {e}")))??;

        // 2. Build OCI image config blob.
        let env_vec: Vec<String> = img.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
        let config_json = serde_json::json!({
            "architecture": arch,
            "os": "linux",
            "config": {
                "Env": env_vec,
                "Entrypoint": img.entrypoint,
                "Cmd": img.cmd,
                "WorkingDir": img.working_dir.unwrap_or_default(),
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [diff_id],
            }
        });
        let config_bytes = serde_json::to_vec(&config_json)?;
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_bytes));

        // 3. Upload layer & config blobs using OCI Distribution v2 monolithic POST -> PUT upload.
        let layer_bytes = layer_gz.len() as u64;
        active_auth = self
            .upload_blob(
                &origin,
                &base_url,
                &layer_digest,
                layer_gz,
                active_auth,
                &reg_auth,
            )
            .await?;
        active_auth = self
            .upload_blob(
                &origin,
                &base_url,
                &config_digest,
                config_bytes.clone(),
                active_auth,
                &reg_auth,
            )
            .await?;

        // 4. Upload OCI Image Manifest v1.
        let manifest_json = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": layer_bytes,
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest_json)?;
        let manifest_digest = format!("sha256:{:x}", Sha256::digest(&manifest_bytes));
        let manifest_url = format!("{base_url}/manifests/{}", parsed.reference);

        let mut req = self
            .http
            .put(&manifest_url)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(manifest_bytes);
        if let Some(ref a) = active_auth {
            req = req.header(AUTHORIZATION, a.header_value());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("manifest push failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "manifest push returned HTTP {} for {manifest_url}",
                resp.status()
            )));
        }

        Ok(PushReport {
            reference: parsed.original,
            manifest_digest,
            layer_digest,
            layer_bytes,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    async fn upload_blob(
        &self,
        origin: &str,
        base_url: &str,
        digest: &str,
        data: Vec<u8>,
        mut active_auth: Option<ActiveAuthHeader>,
        reg_auth: &RegistryAuth,
    ) -> Result<Option<ActiveAuthHeader>> {
        let start_url = format!("{base_url}/blobs/uploads/");
        let mut init_req = self.http.post(&start_url);
        if let Some(ref a) = active_auth {
            init_req = init_req.header(AUTHORIZATION, a.header_value());
        }
        let mut resp = init_req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("blob upload initiation failed: {e}")))?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let www_auth = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CaskError::Oci("registry 401 on push missing WWW-Authenticate".to_owned())
                })?
                .to_owned();
            let next_auth = if www_auth.starts_with("Basic ") || www_auth.starts_with("basic ") {
                let basic = reg_auth.basic_header_value().ok_or_else(|| {
                    CaskError::Oci(format!("push requires Basic credentials for {start_url}"))
                })?;
                ActiveAuthHeader::Basic(basic)
            } else {
                let tok = self.exchange_bearer_token(&www_auth, reg_auth).await?;
                ActiveAuthHeader::Bearer(tok)
            };
            resp = self
                .http
                .post(&start_url)
                .header(AUTHORIZATION, next_auth.header_value())
                .send()
                .await
                .map_err(|e| {
                    CaskError::Oci(format!("authenticated blob upload init failed: {e}"))
                })?;
            active_auth = Some(next_auth);
        }

        if !resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "blob upload initiation returned HTTP {}",
                resp.status()
            )));
        }

        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                CaskError::Oci("blob upload response missing Location header".to_owned())
            })?
            .to_owned();
        let upload_base = if location.starts_with("http://") || location.starts_with("https://") {
            location
        } else {
            format!("{origin}{location}")
        };
        let sep = if upload_base.contains('?') { '&' } else { '?' };
        let put_url = format!("{upload_base}{sep}digest={digest}");

        let mut put_req = self
            .http
            .put(&put_url)
            .header("Content-Type", "application/octet-stream")
            .body(data);
        if let Some(ref a) = active_auth {
            put_req = put_req.header(AUTHORIZATION, a.header_value());
        }
        let put_resp = put_req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("blob upload PUT failed: {e}")))?;
        if !put_resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "blob upload PUT returned HTTP {} for {put_url}",
                put_resp.status()
            )));
        }
        Ok(active_auth)
    }

    async fn fetch_manifest_bytes(
        &self,
        url: &str,
        active_auth: Option<&ActiveAuthHeader>,
        reg_auth: &RegistryAuth,
    ) -> Result<(Option<ActiveAuthHeader>, Vec<u8>)> {
        let mut req = self.http.get(url).header(ACCEPT, ACCEPT_MANIFEST);
        if let Some(h) = active_auth {
            req = req.header(AUTHORIZATION, h.header_value());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("registry request failed ({url}): {e}")))?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let www_auth = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| CaskError::Oci("registry 401 missing WWW-Authenticate".to_owned()))?
                .to_owned();

            let next_auth = if www_auth.starts_with("Basic ") || www_auth.starts_with("basic ") {
                let basic = reg_auth.basic_header_value().ok_or_else(|| {
                    CaskError::Oci(format!(
                        "private registry requires Basic credentials for {url}"
                    ))
                })?;
                ActiveAuthHeader::Basic(basic)
            } else {
                let new_token = self.exchange_bearer_token(&www_auth, reg_auth).await?;
                ActiveAuthHeader::Bearer(new_token)
            };

            let retry = self
                .http
                .get(url)
                .header(ACCEPT, ACCEPT_MANIFEST)
                .header(AUTHORIZATION, next_auth.header_value())
                .send()
                .await
                .map_err(|e| CaskError::Oci(format!("authenticated manifest fetch failed: {e}")))?;
            if !retry.status().is_success() {
                return Err(CaskError::Oci(format!(
                    "manifest fetch returned HTTP {}",
                    retry.status()
                )));
            }
            let bytes = retry
                .bytes()
                .await
                .map_err(|e| CaskError::Oci(format!("failed reading manifest body: {e}")))?;
            return Ok((Some(next_auth), bytes.to_vec()));
        }

        if !resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "manifest fetch returned HTTP {} for {url}",
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CaskError::Oci(format!("failed reading manifest body: {e}")))?;
        Ok((active_auth.cloned(), bytes.to_vec()))
    }

    async fn exchange_bearer_token(
        &self,
        www_auth: &str,
        reg_auth: &RegistryAuth,
    ) -> Result<String> {
        let rest = www_auth
            .strip_prefix("Bearer ")
            .or_else(|| www_auth.strip_prefix("bearer "))
            .ok_or_else(|| CaskError::Oci(format!("unsupported auth challenge: {www_auth}")))?;

        let mut realm = None;
        let mut service = None;
        let mut scope = None;
        for part in rest.split(',') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                let unquoted = v.trim_matches('"');
                match k.trim() {
                    "realm" => realm = Some(unquoted.to_owned()),
                    "service" => service = Some(unquoted.to_owned()),
                    "scope" => scope = Some(unquoted.to_owned()),
                    _ => {}
                }
            }
        }
        let realm =
            realm.ok_or_else(|| CaskError::Oci("auth challenge missing realm".to_owned()))?;
        let mut query = Vec::new();
        if let Some(s) = service {
            query.push(("service", s));
        }
        if let Some(sc) = scope {
            query.push(("scope", sc));
        }

        let mut req = self.http.get(&realm).query(&query);
        if let Some(basic) = reg_auth.basic_header_value() {
            req = req.header(AUTHORIZATION, basic);
        } else if let RegistryAuth::BearerToken(tok) = reg_auth {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        }

        let token_resp = req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("token exchange failed: {e}")))?;
        if !token_resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "token endpoint returned HTTP {}",
                token_resp.status()
            )));
        }
        let body: BearerTokenResponse = token_resp
            .json()
            .await
            .map_err(|e| CaskError::Oci(format!("invalid token JSON: {e}")))?;
        body.token
            .or(body.access_token)
            .ok_or_else(|| CaskError::Oci("token response missing token field".to_owned()))
    }

    async fn download_blob(
        &self,
        base_url: &str,
        digest: &str,
        auth: Option<&ActiveAuthHeader>,
        blobs_dir: &Path,
    ) -> Result<u64> {
        let (_, expected_hex) = digest
            .split_once(':')
            .ok_or_else(|| CaskError::Oci(format!("invalid blob digest {digest}")))?;
        let target = blobs_dir.join(expected_hex);
        if target.is_file() {
            return Ok(0);
        }

        let url = format!("{base_url}/blobs/{digest}");
        let mut req = self.http.get(&url);
        if let Some(h) = auth {
            req = req.header(AUTHORIZATION, h.header_value());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CaskError::Oci(format!("blob download failed ({digest}): {e}")))?;
        if !resp.status().is_success() {
            return Err(CaskError::Oci(format!(
                "blob download HTTP {} for {digest}",
                resp.status()
            )));
        }

        let tmp: PathBuf = target.with_extension("part");
        let mut file = fs::File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|e| CaskError::Oci(format!("blob stream error ({digest}): {e}")))?;
            hasher.update(&chunk);
            file.write_all(&chunk)?;
            total += chunk.len() as u64;
        }
        file.flush()?;

        let actual_hex = hex::encode(hasher.finalize());
        if actual_hex != expected_hex {
            let _ = fs::remove_file(&tmp);
            return Err(CaskError::Oci(format!(
                "SHA-256 mismatch for {digest}: got {actual_hex}"
            )));
        }
        fs::rename(&tmp, &target)?;
        Ok(total)
    }
}

fn normalize_registry_key(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"))
        .unwrap_or(raw.trim());
    let host = trimmed.split('/').next().unwrap_or(trimmed);
    if host == "docker.io" || host == "index.docker.io" {
        "registry-1.docker.io".to_owned()
    } else {
        host.to_ascii_lowercase()
    }
}

fn invoke_credential_helper(helper: &str, registry: &str) -> Option<RegistryAuth> {
    use std::process::{Command, Stdio};

    #[derive(Deserialize)]
    struct HelperOutput {
        #[serde(rename = "Username")]
        username: Option<String>,
        #[serde(rename = "Secret")]
        secret: Option<String>,
    }

    if !helper
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }

    let bin = format!("docker-credential-{helper}");
    let mut child = Command::new(&bin)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(registry.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let parsed: HelperOutput = serde_json::from_slice(&out.stdout).ok()?;
    match (parsed.username, parsed.secret) {
        (Some(u), Some(p)) if !p.is_empty() => {
            if u == "<token>" {
                Some(RegistryAuth::BearerToken(p))
            } else {
                Some(RegistryAuth::Basic {
                    username: u,
                    password: p,
                })
            }
        }
        _ => None,
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let decode_val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let v0 = decode_val(chunk[0])?;
        let v1 = decode_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 { 0 } else { decode_val(chunk[2])? };
        let v3 = if pad3 { 0 } else { decode_val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}
