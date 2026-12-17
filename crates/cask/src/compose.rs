use crate::error::{CaskError, Result};
use crate::runtime::CaskRuntime;
use crate::spec::{BackendKind, BoxId, BoxSpec, ExecRequest, ImageSource, Profile};
use crate::storage::builder::{BuildOptions, ImageBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Declarative multi-service stack manifest (`cask.toml` or `cask.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StackSpec {
    pub name: String,
    #[serde(default)]
    pub ingress_addr: Option<String>,
    pub services: BTreeMap<String, ServiceSpec>,
}

/// Declarative specification for a single service inside a `StackSpec`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServiceSpec {
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_replicas")]
    pub replicas: usize,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub vcpus: Option<u16>,
    #[serde(default)]
    pub public_egress: Option<bool>,
    #[serde(default)]
    pub healthcheck_cmd: Option<Vec<String>>,
}

const fn default_replicas() -> usize {
    1
}

/// Result returned when `StackOrchestrator::up` brings up a multi-service stack.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StackUpReport {
    pub stack_name: String,
    pub waves: Vec<Vec<String>>,
    pub box_ids: Vec<BoxId>,
    pub service_ips: BTreeMap<String, Vec<Ipv4Addr>>,
    pub duration_us: u64,
}

/// Topological parallel DAG orchestrator for declarative `cask.toml` / `cask.json` stacks.
#[derive(Debug)]
pub struct StackOrchestrator;

impl StackOrchestrator {
    /// Loads a `StackSpec` from a `.toml` or `.json` file.
    pub fn load(path: &Path) -> Result<StackSpec> {
        let content = fs::read_to_string(path)?;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            return Ok(serde_json::from_str(&content)?);
        }
        parse_cask_toml(&content)
    }

    /// Parses a `cask.toml` string directly (zero external TOML crate dependency).
    pub fn parse_toml(source: &str) -> Result<StackSpec> {
        parse_cask_toml(source)
    }

    /// Computes parallel topological startup waves and validates against missing or cyclic `depends_on`.
    pub fn plan_waves(spec: &StackSpec) -> Result<Vec<Vec<String>>> {
        for (svc, cfg) in &spec.services {
            for dep in &cfg.depends_on {
                if !spec.services.contains_key(dep) {
                    return Err(CaskError::InvalidSpec(format!(
                        "service '{svc}' depends on unknown service '{dep}'"
                    )));
                }
            }
        }

        let mut remaining: BTreeSet<String> = spec.services.keys().cloned().collect();
        let mut started: BTreeSet<String> = BTreeSet::new();
        let mut waves = Vec::new();

        while !remaining.is_empty() {
            let ready: Vec<String> = remaining
                .iter()
                .filter(|name| {
                    spec.services[*name]
                        .depends_on
                        .iter()
                        .all(|d| started.contains(d))
                })
                .cloned()
                .collect();

            if ready.is_empty() {
                return Err(CaskError::InvalidSpec(format!(
                    "cyclic depends_on detected among services: {remaining:?}"
                )));
            }
            for name in &ready {
                remaining.remove(name);
                started.insert(name.clone());
            }
            waves.push(ready);
        }

        Ok(waves)
    }

    /// Brings up every service in topological parallel waves with automatic service discovery env injection.
    #[allow(clippy::too_many_lines)]
    pub async fn up(
        rt: &Arc<CaskRuntime>,
        spec: &StackSpec,
        base_dir: &Path,
    ) -> Result<StackUpReport> {
        let t0 = Instant::now();
        let waves = Self::plan_waves(spec)?;

        // Build any service that specifies `build = "./dir"` (content-addressed BLAKE3 cache).
        let mut built_tags: BTreeMap<String, String> = BTreeMap::new();
        for (name, svc) in &spec.services {
            if let Some(ref build_rel) = svc.build {
                let ctx_dir = base_dir.join(build_rel);
                let containerfile = if ctx_dir.join("Containerfile").is_file() {
                    ctx_dir.join("Containerfile")
                } else {
                    ctx_dir.join("Dockerfile")
                };
                let tag = svc
                    .image
                    .clone()
                    .unwrap_or_else(|| format!("cask-stack/{}-{name}:latest", spec.name));
                let report = ImageBuilder::build(
                    rt,
                    BuildOptions {
                        context_dir: ctx_dir,
                        containerfile,
                        tag: tag.clone(),
                        build_args: BTreeMap::new(),
                        no_cache: false,
                        secrets: BTreeMap::new(),
                        max_image_bytes: None,
                    },
                )
                .await?;
                built_tags.insert(name.clone(), report.image.reference);
            }
        }

        let mut all_box_ids = Vec::new();
        let mut service_ips: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();

        for wave in &waves {
            let mut handles = Vec::new();
            for svc_name in wave {
                let svc = spec.services[svc_name].clone();
                let replicas = svc.replicas.max(1);
                let resolved_image = built_tags
                    .get(svc_name)
                    .cloned()
                    .or_else(|| svc.image.clone());
                let discovery_snapshot = service_ips.clone();
                let stack_name = spec.name.clone();

                for replica in 0..replicas {
                    let rt_c = Arc::clone(rt);
                    let svc_c = svc.clone();
                    let sname = svc_name.clone();
                    let img_opt = resolved_image.clone();
                    let disc = discovery_snapshot.clone();
                    let st_name = stack_name.clone();

                    handles.push(tokio::spawn(async move {
                        let box_id_str = if replicas == 1 {
                            format!("{st_name}-{sname}")
                        } else {
                            format!("{st_name}-{sname}-{}", replica + 1)
                        };
                        let box_id = BoxId::new(box_id_str)?;
                        let profile = parse_profile(svc_c.profile.as_deref());
                        let backend = parse_backend(svc_c.backend.as_deref());

                        let mut builder = BoxSpec::builder(profile).id(box_id).backend(backend);
                        if let Some(ref img_ref) = img_opt {
                            if let Some(cached) = rt_c.oci().find_cached(img_ref) {
                                builder = builder.image(ImageSource::RootfsDir {
                                    path: cached.rootfs_path,
                                });
                            } else {
                                builder = builder.image(ImageSource::OciRegistry {
                                    reference: img_ref.clone(),
                                });
                            }
                        }
                        if !svc_c.command.is_empty() {
                            builder = builder.command(svc_c.command.clone());
                        }
                        if svc_c.memory_mb.is_some() || svc_c.vcpus.is_some() {
                            builder = builder.resources(|r| {
                                if let Some(m) = svc_c.memory_mb {
                                    r.memory_mb = m;
                                    r.max_memory_mb = r.max_memory_mb.max(m);
                                }
                                if let Some(v) = svc_c.vcpus {
                                    r.vcpus = v;
                                }
                            });
                        }
                        builder = builder.env("CASK_STACK", &st_name);
                        builder = builder.env("CASK_SERVICE", &sname);
                        for (dep_name, ips) in &disc {
                            if let Some(first_ip) = ips.first() {
                                let key = format!(
                                    "CASK_SERVICE_{}_IP",
                                    dep_name.to_ascii_uppercase().replace('-', "_")
                                );
                                builder = builder.env(key, first_ip.to_string());
                            }
                        }
                        for (k, v) in &svc_c.env {
                            builder = builder.env(k, v);
                        }
                        let mut box_spec = builder.build()?;
                        if let Some(egress) = svc_c.public_egress {
                            box_spec.network.public_egress = egress;
                        }
                        if box_spec.backend == BackendKind::LinuxNamespace {
                            box_spec.modules.vsock_control = false;
                        }

                        let status = rt_c.create_and_start(box_spec).await?;

                        // Optional readiness healthcheck before dependent waves proceed.
                        if let Some(ref hc) = svc_c.healthcheck_cmd {
                            let deadline = Instant::now() + Duration::from_secs(10);
                            let mut healthy = false;
                            while Instant::now() < deadline {
                                if let Ok(res) =
                                    rt_c.exec(&status.id, ExecRequest::new(hc.clone())).await
                                {
                                    if res.exit_code == 0 {
                                        healthy = true;
                                        break;
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                            if !healthy {
                                return Err(CaskError::Process(format!(
                                    "service '{sname}' ({}) failed healthcheck {:?}",
                                    status.id, hc
                                )));
                            }
                        }

                        Ok::<(String, BoxId, Option<Ipv4Addr>), CaskError>((
                            sname,
                            status.id,
                            status.ip_address,
                        ))
                    }));
                }
            }

            for h in handles {
                let (sname, bid, ip_opt) =
                    h.await.map_err(|e| CaskError::Process(e.to_string()))??;
                all_box_ids.push(bid);
                if let Some(ip) = ip_opt {
                    service_ips.entry(sname).or_default().push(ip);
                }
            }
        }

        // Persist stack state file for `cask down`.
        let stacks_dir = rt.data_dir().join("stacks");
        fs::create_dir_all(&stacks_dir)?;
        let report = StackUpReport {
            stack_name: spec.name.clone(),
            waves,
            box_ids: all_box_ids,
            service_ips,
            duration_us: t0.elapsed().as_micros() as u64,
        };
        let state_path = stacks_dir.join(format!("{}.json", spec.name));
        fs::write(&state_path, serde_json::to_vec_pretty(&report)?)?;

        Ok(report)
    }

    /// Tears down all Boxes belonging to a named stack in reverse startup order.
    pub async fn down(rt: &Arc<CaskRuntime>, stack_name: &str) -> Result<usize> {
        let state_path = rt
            .data_dir()
            .join("stacks")
            .join(format!("{stack_name}.json"));
        let raw = fs::read_to_string(&state_path).map_err(|_| {
            CaskError::InvalidSpec(format!("stack '{stack_name}' not found in runtime state"))
        })?;
        let report: StackUpReport = serde_json::from_str(&raw)?;
        let mut destroyed = 0usize;
        for id in report.box_ids.iter().rev() {
            if rt.destroy(id).await.is_ok() {
                destroyed += 1;
            }
        }
        let _ = fs::remove_file(&state_path);
        Ok(destroyed)
    }
}

fn parse_profile(raw: Option<&str>) -> Profile {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("database" | "db") => Profile::Database,
        Some("full-vm" | "full_vm" | "vm") => Profile::FullVm,
        Some("builder" | "build") => Profile::Builder,
        _ => Profile::Web,
    }
}

fn parse_backend(raw: Option<&str>) -> BackendKind {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("linux-namespace" | "linux_namespace" | "ns") => BackendKind::LinuxNamespace,
        Some("native-sandbox" | "native_sandbox" | "native") => BackendKind::NativeSandbox,
        Some("cloud-hypervisor" | "cloud_hypervisor") => BackendKind::CloudHypervisor,
        Some("firecracker") => BackendKind::Firecracker,
        Some("qemu-kvm" | "qemu_kvm" | "qemu") => BackendKind::QemuKvm,
        _ => {
            if cfg!(target_os = "linux") {
                BackendKind::LinuxNamespace
            } else {
                BackendKind::NativeSandbox
            }
        }
    }
}

/// Zero-dependency parser for Cask's clean `cask.toml` stack manifest format.
#[allow(clippy::too_many_lines)]
fn parse_cask_toml(source: &str) -> Result<StackSpec> {
    #[derive(Clone, Debug)]
    enum Section {
        Root,
        Stack,
        Service(String),
        ServiceEnv(String),
    }

    let mut stack_name = "default".to_owned();
    let mut ingress_addr = None;
    let mut services: BTreeMap<String, ServiceSpec> = BTreeMap::new();

    let mut section = Section::Root;
    for (line_no, raw_line) in source.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line[1..line.len() - 1].trim();
            if hdr == "stack" {
                section = Section::Stack;
            } else if let Some(rest) = hdr.strip_prefix("services.") {
                if let Some(svc) = rest.strip_suffix(".env") {
                    let sname = svc.trim().to_owned();
                    services.entry(sname.clone()).or_default();
                    section = Section::ServiceEnv(sname);
                } else {
                    let sname = rest.trim().to_owned();
                    services.entry(sname.clone()).or_default();
                    section = Section::Service(sname);
                }
            } else {
                return Err(CaskError::InvalidSpec(format!(
                    "cask.toml line {}: unsupported section [{hdr}]",
                    line_no + 1
                )));
            }
            continue;
        }

        let Some((k_raw, v_raw)) = line.split_once('=') else {
            return Err(CaskError::InvalidSpec(format!(
                "cask.toml line {}: expected key = value",
                line_no + 1
            )));
        };
        let key = k_raw.trim();
        let val = v_raw.trim();

        match &section {
            Section::Root | Section::Stack => match key {
                "name" => stack_name = parse_toml_string(val),
                "ingress_addr" => ingress_addr = Some(parse_toml_string(val)),
                _ => {}
            },
            Section::ServiceEnv(sname) => {
                if let Some(svc) = services.get_mut(sname) {
                    svc.env.insert(key.to_owned(), parse_toml_string(val));
                }
            }
            Section::Service(sname) => {
                if let Some(svc) = services.get_mut(sname) {
                    match key {
                        "image" => svc.image = Some(parse_toml_string(val)),
                        "build" => svc.build = Some(parse_toml_string(val)),
                        "profile" => svc.profile = Some(parse_toml_string(val)),
                        "backend" => svc.backend = Some(parse_toml_string(val)),
                        "command" => svc.command = parse_toml_string_array(val)?,
                        "depends_on" => svc.depends_on = parse_toml_string_array(val)?,
                        "healthcheck_cmd" => {
                            svc.healthcheck_cmd = Some(parse_toml_string_array(val)?);
                        }
                        "replicas" => {
                            svc.replicas = val.parse::<usize>().map_err(|_| {
                                CaskError::InvalidSpec(format!("invalid replicas: {val}"))
                            })?;
                        }
                        "domain" => svc.domain = Some(parse_toml_string(val)),
                        "path_prefix" => svc.path_prefix = Some(parse_toml_string(val)),
                        "port" => {
                            svc.port = Some(val.parse::<u16>().map_err(|_| {
                                CaskError::InvalidSpec(format!("invalid port: {val}"))
                            })?);
                        }
                        "memory_mb" => {
                            svc.memory_mb = Some(val.parse::<u64>().map_err(|_| {
                                CaskError::InvalidSpec(format!("invalid memory_mb: {val}"))
                            })?);
                        }
                        "vcpus" => {
                            svc.vcpus = Some(val.parse::<u16>().map_err(|_| {
                                CaskError::InvalidSpec(format!("invalid vcpus: {val}"))
                            })?);
                        }
                        "public_egress" => {
                            svc.public_egress = Some(val == "true");
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if services.is_empty() {
        return Err(CaskError::InvalidSpec(
            "cask.toml defines no [services.<name>] entries".to_owned(),
        ));
    }

    Ok(StackSpec {
        name: stack_name,
        ingress_addr,
        services,
    })
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote_ch = '"';
    for (i, ch) in line.char_indices() {
        if in_quotes {
            if ch == quote_ch {
                in_quotes = false;
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_ch = ch;
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_string(val: &str) -> String {
    let t = val.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        t[1..t.len().saturating_sub(1)].to_owned()
    } else {
        t.to_owned()
    }
}

fn parse_toml_string_array(val: &str) -> Result<Vec<String>> {
    // Valid JSON string arrays are also valid TOML string arrays.
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(val) {
        return Ok(arr);
    }
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| CaskError::InvalidSpec(format!("invalid TOML array: {val}")))?;
    Ok(inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_toml_string)
        .collect())
}
