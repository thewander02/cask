use crate::error::{CaskError, Result};
use crate::runtime::CaskRuntime;
use crate::spec::{BackendKind, BoxSpec, ImageSource, Profile, VolumeMount};
use crate::storage::cow::clone_path;
use crate::storage::oci::ResolvedOciImage;
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

/// BuildKit-compatible `RUN --mount=...` directive.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum RunMount {
    /// Persistent build cache mounted read-write across builds (`type=cache,target=...[,id=...]`).
    Cache { id: String, target: String },
    /// Ephemeral read-only secret mounted during `RUN` only and never baked into the layer (`type=secret,id=...[,target=...]`).
    Secret { id: String, target: String },
}

/// Parsed instruction from a `Containerfile` / `Dockerfile`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BuildInstruction {
    From {
        image: String,
        alias: Option<String>,
    },
    Arg {
        key: String,
        default: Option<String>,
    },
    Env {
        key: String,
        value: String,
    },
    Workdir {
        path: String,
    },
    Copy {
        from_stage: Option<String>,
        chown: Option<(u32, u32)>,
        src: String,
        dst: String,
    },
    Run {
        mounts: Vec<RunMount>,
        cmd: Vec<String>,
    },
    User {
        uid: Option<u32>,
        gid: Option<u32>,
        raw: String,
    },
    Expose {
        port: u16,
    },
    Entrypoint {
        cmd: Vec<String>,
    },
    Cmd {
        cmd: Vec<String>,
    },
    Label {
        key: String,
        value: String,
    },
}

/// Options for building an OCI image natively with Cask (zero Docker / BuildKit).
#[derive(Clone, Debug)]
pub struct BuildOptions {
    pub context_dir: PathBuf,
    pub containerfile: PathBuf,
    pub tag: String,
    pub build_args: BTreeMap<String, String>,
    pub no_cache: bool,
    /// Inline secrets available to `RUN --mount=type=secret,id=<key>` (never baked into image layers).
    pub secrets: BTreeMap<String, Vec<u8>>,
    /// Optional maximum uncompressed rootfs size budget in bytes (fails build if exceeded).
    pub max_image_bytes: Option<u64>,
}

/// Summary returned by `ImageBuilder::prune_build_cache`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachePruneReport {
    pub entries_removed: usize,
    pub bytes_reclaimed: u64,
    pub remaining_bytes: u64,
}

/// Per-step build telemetry entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildStepSummary {
    pub index: usize,
    pub instruction: String,
    pub cached: bool,
    pub duration_us: u64,
}

/// Result returned by `ImageBuilder::build`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildReport {
    pub image: ResolvedOciImage,
    pub total_steps: usize,
    pub cached_steps: usize,
    pub executed_steps: usize,
    pub duration_us: u64,
    pub steps: Vec<BuildStepSummary>,
}

/// Native, zero-Docker OCI image builder with BLAKE3 content-addressed layer caching
/// and isolated `LinuxNamespace` `pivot_root` + cgroups v2 + seccomp-BPF `RUN` execution.
#[derive(Debug)]
pub struct ImageBuilder;

impl ImageBuilder {
    /// Parses a `Containerfile` / `Dockerfile` string (supporting `\` line continuations and comments).
    pub fn parse_containerfile(source: &str) -> Result<Vec<BuildInstruction>> {
        let mut logical_lines = Vec::new();
        let mut current = String::new();

        for raw in source.lines() {
            let trimmed = raw.trim();
            if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
                continue;
            }
            if let Some(prefix) = trimmed.strip_suffix('\\') {
                current.push_str(prefix.trim_end());
                current.push(' ');
            } else {
                current.push_str(trimmed);
                logical_lines.push(std::mem::take(&mut current));
            }
        }
        if !current.trim().is_empty() {
            logical_lines.push(current);
        }

        let mut instructions = Vec::new();
        for line in logical_lines {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (op, rest) = line.split_once(char::is_whitespace).ok_or_else(|| {
                CaskError::InvalidSpec(format!("malformed Containerfile line: {line}"))
            })?;
            let rest = rest.trim();
            match op.to_ascii_uppercase().as_str() {
                "FROM" => {
                    let tokens: Vec<&str> = rest.split_whitespace().collect();
                    let image = (*tokens.first().ok_or_else(|| {
                        CaskError::InvalidSpec("FROM requires an image".to_owned())
                    })?)
                    .to_owned();
                    let alias = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("as") {
                        Some(tokens[2].to_owned())
                    } else {
                        None
                    };
                    instructions.push(BuildInstruction::From { image, alias });
                }
                "ARG" => {
                    if let Some((k, v)) = rest.split_once('=') {
                        instructions.push(BuildInstruction::Arg {
                            key: k.trim().to_owned(),
                            default: Some(unquote(v.trim())),
                        });
                    } else {
                        instructions.push(BuildInstruction::Arg {
                            key: rest.to_owned(),
                            default: None,
                        });
                    }
                }
                "ENV" => {
                    if let Some((k, v)) = rest.split_once('=') {
                        instructions.push(BuildInstruction::Env {
                            key: k.trim().to_owned(),
                            value: unquote(v.trim()),
                        });
                    } else if let Some((k, v)) = rest.split_once(char::is_whitespace) {
                        instructions.push(BuildInstruction::Env {
                            key: k.trim().to_owned(),
                            value: unquote(v.trim()),
                        });
                    } else {
                        return Err(CaskError::InvalidSpec(format!("invalid ENV: {rest}")));
                    }
                }
                "WORKDIR" => instructions.push(BuildInstruction::Workdir {
                    path: unquote(rest),
                }),
                "COPY" | "ADD" => {
                    let mut from_stage = None;
                    let mut chown = None;
                    let mut parts = Vec::new();
                    for tok in rest.split_whitespace() {
                        if let Some(st) = tok.strip_prefix("--from=") {
                            from_stage = Some(st.to_owned());
                        } else if let Some(ch) = tok.strip_prefix("--chown=") {
                            chown = parse_chown(ch);
                        } else if !tok.starts_with("--") {
                            parts.push(tok);
                        }
                    }
                    if parts.len() < 2 {
                        return Err(CaskError::InvalidSpec(format!(
                            "{op} requires <src> <dst>: {rest}"
                        )));
                    }
                    instructions.push(BuildInstruction::Copy {
                        from_stage,
                        chown,
                        src: parts[0].to_owned(),
                        dst: parts[1].to_owned(),
                    });
                }
                "RUN" => {
                    let (mounts, cmd_rest) = parse_run_mounts(rest)?;
                    let cmd = parse_cmd_form(cmd_rest, true);
                    instructions.push(BuildInstruction::Run { mounts, cmd });
                }
                "USER" => {
                    let (uid, gid) = parse_user_spec(rest);
                    instructions.push(BuildInstruction::User {
                        uid,
                        gid,
                        raw: rest.to_owned(),
                    });
                }
                "EXPOSE" => {
                    let port_str = rest.split('/').next().unwrap_or(rest).trim();
                    let port = port_str.parse::<u16>().map_err(|_| {
                        CaskError::InvalidSpec(format!("invalid EXPOSE port: {rest}"))
                    })?;
                    instructions.push(BuildInstruction::Expose { port });
                }
                "ENTRYPOINT" => instructions.push(BuildInstruction::Entrypoint {
                    cmd: parse_cmd_form(rest, false),
                }),
                "CMD" => instructions.push(BuildInstruction::Cmd {
                    cmd: parse_cmd_form(rest, false),
                }),
                "LABEL" => {
                    if let Some((k, v)) = rest.split_once('=') {
                        instructions.push(BuildInstruction::Label {
                            key: k.trim().to_owned(),
                            value: unquote(v.trim()),
                        });
                    }
                }
                "VOLUME" | "STOPSIGNAL" | "HEALTHCHECK" | "SHELL" => {
                    // Accepted for Dockerfile compatibility.
                }
                other => {
                    return Err(CaskError::InvalidSpec(format!(
                        "unsupported Containerfile instruction: {other}"
                    )));
                }
            }
        }
        Ok(instructions)
    }

    /// Executes a `Containerfile` build with BLAKE3 content-addressed layer caching and commits
    /// the resulting OCI image directly into `rt.oci()`.
    #[allow(clippy::too_many_lines)]
    pub async fn build(rt: &CaskRuntime, opts: BuildOptions) -> Result<BuildReport> {
        let total_t0 = Instant::now();
        let source = fs::read_to_string(&opts.containerfile)?;
        let instructions = Self::parse_containerfile(&source)?;
        if instructions.is_empty() {
            return Err(CaskError::InvalidSpec(
                "Containerfile contains no instructions".to_owned(),
            ));
        }

        let cache_root = rt.oci().root().join("build-cache");
        let run_caches_root = rt.oci().root().join("build-caches");
        fs::create_dir_all(&cache_root)?;
        fs::create_dir_all(&run_caches_root)?;
        let dockerignore = DockerIgnore::load(&opts.context_dir);

        let mut args_map = opts.build_args.clone();
        let mut env_map: BTreeMap<String, String> = BTreeMap::new();
        let mut workdir: Option<String> = None;
        let mut entrypoint: Vec<String> = Vec::new();
        let mut cmd: Vec<String> = Vec::new();
        let mut current_rootfs: Option<PathBuf> = None;
        let mut current_hash = String::from("scratch");
        let mut stages: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut current_stage_alias: Option<String> = None;
        let mut stage_index = 0usize;
        let mut layer_count = 0usize;
        let mut cached_steps = 0usize;
        let mut executed_steps = 0usize;
        let mut step_summaries = Vec::new();

        for (idx, inst) in instructions.iter().enumerate() {
            let step_t0 = Instant::now();
            match inst {
                BuildInstruction::From { image, alias } => {
                    if let Some(ref prev_root) = current_rootfs {
                        stages.insert(stage_index.to_string(), prev_root.clone());
                        if let Some(ref prev_alias) = current_stage_alias {
                            stages.insert(prev_alias.clone(), prev_root.clone());
                        }
                        stage_index += 1;
                    }
                    current_stage_alias.clone_from(alias);
                    env_map.clear();
                    workdir = None;
                    entrypoint.clear();
                    cmd.clear();

                    let resolved_name = expand_vars(image, &args_map, &env_map);
                    if resolved_name.eq_ignore_ascii_case("scratch") {
                        let scratch_dir = cache_root.join("scratch-empty");
                        fs::create_dir_all(&scratch_dir)?;
                        current_rootfs = Some(scratch_dir);
                        "scratch".clone_into(&mut current_hash);
                        cached_steps += 1;
                        step_summaries.push(BuildStepSummary {
                            index: idx + 1,
                            instruction: match alias {
                                Some(a) => format!("FROM scratch AS {a}"),
                                None => "FROM scratch".to_owned(),
                            },
                            cached: true,
                            duration_us: step_t0.elapsed().as_micros() as u64,
                        });
                    } else {
                        let base = match rt.oci().find_cached(&resolved_name) {
                            Some(hit) => {
                                cached_steps += 1;
                                (hit, true)
                            }
                            None => {
                                #[cfg(feature = "registry")]
                                {
                                    executed_steps += 1;
                                    (rt.pull_image(&resolved_name).await?.image, false)
                                }
                                #[cfg(not(feature = "registry"))]
                                {
                                    return Err(CaskError::Oci(format!(
                                        "base image '{resolved_name}' not cached and registry feature disabled"
                                    )));
                                }
                            }
                        };
                        let (img, was_cached) = base;
                        current_rootfs = Some(img.rootfs_path);
                        current_hash = img.digest;
                        env_map.extend(img.env);
                        if workdir.is_none() {
                            workdir = img.working_dir;
                        }
                        if entrypoint.is_empty() {
                            entrypoint = img.entrypoint;
                        }
                        if cmd.is_empty() {
                            cmd = img.cmd;
                        }
                        layer_count = img.layer_count.max(1);
                        step_summaries.push(BuildStepSummary {
                            index: idx + 1,
                            instruction: match alias {
                                Some(a) => format!("FROM {resolved_name} AS {a}"),
                                None => format!("FROM {resolved_name}"),
                            },
                            cached: was_cached,
                            duration_us: step_t0.elapsed().as_micros() as u64,
                        });
                    }
                }
                BuildInstruction::Arg { key, default } => {
                    if !args_map.contains_key(key) {
                        if let Some(def) = default {
                            args_map.insert(key.clone(), expand_vars(def, &args_map, &env_map));
                        }
                    }
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("ARG {key}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Env { key, value } => {
                    let v = expand_vars(value, &args_map, &env_map);
                    env_map.insert(key.clone(), v.clone());
                    current_hash = hash_step(&current_hash, &format!("ENV:{key}={v}"), None);
                    cached_steps += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("ENV {key}={v}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Workdir { path } => {
                    let p = expand_vars(path, &args_map, &env_map);
                    workdir = Some(p.clone());
                    current_hash = hash_step(&current_hash, &format!("WORKDIR:{p}"), None);
                    cached_steps += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("WORKDIR {p}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Copy {
                    from_stage,
                    chown,
                    src,
                    dst,
                } => {
                    let parent_rootfs = current_rootfs.as_ref().ok_or_else(|| {
                        CaskError::InvalidSpec("COPY before FROM instruction".to_owned())
                    })?;
                    let src_rel = expand_vars(src, &args_map, &env_map);
                    let dst_rel = expand_vars(dst, &args_map, &env_map);
                    let (host_src, ignore_filter) = if let Some(ref st_name) = from_stage {
                        let stage_root = stages.get(st_name).ok_or_else(|| {
                            CaskError::InvalidSpec(format!(
                                "COPY --from={st_name} references unknown build stage"
                            ))
                        })?;
                        (stage_root.join(src_rel.trim_start_matches('/')), None)
                    } else {
                        (opts.context_dir.join(&src_rel), Some(&dockerignore))
                    };
                    if !host_src.exists() {
                        return Err(CaskError::InvalidSpec(format!(
                            "COPY source not found: {}",
                            host_src.display()
                        )));
                    }
                    let src_digest =
                        hash_path_blake3_filtered(&host_src, &opts.context_dir, ignore_filter)?;
                    let copy_tag = match (from_stage, chown) {
                        (Some(st), Some((u, g))) => {
                            format!("COPY --from={st} --chown={u}:{g} {src_rel} {dst_rel}")
                        }
                        (Some(st), None) => format!("COPY --from={st} {src_rel} {dst_rel}"),
                        (None, Some((u, g))) => {
                            format!("COPY --chown={u}:{g} {src_rel} {dst_rel}")
                        }
                        (None, None) => format!("COPY {src_rel} {dst_rel}"),
                    };
                    let next_hash = hash_step(&current_hash, &copy_tag, Some(&src_digest));
                    let cached_dir = cache_root.join(&next_hash).join("rootfs");

                    let was_cached = if !opts.no_cache && cached_dir.is_dir() {
                        cached_steps += 1;
                        true
                    } else {
                        executed_steps += 1;
                        if cached_dir.exists() {
                            let _ = fs::remove_dir_all(&cached_dir);
                        }
                        let _ = clone_path(parent_rootfs, &cached_dir)?;
                        let target_in_rootfs =
                            resolve_container_dst(&cached_dir, workdir.as_deref(), &dst_rel);
                        copy_into_rootfs_filtered(
                            &host_src,
                            &target_in_rootfs,
                            &opts.context_dir,
                            ignore_filter,
                        )?;
                        if let Some((uid, gid)) = chown {
                            apply_chown_recursive(&target_in_rootfs, *uid, *gid);
                        }
                        false
                    };
                    current_rootfs = Some(cached_dir);
                    current_hash = next_hash;
                    layer_count += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: copy_tag,
                        cached: was_cached,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Run {
                    mounts,
                    cmd: run_cmd,
                } => {
                    let parent_rootfs = current_rootfs.as_ref().ok_or_else(|| {
                        CaskError::InvalidSpec("RUN before FROM instruction".to_owned())
                    })?;
                    let expanded: Vec<String> = run_cmd
                        .iter()
                        .map(|a| expand_vars(a, &args_map, &env_map))
                        .collect();
                    // Note: secret payloads are NEVER included in the cache key or committed layer!
                    let mount_sig: Vec<String> = mounts
                        .iter()
                        .map(|m| match m {
                            RunMount::Cache { id, target } => format!("cache:{id}:{target}"),
                            RunMount::Secret { id, target } => format!("secret:{id}:{target}"),
                        })
                        .collect();
                    let next_hash = hash_step(
                        &current_hash,
                        &format!(
                            "RUN:{expanded:?}:MOUNTS={mount_sig:?}:WD={workdir:?}:ENV={env_map:?}"
                        ),
                        None,
                    );
                    let cached_dir = cache_root.join(&next_hash).join("rootfs");

                    let was_cached = if !opts.no_cache && cached_dir.is_dir() {
                        cached_steps += 1;
                        true
                    } else {
                        executed_steps += 1;
                        if cached_dir.exists() {
                            let _ = fs::remove_dir_all(&cached_dir);
                        }
                        let _ = clone_path(parent_rootfs, &cached_dir)?;
                        if let Some(ref wd) = workdir {
                            let wd_path = cached_dir.join(wd.trim_start_matches('/'));
                            let _ = fs::create_dir_all(&wd_path);
                        }
                        // Prepare BuildKit-compatible `--mount=type=cache` and `--mount=type=secret` bind mounts.
                        let mut run_volumes: Vec<VolumeMount> = Vec::new();
                        let mut ephemeral_secret_files: Vec<PathBuf> = Vec::new();
                        let secret_tmp_dir = cache_root.join(format!("secrets-{next_hash}"));
                        for m in mounts {
                            match m {
                                RunMount::Cache { id, target } => {
                                    let safe_id: String = id
                                        .chars()
                                        .map(|c| {
                                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                                c
                                            } else {
                                                '_'
                                            }
                                        })
                                        .collect();
                                    let mount_cache_dir = run_caches_root.join(&safe_id);
                                    fs::create_dir_all(&mount_cache_dir)?;
                                    run_volumes.push(VolumeMount {
                                        name: format!("cache-{safe_id}"),
                                        host_path: mount_cache_dir,
                                        guest_path: PathBuf::from(target),
                                        read_only: false,
                                        direct_block: false,
                                        size_mb: None,
                                    });
                                }
                                RunMount::Secret { id, target } => {
                                    let secret_bytes = opts.secrets.get(id).ok_or_else(|| {
                                        CaskError::InvalidSpec(format!(
                                            "RUN --mount=type=secret,id={id} requires secret '{id}' in BuildOptions.secrets"
                                        ))
                                    })?;
                                    fs::create_dir_all(&secret_tmp_dir)?;
                                    let host_secret = secret_tmp_dir
                                        .join(format!("sec-{}", ephemeral_secret_files.len()));
                                    fs::write(&host_secret, secret_bytes)?;
                                    #[cfg(unix)]
                                    {
                                        use std::os::unix::fs::PermissionsExt;
                                        let _ = fs::set_permissions(
                                            &host_secret,
                                            fs::Permissions::from_mode(0o400),
                                        );
                                    }
                                    ephemeral_secret_files.push(host_secret.clone());
                                    run_volumes.push(VolumeMount {
                                        name: format!("secret-{id}"),
                                        host_path: host_secret,
                                        guest_path: PathBuf::from(target),
                                        read_only: true,
                                        direct_block: false,
                                        size_mb: None,
                                    });
                                }
                            }
                        }

                        // Execute RUN inside Cask's hardened LinuxNamespace (`pivot_root` directly
                        // onto the writable cloned layer, with cgroups v2 + seccomp-BPF).
                        let mut builder = BoxSpec::builder(Profile::Builder)
                            .backend(if cfg!(target_os = "linux") {
                                BackendKind::LinuxNamespace
                            } else {
                                BackendKind::NativeSandbox
                            })
                            .modules(|m| {
                                m.cow_rootfs = false;
                                m.vsock_control = false;
                            })
                            .image(ImageSource::RootfsDir {
                                path: cached_dir.clone(),
                            })
                            .command(expanded.clone());
                        for (k, v) in &env_map {
                            builder = builder.env(k, v);
                        }
                        let mut run_spec = builder.build()?;
                        if let Some(ref wd) = workdir {
                            run_spec.workdir = Some(PathBuf::from(wd));
                        }
                        // Run directly against the writable `cached_dir` rootfs via `exec_isolated_with_mounts`
                        // so filesystem mutations made by `RUN` persist cleanly in the committed layer while
                        // cache & secret bind mounts stay strictly outside the committed layer!
                        #[cfg(target_os = "linux")]
                        let exec_res = {
                            let run_req = crate::spec::ExecRequest {
                                command: expanded.clone(),
                                env: env_map.clone(),
                                workdir: workdir.as_ref().map(PathBuf::from),
                                timeout: Some(std::time::Duration::from_secs(300)),
                            };
                            crate::backend::linux_ns::LinuxNamespaceBackend::exec_isolated_with_mounts(
                                &run_spec.id,
                                None,
                                &cached_dir,
                                &cached_dir,
                                &env_map,
                                workdir.as_deref().map(Path::new),
                                &run_spec.resources,
                                false,
                                &run_volumes,
                                run_req,
                            )
                            .await
                        };
                        #[cfg(not(target_os = "linux"))]
                        let exec_res = {
                            let id = run_spec.id.clone();
                            let _ = rt.create_and_start(run_spec).await?;
                            let r = rt
                                .exec(&id, crate::spec::ExecRequest::new(expanded.clone()))
                                .await;
                            let _ = rt.destroy(&id).await;
                            r
                        };

                        // Always wipe ephemeral secret files immediately after RUN!
                        for sf in &ephemeral_secret_files {
                            let _ = fs::remove_file(sf);
                        }
                        if secret_tmp_dir.exists() {
                            let _ = fs::remove_dir_all(&secret_tmp_dir);
                        }
                        // Remove empty mountpoint stubs created for secrets so no secret path leaks.
                        for m in mounts {
                            if let RunMount::Secret { target, .. } = m {
                                let stub = cached_dir.join(target.trim_start_matches('/'));
                                let _ = fs::remove_file(&stub);
                            }
                        }

                        let exec_res = exec_res?;
                        if exec_res.exit_code != 0 {
                            let _ = fs::remove_dir_all(&cached_dir);
                            return Err(CaskError::Process(format!(
                                "RUN {:?} exited with code {}: {}",
                                expanded,
                                exec_res.exit_code,
                                String::from_utf8_lossy(&exec_res.stderr).trim()
                            )));
                        }
                        false
                    };
                    current_rootfs = Some(cached_dir);
                    current_hash = next_hash;
                    layer_count += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("RUN {}", expanded.join(" ")),
                        cached: was_cached,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::User { uid, gid, raw } => {
                    if let Some(u) = uid {
                        env_map.insert("CASK_IMAGE_UID".to_owned(), u.to_string());
                    }
                    if let Some(g) = gid {
                        env_map.insert("CASK_IMAGE_GID".to_owned(), g.to_string());
                    }
                    current_hash = hash_step(&current_hash, &format!("USER:{raw}"), None);
                    cached_steps += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("USER {raw}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Entrypoint { cmd: ep } => {
                    entrypoint.clone_from(ep);
                    current_hash = hash_step(&current_hash, &format!("ENTRYPOINT:{ep:?}"), None);
                    cached_steps += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("ENTRYPOINT {ep:?}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Cmd { cmd: c } => {
                    cmd.clone_from(c);
                    current_hash = hash_step(&current_hash, &format!("CMD:{c:?}"), None);
                    cached_steps += 1;
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("CMD {c:?}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Expose { port } => {
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("EXPOSE {port}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
                BuildInstruction::Label { key, value } => {
                    step_summaries.push(BuildStepSummary {
                        index: idx + 1,
                        instruction: format!("LABEL {key}={value}"),
                        cached: true,
                        duration_us: step_t0.elapsed().as_micros() as u64,
                    });
                }
            }
        }

        let final_rootfs = current_rootfs.ok_or_else(|| {
            CaskError::InvalidSpec("Containerfile missing FROM instruction".to_owned())
        })?;
        if let Some(limit) = opts.max_image_bytes {
            let actual = dir_size_bytes(&final_rootfs);
            if actual > limit {
                return Err(CaskError::InvalidSpec(format!(
                    "built image size {actual} bytes exceeds max_image_bytes budget {limit}"
                )));
            }
        }
        let digest = format!("blake3:{current_hash}");
        let resolved = ResolvedOciImage {
            reference: opts.tag,
            digest,
            rootfs_path: final_rootfs,
            entrypoint,
            cmd,
            env: env_map,
            working_dir: workdir,
            layer_count,
        };
        rt.oci().register_built_image(&resolved)?;

        Ok(BuildReport {
            image: resolved,
            total_steps: step_summaries.len(),
            cached_steps,
            executed_steps,
            duration_us: total_t0.elapsed().as_micros() as u64,
            steps: step_summaries,
        })
    }

    /// Evicts oldest build-cache entries in `<oci_root>/build-cache` until total size is `<= max_bytes`.
    pub fn prune_build_cache(oci_root: &Path, max_bytes: u64) -> Result<CachePruneReport> {
        let cache_root = oci_root.join("build-cache");
        if !cache_root.is_dir() {
            return Ok(CachePruneReport {
                entries_removed: 0,
                bytes_reclaimed: 0,
                remaining_bytes: 0,
            });
        }
        let mut entries: Vec<(PathBuf, SystemTime, u64)> = Vec::new();
        let mut total_bytes = 0u64;
        for entry in fs::read_dir(&cache_root)?.flatten() {
            let p = entry.path();
            if p.file_name().is_some_and(|n| n == "scratch-empty") {
                continue;
            }
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let sz = dir_size_bytes(&p);
            total_bytes = total_bytes.saturating_add(sz);
            entries.push((p, mtime, sz));
        }
        entries.sort_by_key(|(_, mtime, _)| *mtime);

        let mut removed = 0usize;
        let mut reclaimed = 0u64;
        for (p, _, sz) in entries {
            if total_bytes <= max_bytes {
                break;
            }
            let ok = if p.is_dir() {
                fs::remove_dir_all(&p).is_ok()
            } else {
                fs::remove_file(&p).is_ok()
            };
            if ok {
                removed += 1;
                reclaimed = reclaimed.saturating_add(sz);
                total_bytes = total_bytes.saturating_sub(sz);
            }
        }
        Ok(CachePruneReport {
            entries_removed: removed,
            bytes_reclaimed: reclaimed,
            remaining_bytes: total_bytes,
        })
    }
}

#[derive(Debug, Default)]
struct DockerIgnore {
    rules: Vec<(bool, String)>,
}

impl DockerIgnore {
    fn load(context_dir: &Path) -> Self {
        let path = context_dir.join(".dockerignore");
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let mut rules = Vec::new();
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some(neg) = t.strip_prefix('!') {
                rules.push((true, neg.trim().trim_start_matches('/').to_owned()));
            } else {
                rules.push((false, t.trim_start_matches('/').to_owned()));
            }
        }
        Self { rules }
    }

    fn is_ignored(&self, rel_path: &str) -> bool {
        if self.rules.is_empty() || rel_path.is_empty() {
            return false;
        }
        let norm = rel_path.trim_start_matches("./").trim_start_matches('/');
        let base = norm.rsplit('/').next().unwrap_or(norm);
        let mut ignored = false;
        for (is_negated, pat) in &self.rules {
            let pat_clean = pat.trim_end_matches('/');
            let prefix_dir_match = norm.starts_with(pat_clean)
                && norm.as_bytes().get(pat_clean.len()) == Some(&b'/');
            if prefix_dir_match
                || glob_match(pat_clean, norm)
                || glob_match(pat_clean, base)
            {
                ignored = !*is_negated;
            }
        }
        ignored
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_chown(spec: &str) -> Option<(u32, u32)> {
    let (u, g) = spec.split_once(':').unwrap_or((spec, spec));
    let uid = u.parse::<u32>().ok()?;
    let gid = g.parse::<u32>().ok().unwrap_or(uid);
    Some((uid, gid))
}

fn parse_user_spec(spec: &str) -> (Option<u32>, Option<u32>) {
    let trimmed = spec.trim();
    if let Some((u, g)) = trimmed.split_once(':') {
        (u.parse::<u32>().ok(), g.parse::<u32>().ok())
    } else {
        let u = trimmed.parse::<u32>().ok();
        (u, u)
    }
}

fn parse_run_mounts(rest: &str) -> Result<(Vec<RunMount>, &str)> {
    let mut mounts = Vec::new();
    let mut cur = rest.trim_start();
    while let Some(after_flag) = cur.strip_prefix("--mount=") {
        let end = after_flag
            .find(char::is_whitespace)
            .unwrap_or(after_flag.len());
        let spec = &after_flag[..end];
        cur = after_flag[end..].trim_start();

        let mut mount_type = None;
        let mut id = None;
        let mut target = None;
        for kv in spec.split(',') {
            if let Some((k, v)) = kv.split_once('=') {
                match k.trim() {
                    "type" => mount_type = Some(v.trim()),
                    "id" => id = Some(v.trim().to_owned()),
                    "target" | "dst" | "destination" => target = Some(v.trim().to_owned()),
                    _ => {}
                }
            }
        }
        match mount_type {
            Some("cache") => {
                let tgt = target.ok_or_else(|| {
                    CaskError::InvalidSpec(format!("RUN --mount=type=cache missing target: {spec}"))
                })?;
                let cache_id = id.unwrap_or_else(|| tgt.clone());
                mounts.push(RunMount::Cache {
                    id: cache_id,
                    target: tgt,
                });
            }
            Some("secret") => {
                let sec_id = id.ok_or_else(|| {
                    CaskError::InvalidSpec(format!("RUN --mount=type=secret missing id: {spec}"))
                })?;
                let tgt = target.unwrap_or_else(|| format!("/run/secrets/{sec_id}"));
                mounts.push(RunMount::Secret {
                    id: sec_id,
                    target: tgt,
                });
            }
            other => {
                return Err(CaskError::InvalidSpec(format!(
                    "unsupported RUN --mount type {other:?} in '{spec}'"
                )));
            }
        }
    }
    Ok((mounts, cur))
}

fn dir_size_bytes(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map_or(0, |m| m.len());
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_symlink() {
                continue;
            }
            if p.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else {
                total = total.saturating_add(e.metadata().map_or(0, |m| m.len()));
            }
        }
    }
    total
}

#[cfg(unix)]
fn apply_chown_recursive(path: &Path, uid: u32, gid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: valid NUL-terminated path passed to POSIX lchown (best-effort; EPERM ignored rootless).
        unsafe {
            let _ = libc::lchown(c.as_ptr(), uid, gid);
        }
    }
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                apply_chown_recursive(&e.path(), uid, gid);
            }
        }
    }
}

#[cfg(not(unix))]
fn apply_chown_recursive(_path: &Path, _uid: u32, _gid: u32) {}

fn parse_cmd_form(rest: &str, shell_prefix: bool) -> Vec<String> {
    if rest.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(rest) {
            return arr;
        }
    }
    if shell_prefix {
        vec!["/bin/sh".to_owned(), "-c".to_owned(), rest.to_owned()]
    } else {
        rest.split_whitespace().map(str::to_owned).collect()
    }
}

fn unquote(s: &str) -> String {
    if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
        s[1..s.len().saturating_sub(1)].to_owned()
    } else {
        s.to_owned()
    }
}

fn expand_vars(
    input: &str,
    args: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) -> String {
    let mut out = input.to_owned();
    for (k, v) in args.iter().chain(env.iter()) {
        out = out.replace(&format!("${{{k}}}"), v);
        out = out.replace(&format!("${k}"), v);
    }
    out
}

fn hash_step(parent: &str, payload: &str, extra: Option<&str>) -> String {
    let mut h = Hasher::new();
    h.update(parent.as_bytes());
    h.update(b"|");
    h.update(payload.as_bytes());
    if let Some(ex) = extra {
        h.update(b"|");
        h.update(ex.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn hash_path_blake3_filtered(
    path: &Path,
    context_root: &Path,
    ignore: Option<&DockerIgnore>,
) -> Result<String> {
    use rayon::prelude::*;
    use std::io::Read as _;

    let mut entries: Vec<(PathBuf, bool)> = Vec::new();
    collect_paths_for_hash(path, context_root, ignore, &mut entries)?;
    let hashes: Vec<(PathBuf, Option<blake3::Hash>)> = entries
        .into_par_iter()
        .map_init(
            || vec![0u8; 64 * 1024],
            |buf, (cur, is_file)| -> Result<(PathBuf, Option<blake3::Hash>)> {
                let rel = cur.strip_prefix(path).unwrap_or(&cur).to_path_buf();
                if !is_file {
                    return Ok((rel, None));
                }
                let mut f = fs::File::open(&cur)?;
                let mut fh = Hasher::new();
                loop {
                    let n = f.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    fh.update(&buf[..n]);
                }
                Ok((rel, Some(fh.finalize())))
            },
        )
        .collect::<Result<Vec<_>>>()?;

    let mut root_hasher = Hasher::new();
    for (rel, file_hash) in hashes {
        root_hasher.update(rel.to_string_lossy().as_bytes());
        if let Some(fh) = file_hash {
            root_hasher.update(fh.as_bytes());
        }
    }
    Ok(root_hasher.finalize().to_hex().to_string())
}

fn collect_paths_for_hash(
    cur: &Path,
    context_root: &Path,
    ignore: Option<&DockerIgnore>,
    out: &mut Vec<(PathBuf, bool)>,
) -> Result<()> {
    if let Some(ig) = ignore {
        if let Ok(rel_ctx) = cur.strip_prefix(context_root) {
            let rel_str = rel_ctx.to_string_lossy();
            if ig.is_ignored(&rel_str) {
                return Ok(());
            }
        }
    }
    let meta = fs::symlink_metadata(cur)?;
    if meta.is_dir() {
        out.push((cur.to_path_buf(), false));
        let mut children: Vec<PathBuf> = fs::read_dir(cur)?
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .collect();
        children.sort();
        for p in children {
            collect_paths_for_hash(&p, context_root, ignore, out)?;
        }
    } else if meta.is_file() {
        out.push((cur.to_path_buf(), true));
    } else {
        out.push((cur.to_path_buf(), false));
    }
    Ok(())
}

fn resolve_container_dst(rootfs: &Path, workdir: Option<&str>, dst: &str) -> PathBuf {
    if dst.starts_with('/') {
        rootfs.join(dst.trim_start_matches('/'))
    } else if let Some(wd) = workdir {
        let base = rootfs.join(wd.trim_start_matches('/'));
        if dst == "." || dst == "./" {
            base
        } else {
            base.join(dst)
        }
    } else {
        rootfs.join(dst.trim_start_matches("./"))
    }
}

fn copy_into_rootfs_filtered(
    src: &Path,
    dst: &Path,
    context_root: &Path,
    ignore: Option<&DockerIgnore>,
) -> Result<()> {
    if src.is_dir() {
        if ignore.is_none_or(|ig| ig.rules.is_empty()) {
            let _ = clone_path(src, dst)?;
            return Ok(());
        }
        copy_dir_filtered(src, dst, context_root, ignore.unwrap())?;
    } else {
        if let Some(ig) = ignore {
            if let Ok(rel_ctx) = src.strip_prefix(context_root) {
                if ig.is_ignored(&rel_ctx.to_string_lossy()) {
                    return Ok(());
                }
            }
        }
        let final_dst = if dst.is_dir() || dst.to_string_lossy().ends_with('/') {
            fs::create_dir_all(dst)?;
            dst.join(src.file_name().unwrap_or_default())
        } else {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            dst.to_path_buf()
        };
        let _ = clone_path(src, &final_dst)?;
    }
    Ok(())
}

fn copy_dir_filtered(
    src: &Path,
    dst: &Path,
    context_root: &Path,
    ignore: &DockerIgnore,
) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)?.flatten() {
        let p = entry.path();
        if let Ok(rel_ctx) = p.strip_prefix(context_root) {
            if ignore.is_ignored(&rel_ctx.to_string_lossy()) {
                continue;
            }
        }
        let target = dst.join(entry.file_name());
        if p.is_dir() && !p.is_symlink() {
            copy_dir_filtered(&p, &target, context_root, ignore)?;
        } else {
            let _ = clone_path(&p, &target)?;
        }
    }
    Ok(())
}
