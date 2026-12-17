mod baselines;
mod bench;

use cask::storage::{BuildOptions, ImageBuilder};
use cask::{
    BackendKind, BoxId, BoxSpec, CaskApiServer, CaskDaemon, CaskRuntime, DaemonClient, ExecRequest,
    HostCapabilities, ImageSource, Profile, PtyRunner, RuntimeConfig, StackOrchestrator,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(target_os = "linux")]
const DEFAULT_DATA_DIR: &str = "/var/tmp/cask-runtime";
#[cfg(not(target_os = "linux"))]
const DEFAULT_DATA_DIR: &str = "/tmp/cask-runtime";

#[derive(Parser, Debug)]
#[command(
    name = "cask",
    version,
    about = "Cask — modular high-performance hybrid container & microVM runtime"
)]
struct Cli {
    /// Directory used by Cask for CoW storage, snapshots, and Box state.
    #[arg(long, default_value = DEFAULT_DATA_DIR)]
    data_dir: PathBuf,

    /// Optional resident `caskd` Unix socket path for ~0.2 ms binary RPC execution.
    #[arg(long)]
    daemon: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliBackend {
    Auto,
    CloudHypervisor,
    Firecracker,
    QemuKvm,
    LinuxNamespace,
    NativeSandbox,
}

impl From<CliBackend> for BackendKind {
    fn from(value: CliBackend) -> Self {
        match value {
            CliBackend::Auto => Self::Auto,
            CliBackend::CloudHypervisor => Self::CloudHypervisor,
            CliBackend::Firecracker => Self::Firecracker,
            CliBackend::QemuKvm => Self::QemuKvm,
            CliBackend::LinuxNamespace => Self::LinuxNamespace,
            CliBackend::NativeSandbox => Self::NativeSandbox,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliProfile {
    Web,
    Database,
    FullVm,
    Builder,
}

impl From<CliProfile> for Profile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Web => Self::Web,
            CliProfile::Database => Self::Database,
            CliProfile::FullVm => Self::FullVm,
            CliProfile::Builder => Self::Builder,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Probe host virtualization, CoW storage, VMM binaries, and recommended backend.
    Doctor,

    /// Pull an OCI image directly from Docker Hub, GHCR, or any OCI registry (zero Docker daemon).
    Pull {
        /// OCI image reference (e.g. `alpine:latest`, `nginx:alpine`, `ghcr.io/org/app:v1`).
        image: String,
    },

    /// Push a locally cached or built OCI image to any OCI Registry v2 endpoint (zero Docker daemon).
    Push {
        /// Local image tag in Cask's OCI store (e.g. `myapp:latest`).
        local: String,
        /// Remote OCI image reference (e.g. `ghcr.io/org/myapp:v1`).
        remote: String,
    },

    /// List cached OCI images materialized in Cask's CoW store.
    Images,

    /// Build an OCI image natively from a Containerfile / Dockerfile with BLAKE3 layer caching (zero Docker).
    Build {
        /// Image tag to register in Cask's OCI store (e.g. `myapp:latest`).
        #[arg(short = 't', long)]
        tag: String,
        /// Path to Containerfile / Dockerfile (defaults to `<context>/Containerfile` or `Dockerfile`).
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        /// Build argument overrides (`KEY=VALUE`).
        #[arg(long = "build-arg")]
        build_args: Vec<String>,
        /// Disable BLAKE3 build cache.
        #[arg(long)]
        no_cache: bool,
        /// Build context directory.
        #[arg(default_value = ".")]
        context: PathBuf,
    },

    /// Bring up a declarative multi-service stack from `cask.toml` (parallel DAG + service discovery).
    Up {
        /// Path to `cask.toml` or `cask.json` stack manifest.
        #[arg(short = 'f', long, default_value = "cask.toml")]
        file: PathBuf,
    },

    /// Tear down a running stack by name in reverse dependency order.
    Down {
        /// Stack name defined in `cask.toml`.
        stack: String,
    },

    /// Show live kernel cgroups v2 memory, CPU, and PID resource metrics for all Boxes.
    Stats,

    /// Display buffered binary log entries for a Box.
    Logs {
        id: String,
        #[arg(short = 'n', long, default_value_t = 100)]
        tail: usize,
    },

    /// Pack a cached OCI image into a bootable microVM ext4 disk image with static musl `/sbin/cask-init`.
    PackRootfs {
        /// Cached OCI image reference (e.g. `alpine:latest`, `postgres:17-alpine`).
        image: String,
        /// Destination ext4 raw disk image path.
        output: PathBuf,
        /// Disk image size in MiB.
        #[arg(long, default_value_t = 128)]
        size_mb: u64,
    },

    /// Create and start a persistent background Box managed by `cask-init`.
    Create {
        #[arg(long, value_enum, default_value = "web")]
        profile: CliProfile,
        #[arg(long, value_enum, default_value = "auto")]
        backend: CliBackend,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },

    /// List active and stopped Boxes.
    Ps,

    /// Print full JSON status for a Box.
    Inspect { id: String },

    /// Execute a command inside a running Box over Cask's binary wire protocol.
    Exec {
        id: String,
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },

    /// Open an interactive PTY terminal shell inside a running Box (via live `setns(2)`).
    Shell {
        id: String,
        #[arg(default_values_t = vec!["/bin/sh".to_owned()])]
        cmd: Vec<String>,
    },

    /// Export a cached or built OCI image to a portable `.tar.gz` bundle.
    Export { image: String, output: PathBuf },

    /// Import a portable `.tar.gz` image bundle into Cask's local OCI store.
    Import {
        archive: PathBuf,
        #[arg(short = 't', long)]
        tag: Option<String>,
    },

    /// List all stored `.casksnap` memory & rootfs checkpoints.
    Snapshots,

    /// Launch Cask's embedded REST API and live dark-mode Web Control Plane Dashboard.
    Ui {
        #[arg(long, default_value = "127.0.0.1:4380")]
        listen: String,
    },

    /// Live-inject environment secrets into a running Box without restarting it (`KEY=VALUE`).
    Secret {
        id: String,
        #[arg(required = true)]
        pairs: Vec<String>,
    },

    /// O(1) Copy-on-Write branch of an existing Box (and its direct block database volumes).
    Branch { source_id: String, new_id: String },

    /// Stop a running Box while preserving its rootfs and volumes.
    Stop { id: String },

    /// Stop and destroy a Box, releasing its IP and CoW rootfs.
    Rm { id: String },

    /// Run a one-shot command inside an ephemeral Cask Box and clean up automatically.
    Run {
        #[arg(long, value_enum, default_value = "web")]
        profile: CliProfile,
        #[arg(long, value_enum, default_value = "auto")]
        backend: CliBackend,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },

    /// Run the resident `caskd` binary RPC daemon with a hot in-memory WarmPool.
    Daemon {
        #[arg(long, default_value = "/tmp/caskd.sock")]
        socket: PathBuf,
        #[arg(long, default_value_t = 16)]
        prewarm: usize,
        /// Optional HTTP REST API & Web Dashboard bind address (e.g. `127.0.0.1:4380`).
        #[arg(long)]
        http: Option<String>,
    },

    /// Run the full Cask benchmark & verification suite (including live Docker comparison).
    Bench {
        /// Skip live Docker comparison benchmarks.
        #[arg(long)]
        skip_docker: bool,
        /// Emit machine-readable JSON benchmark report.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let mut cli = Cli::parse();
    if cli.daemon.is_none() {
        cli.daemon = std::env::var_os("CASK_DAEMON").map(PathBuf::from);
    }
    if let Err(err) = Box::pin(dispatch(cli)).await {
        eprintln!("cask error: {err}");
        std::process::exit(1);
    }
}

fn open_cli_runtime(data_dir: &PathBuf) -> cask::Result<CaskRuntime> {
    let mut cfg = RuntimeConfig::new(data_dir);
    cfg.sync_persist = true;
    CaskRuntime::open(cfg)
}

async fn dispatch(cli: Cli) -> cask::Result<()> {
    match cli.command {
        Commands::Doctor => {
            let caps = HostCapabilities::probe(&cli.data_dir);
            println!("{}", serde_json::to_string_pretty(&caps)?);
            Ok(())
        }
        Commands::Pull { image } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let report = rt.pull_image(&image).await?;
            println!(
                "Pulled {} ({}) | {} layers | {:.2} MiB | {} ms\nRootfs: {}",
                report.image.reference,
                report.platform,
                report.layers_downloaded,
                (report.bytes_downloaded as f64) / (1024.0 * 1024.0),
                report.duration_ms,
                report.image.rootfs_path.display()
            );
            Ok(())
        }
        Commands::Images => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let images = rt.oci().list_images()?;
            if images.is_empty() {
                println!("No cached OCI images. Run `cask pull alpine:latest` to pull one.");
                return Ok(());
            }
            println!(
                "{:<32} {:<16} {:<8} ROOTFS",
                "REFERENCE", "DIGEST", "LAYERS"
            );
            for img in images {
                let short = img.digest.get(0..12).unwrap_or(&img.digest);
                println!(
                    "{:<32} {:<16} {:<8} {}",
                    img.reference,
                    short,
                    img.layer_count,
                    img.rootfs_path.display()
                );
            }
            Ok(())
        }
        Commands::PackRootfs {
            image,
            output,
            size_mb,
        } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let imgs = rt.oci().list_images()?;
            let found = imgs.into_iter().find(|i| i.reference == image);
            let resolved = match found {
                Some(img) => img,
                None => rt.pull_image(&image).await?.image,
            };
            let staging = cli
                .data_dir
                .join(format!("pack-staging-{}", BoxId::generate().as_str()));
            let _ = rt.oci().materialize_rootfs(&resolved, &staging)?;
            let spec = BoxSpec::builder(Profile::Web)
                .image(ImageSource::RootfsDir {
                    path: staging.clone(),
                })
                .command(["/bin/sh"])
                .build()?;
            let init_bin = rt.guest_cask_init_bin();
            cask::storage::RootfsBuilder::prepare_guest_rootfs(
                &staging,
                &spec,
                init_bin.as_deref(),
            )?;
            let img_path =
                cask::storage::RootfsBuilder::build_ext4_image(&staging, &output, size_mb)?;
            let _ = std::fs::remove_dir_all(&staging);
            println!(
                "Packed {} -> {} ({size_mb} MiB ext4, init={})",
                resolved.reference,
                img_path.display(),
                init_bin.map_or_else(|| "none".to_owned(), |p| p.display().to_string())
            );
            Ok(())
        }
        Commands::Create {
            profile,
            backend,
            id,
            image,
            cmd,
        } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let box_id = match id {
                Some(custom) => BoxId::new(custom)?,
                None => BoxId::generate(),
            };
            let mut builder = BoxSpec::builder(profile.into())
                .id(box_id)
                .backend(backend.into())
                .command(cmd);
            if let Some(img_ref) = image {
                builder = builder.image(ImageSource::OciRegistry { reference: img_ref });
            }
            let status = rt.create_and_start(builder.build()?).await?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        Commands::Push { local, remote } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let report = rt.push_image(&local, &remote).await?;
            println!(
                "Pushed {} -> {} ({:.2} MiB, manifest {}) in {} ms",
                local,
                report.reference,
                report.layer_bytes as f64 / (1024.0 * 1024.0),
                report.manifest_digest,
                report.duration_ms
            );
            Ok(())
        }
        Commands::Build {
            tag,
            file,
            build_args,
            no_cache,
            context,
        } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let containerfile = file.unwrap_or_else(|| {
                let cf = context.join("Containerfile");
                if cf.is_file() {
                    cf
                } else {
                    context.join("Dockerfile")
                }
            });
            let mut arg_map = BTreeMap::new();
            for pair in build_args {
                if let Some((k, v)) = pair.split_once('=') {
                    arg_map.insert(k.to_owned(), v.to_owned());
                }
            }
            let report = ImageBuilder::build(
                &rt,
                BuildOptions {
                    context_dir: context,
                    containerfile,
                    tag,
                    build_args: arg_map,
                    no_cache,
                    secrets: BTreeMap::new(),
                    max_image_bytes: None,
                },
            )
            .await?;
            for s in &report.steps {
                let tag_s = if s.cached { "CACHED" } else { "RUN   " };
                println!(
                    "  [{}/{}] {tag_s} {:<56} {:.2} ms",
                    s.index,
                    report.total_steps,
                    s.instruction,
                    s.duration_us as f64 / 1000.0
                );
            }
            println!(
                "Built {} ({}) | {} cached, {} executed | {:.2} ms",
                report.image.reference,
                report
                    .image
                    .digest
                    .get(0..19)
                    .unwrap_or(&report.image.digest),
                report.cached_steps,
                report.executed_steps,
                report.duration_us as f64 / 1000.0
            );
            Ok(())
        }
        Commands::Up { file } => {
            let rt = Arc::new(open_cli_runtime(&cli.data_dir)?);
            let spec = StackOrchestrator::load(&file)?;
            let base_dir = file.parent().unwrap_or_else(|| std::path::Path::new("."));
            let report = StackOrchestrator::up(&rt, &spec, base_dir).await?;
            println!(
                "Stack '{}' up | {} wave(s) | {} box(es) | {:.2} ms",
                report.stack_name,
                report.waves.len(),
                report.box_ids.len(),
                report.duration_us as f64 / 1000.0
            );
            for (svc, ips) in &report.service_ips {
                let ip_list: Vec<String> = ips.iter().map(ToString::to_string).collect();
                println!("  service {:<18} -> {}", svc, ip_list.join(", "));
            }
            Ok(())
        }
        Commands::Down { stack } => {
            let rt = Arc::new(open_cli_runtime(&cli.data_dir)?);
            let n = StackOrchestrator::down(&rt, &stack).await?;
            println!("Stack '{stack}' down ({n} box(es) destroyed).");
            Ok(())
        }
        Commands::Stats => {
            let stats = if let Some(ref sock) = cli.daemon {
                let mut client = DaemonClient::connect(sock).await?;
                client.stats().await?
            } else {
                let rt = open_cli_runtime(&cli.data_dir)?;
                rt.all_stats()
            };
            if stats.is_empty() {
                println!("No boxes found in {}", cli.data_dir.display());
                return Ok(());
            }
            println!(
                "{:<22} {:<10} {:<15} {:<10} {:>10} {:>10} {:>6}",
                "BOX ID", "STATE", "BACKEND", "IP", "MEM", "CPU(ms)", "PIDS"
            );
            for s in stats {
                println!(
                    "{:<22} {:<10} {:<15} {:<10} {:>8.2}MB {:>10.2} {:>6}",
                    s.id.as_str(),
                    s.state.to_string(),
                    s.backend.to_string(),
                    s.ip_address
                        .map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
                    s.memory_bytes as f64 / (1024.0 * 1024.0),
                    s.cpu_usage_us as f64 / 1000.0,
                    s.pids_current
                );
            }
            Ok(())
        }
        Commands::Logs { id, tail } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let entries = rt.logs(&BoxId::new(id)?, tail)?;
            for e in entries {
                print!("{}", String::from_utf8_lossy(&e.message));
            }
            Ok(())
        }
        Commands::Ps => {
            let boxes = if let Some(ref sock) = cli.daemon {
                let mut client = DaemonClient::connect(sock).await?;
                client.list().await?
            } else {
                let rt = open_cli_runtime(&cli.data_dir)?;
                rt.list()
            };
            if boxes.is_empty() {
                println!("No boxes found in {}", cli.data_dir.display());
                return Ok(());
            }
            println!(
                "{:<22} {:<10} {:<16} {:<10} {:<8} {:<16} BOOT",
                "BOX ID", "PROFILE", "BACKEND", "STATE", "PID", "IP"
            );
            for b in boxes {
                println!(
                    "{:<22} {:<10} {:<16} {:<10} {:<8} {:<16} {}us",
                    b.id.as_str(),
                    b.profile.to_string(),
                    b.backend.to_string(),
                    b.state.to_string(),
                    b.pid.map_or_else(|| "-".to_owned(), |p| p.to_string()),
                    b.ip_address
                        .map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
                    b.boot_latency_us.unwrap_or(0)
                );
            }
            Ok(())
        }
        Commands::Inspect { id } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let status = rt.status(&BoxId::new(id)?)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        Commands::Exec { id, cmd } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let res = rt.exec(&BoxId::new(id)?, ExecRequest::new(cmd)).await?;
            if !res.stdout.is_empty() {
                print!("{}", String::from_utf8_lossy(&res.stdout));
            }
            if !res.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&res.stderr));
            }
            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
            Ok(())
        }
        Commands::Secret { id, pairs } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let mut map = BTreeMap::new();
            for pair in pairs {
                let (k, v) = pair.split_once('=').ok_or_else(|| {
                    cask::CaskError::InvalidSpec(format!(
                        "secret '{pair}' must be in KEY=VALUE format"
                    ))
                })?;
                map.insert(k.to_owned(), v.to_owned());
            }
            let count = map.len();
            rt.inject_secrets(&BoxId::new(&id)?, map).await?;
            println!("Injected {count} live secret(s) into {id} (zero restart).");
            Ok(())
        }
        Commands::Branch { source_id, new_id } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let (status, cow) = rt
                .branch(&BoxId::new(source_id)?, BoxId::new(new_id)?)
                .await?;
            println!(
                "Branched -> {} ({:?} in {} us, ip={})",
                status.id,
                cow.method,
                cow.duration_us,
                status
                    .ip_address
                    .map_or_else(|| "-".to_owned(), |ip| ip.to_string())
            );
            Ok(())
        }
        Commands::Stop { id } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let _ = rt.stop(&BoxId::new(&id)?).await?;
            println!("Stopped {id}");
            Ok(())
        }
        Commands::Rm { id } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            rt.destroy(&BoxId::new(&id)?).await?;
            println!("Destroyed {id}");
            Ok(())
        }
        Commands::Run {
            profile,
            backend,
            id,
            image,
            cmd,
        } => {
            let rt = CaskRuntime::open(RuntimeConfig::new(&cli.data_dir))?;
            let box_id = match id {
                Some(custom) => BoxId::new(custom)?,
                None => BoxId::generate(),
            };
            let mut builder = BoxSpec::builder(profile.into())
                .id(box_id.clone())
                .backend(backend.into())
                .command(["/bin/sleep", "60"]);
            if let Some(img_ref) = image {
                builder = builder.image(ImageSource::OciRegistry { reference: img_ref });
            }
            let spec = builder.build()?;

            let status = rt.create_and_start(spec).await?;
            let res = rt.exec(&box_id, ExecRequest::new(cmd)).await?;
            if !res.stdout.is_empty() {
                print!("{}", String::from_utf8_lossy(&res.stdout));
            }
            if !res.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&res.stderr));
            }
            eprintln!(
                "[cask] box={} profile={} backend={} ip={} boot={}us exec={}us exit={}",
                status.id,
                status.profile,
                status.backend,
                status
                    .ip_address
                    .map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
                status.boot_latency_us.unwrap_or(0),
                res.duration_us,
                res.exit_code
            );
            rt.destroy(&box_id).await?;
            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
            Ok(())
        }
        Commands::Shell { id, cmd } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let code = PtyRunner::run_interactive(&rt, &BoxId::new(id)?, &cmd)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::Export { image, output } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let bytes = rt.oci().export_tar(&image, &output)?;
            println!(
                "Exported {image} -> {} ({:.2} MiB)",
                output.display(),
                bytes as f64 / (1024.0 * 1024.0)
            );
            Ok(())
        }
        Commands::Import { archive, tag } => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let img = rt.oci().import_tar(&archive, tag.as_deref())?;
            println!(
                "Imported {} ({}) -> {}",
                img.reference,
                img.digest.get(0..19).unwrap_or(&img.digest),
                img.rootfs_path.display()
            );
            Ok(())
        }
        Commands::Snapshots => {
            let rt = open_cli_runtime(&cli.data_dir)?;
            let snaps = rt.snapshots().list_snapshots()?;
            if snaps.is_empty() {
                println!("No snapshots stored in {}", cli.data_dir.display());
                return Ok(());
            }
            println!(
                "{:<28} {:<18} {:>10} {:>10} {:>10}",
                "SNAPSHOT ID", "MODE", "MEMORY", "STORED", "PAGES"
            );
            for s in snaps {
                println!(
                    "{:<28} {:<18} {:>8.2}MB {:>8.2}MB {:>10}",
                    s.snapshot_id,
                    format!("{:?}", s.mode),
                    s.memory_size_bytes as f64 / (1024.0 * 1024.0),
                    s.stored_payload_bytes as f64 / (1024.0 * 1024.0),
                    s.dirty_pages
                );
            }
            Ok(())
        }
        Commands::Ui { listen } => {
            let rt = Arc::new(open_cli_runtime(&cli.data_dir)?);
            let addr: std::net::SocketAddr = listen.parse().map_err(|_| {
                cask::CaskError::InvalidSpec(format!("invalid listen address: {listen}"))
            })?;
            let api = CaskApiServer::bind(addr, rt).await?;
            println!(
                "[cask ui] Live Control Plane Dashboard & REST API at http://{} (Ctrl-C to stop)",
                api.local_addr()
            );
            println!(
                "          Endpoints: / | /api/v1/doctor | /api/v1/boxes | /api/v1/images | /metrics"
            );
            let _ = tokio::signal::ctrl_c().await;
            api.stop();
            Ok(())
        }
        Commands::Daemon {
            socket,
            prewarm,
            http,
        } => {
            let rt = Arc::new(CaskRuntime::open(RuntimeConfig::new(&cli.data_dir))?);
            if prewarm > 0 {
                let n = rt.prewarm(Profile::Web, prewarm, None)?;
                eprintln!("[caskd] prewarmed {n} Web slots in WarmPool");
            }
            let _api = if let Some(addr_str) = http {
                let addr: std::net::SocketAddr = addr_str.parse().map_err(|_| {
                    cask::CaskError::InvalidSpec(format!("invalid --http address: {addr_str}"))
                })?;
                let srv = CaskApiServer::bind(addr, Arc::clone(&rt)).await?;
                eprintln!(
                    "[caskd] REST API & Live Dashboard at http://{}",
                    srv.local_addr()
                );
                Some(srv)
            } else {
                None
            };
            let daemon = CaskDaemon::start(&socket, rt)?;
            eprintln!(
                "[caskd] listening on {} (Ctrl-C to stop)",
                daemon.socket_path().display()
            );
            let _ = tokio::signal::ctrl_c().await;
            daemon.stop();
            Ok(())
        }
        Commands::Bench { skip_docker, json } => {
            let bench_dir = cli.data_dir.join("bench-run");
            let _ = Box::pin(bench::run_full_benchmark(&bench_dir, skip_docker, json)).await?;
            Ok(())
        }
    }
}
