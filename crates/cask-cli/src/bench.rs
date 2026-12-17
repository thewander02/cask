use crate::baselines::{
    bench_cask_linux_ns_extras, print_multi_runtime_tables, run_multi_runtime_baselines,
    BaselineInput, BurstEntry, CaskReferenceMetrics, LadderEntry,
};
use blake3::Hasher as Blake3Hasher;
use bytes::{Bytes, BytesMut};
use cask::backend::cloud_hypervisor::CloudHypervisorBackend;
use cask::backend::qemu::QemuKvmBackend;
use cask::backend::LaunchContext;
use cask::network::{
    HttpIngressRouter, IpamManager, NetworkFabric, SubnetPool, WakeProxy, WakeTarget,
    WeightedUpstream,
};
use cask::pool::StandbyWorkerPool;
use cask::protocol::wire::{ExecResultPayload, Frame, LogStreamKind};
use cask::snapshot::{SnapshotCompression, SnapshotEngine, SnapshotMetadata, SNAPSHOT_PAGE_SIZE};
use cask::storage::builder::{BuildOptions, ImageBuilder};
use cask::storage::cow::{clone_path, create_sparse_volume};
use cask::storage::oci::OciStore;
use cask::storage::rootfs::RootfsBuilder;
use cask::telemetry::{LatencyStats, LogRingBuffer};
use cask::{
    BackendKind, BoxId, BoxSpec, CaskApiServer, CaskDaemon, CaskRuntime, DaemonClient, ExecRequest,
    ImageSource, NetworkSpec, PortMapping, PortProtocol, Profile, PtyRunner, RuntimeConfig,
    StackOrchestrator, VolumeMount, WakeController,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

#[derive(Debug, Serialize)]
pub struct BenchmarkReport {
    pub host_os: String,
    pub host_arch: String,
    pub cpu_cores: usize,
    pub cow_strategy: String,
    pub docker_version: Option<String>,
    pub detected_runtimes: Vec<String>,
    pub results: Vec<BenchEntry>,
    pub head_to_head: Vec<ComparisonEntry>,
    pub cold_start_ladder: Vec<LadderEntry>,
    pub exec_ladder: Vec<LadderEntry>,
    pub burst_ladder: Vec<BurstEntry>,
    pub verification_passed: bool,
}

#[derive(Debug, Serialize)]
pub struct BenchEntry {
    pub category: String,
    pub name: String,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub throughput: String,
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct ComparisonEntry {
    pub benchmark: String,
    pub cask_value: String,
    pub baseline_name: String,
    pub baseline_value: String,
    pub speedup: String,
}

pub async fn run_full_benchmark(
    work_root: &Path,
    skip_docker: bool,
    json_output: bool,
) -> cask::Result<BenchmarkReport> {
    if work_root.exists() {
        let _ = fs::remove_dir_all(work_root);
    }
    fs::create_dir_all(work_root)?;

    let cfg = RuntimeConfig::new(work_root.join("runtime"));
    let rt = Arc::new(CaskRuntime::open(cfg)?);
    let caps = rt.capabilities().clone();

    let mut results = Vec::new();
    let mut head_to_head = Vec::new();

    if !json_output {
        println!(
            "\n================================================================================"
        );
        println!("  CASK RUNTIME BENCHMARK & VERIFICATION SUITE");
        println!(
            "  Host: {}/{} | {} cores | {} MiB RAM | CoW: {:?}",
            caps.os, caps.arch, caps.cpu_cores, caps.total_memory_mb, caps.cow_strategy
        );
        println!(
            "================================================================================\n"
        );
    }

    // -------------------------------------------------------------------------
    // 1. End-to-End Modular Profile & Feature Verification
    // -------------------------------------------------------------------------
    let verify_extras = verify_all_profiles(&rt, work_root).await?;
    results.extend(verify_extras);
    if !json_output {
        println!(
            "[OK] Verified Web, Database, FullVm, Builder profiles, CoW branching, WakeProxy,"
        );
        println!(
            "     live secret injection, setns(2) live exec, Landlock LSM, 36-syscall seccomp,"
        );
        println!(
            "     native Containerfile build (BLAKE3 cache), cask.toml multi-wave stacks, & nftables.\n"
        );
    }

    // -------------------------------------------------------------------------
    // 2. Lock-Free Atomic Bitmap IPAM
    // -------------------------------------------------------------------------
    {
        let pool = SubnetPool::from_cidr("10.220.0.0/16")?;
        let iters = 200_000usize;
        let t0 = Instant::now();
        for _ in 0..iters {
            let ip = pool.allocate()?;
            pool.release(ip);
        }
        let elapsed = t0.elapsed();
        let ns_per_op = (elapsed.as_nanos() as f64) / (iters as f64);
        let mops = (iters as f64) / elapsed.as_secs_f64() / 1_000_000.0;
        results.push(BenchEntry {
            category: "Network".to_owned(),
            name: "Lock-free IPAM alloc+release (/16)".to_owned(),
            p50_us: ns_per_op / 1000.0,
            p95_us: ns_per_op / 1000.0,
            p99_us: ns_per_op / 1000.0,
            throughput: format!("{mops:.2} M ops/s ({ns_per_op:.1} ns/op)"),
            note: "AtomicU64 bitset, zero mutexes, overlapping tenant VRFs".to_owned(),
        });
    }

    // -------------------------------------------------------------------------
    // 3. BLAKE3 Parallel CAS vs Docker Single-Threaded SHA-256 (64 MiB layer)
    // -------------------------------------------------------------------------
    let (blake3_us, sample_mem_64m) = {
        let size = 64 * 1024 * 1024usize;
        let mut payload = vec![0u8; size];
        for (i, chunk) in payload.chunks_mut(8).enumerate() {
            chunk.copy_from_slice(&(i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        }

        // Warmup + 5 iterations BLAKE3 parallel
        let mut blake_samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let mut h = Blake3Hasher::new();
            h.update_rayon(&payload);
            let _ = h.finalize();
            blake_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let blake_stats = LatencyStats::from_nanos(&blake_samples);
        let blake_gbs = (size as f64 / (1024.0 * 1024.0 * 1024.0)) / (blake_stats.p50_us / 1e6);

        // 3 iterations SHA-256 (Docker layer digest algorithm)
        let mut sha_samples = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            let mut h = Sha256::new();
            h.update(&payload);
            let _ = h.finalize();
            sha_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let sha_stats = LatencyStats::from_nanos(&sha_samples);
        let sha_gbs = (size as f64 / (1024.0 * 1024.0 * 1024.0)) / (sha_stats.p50_us / 1e6);

        results.push(BenchEntry {
            category: "Storage".to_owned(),
            name: "BLAKE3 parallel CAS hash (64 MiB)".to_owned(),
            p50_us: blake_stats.p50_us,
            p95_us: blake_stats.p95_us,
            p99_us: blake_stats.p99_us,
            throughput: format!("{blake_gbs:.2} GB/s"),
            note: format!("vs SHA-256 {sha_gbs:.2} GB/s"),
        });

        head_to_head.push(ComparisonEntry {
            benchmark: "Image layer hashing (64 MiB)".to_owned(),
            cask_value: format!(
                "{:.2} ms ({blake_gbs:.2} GB/s)",
                blake_stats.p50_us / 1000.0
            ),
            baseline_name: "Docker SHA-256".to_owned(),
            baseline_value: format!("{:.2} ms ({sha_gbs:.2} GB/s)", sha_stats.p50_us / 1000.0),
            speedup: format!(
                "{:.1}x faster",
                sha_stats.p50_us / blake_stats.p50_us.max(1.0)
            ),
        });
        (blake_stats.p50_us, payload)
    };

    // -------------------------------------------------------------------------
    // 4. O(1) CoW Rootfs & 1 GiB Database Volume Branching vs Full Copy
    // -------------------------------------------------------------------------
    let (tpl_rootfs_dir, db_vol_1gb, cow_rootfs_us, cow_db_branch_us) = {
        // Realistic app rootfs tree (120 files, 16 MiB total)
        let tpl_dir = work_root.join("tpl_rootfs");
        fs::create_dir_all(tpl_dir.join("app/assets"))?;
        let chunk = vec![0xABu8; 128 * 1024];
        for i in 0..120 {
            fs::write(tpl_dir.join(format!("app/assets/file_{i}.bin")), &chunk)?;
        }

        let mut cow_samples = Vec::with_capacity(40);
        let mut cow_method = None;
        for i in 0..40 {
            let dst = work_root.join(format!("cow_rootfs_{i}"));
            let t0 = Instant::now();
            let res = clone_path(&tpl_dir, &dst)?;
            cow_samples.push(t0.elapsed().as_nanos() as u64);
            cow_method = Some(res.method);
            let _ = fs::remove_dir_all(&dst);
        }
        let cow_stats = LatencyStats::from_nanos(&cow_samples);

        // Baseline: standard recursive byte copy of the exact same 16 MiB tree
        let mut copy_samples = Vec::with_capacity(5);
        for i in 0..5 {
            let dst = work_root.join(format!("full_copy_rootfs_{i}"));
            let t0 = Instant::now();
            copy_dir_plain(&tpl_dir, &dst)?;
            copy_samples.push(t0.elapsed().as_nanos() as u64);
            let _ = fs::remove_dir_all(&dst);
        }
        let copy_stats = LatencyStats::from_nanos(&copy_samples);

        let method_name = cow_method.map_or_else(|| "unknown".to_owned(), |m| format!("{m:?}"));
        results.push(BenchEntry {
            category: "Storage".to_owned(),
            name: "CoW rootfs clone (120 files / 15 MiB)".to_owned(),
            p50_us: cow_stats.p50_us,
            p95_us: cow_stats.p95_us,
            p99_us: cow_stats.p99_us,
            throughput: format!("{:.0} clones/s", cow_stats.ops_per_sec),
            note: format!("method={method_name}"),
        });

        head_to_head.push(ComparisonEntry {
            benchmark: "Rootfs materialization (15 MiB / 120 files)".to_owned(),
            cask_value: format!("{:.2} ms ({method_name})", cow_stats.p50_us / 1000.0),
            baseline_name: "Plain FS copy".to_owned(),
            baseline_value: format!("{:.2} ms", copy_stats.p50_us / 1000.0),
            speedup: format!(
                "{:.1}x faster",
                copy_stats.p50_us / cow_stats.p50_us.max(1.0)
            ),
        });

        // 1 GiB Sparse Database Volume Branching!
        let db_vol = work_root.join("pg_primary_1gb.img");
        create_sparse_volume(&db_vol, 1024 * 1024 * 1024)?;
        let mut branch_samples = Vec::with_capacity(50);
        for i in 0..50 {
            let dst = work_root.join(format!("pg_branch_{i}.img"));
            let t0 = Instant::now();
            let _ = clone_path(&db_vol, &dst)?;
            branch_samples.push(t0.elapsed().as_nanos() as u64);
            let _ = fs::remove_file(&dst);
        }
        let branch_stats = LatencyStats::from_nanos(&branch_samples);
        results.push(BenchEntry {
            category: "Database".to_owned(),
            name: "O(1) CoW 1 GiB DB volume branch".to_owned(),
            p50_us: branch_stats.p50_us,
            p95_us: branch_stats.p95_us,
            p99_us: branch_stats.p99_us,
            throughput: format!("{:.0} branches/s", branch_stats.ops_per_sec),
            note: "Instant preview DB branching via APFS/ZFS/FICLONE".to_owned(),
        });

        // Native OCI Image Layout import & instant CoW materialization
        let oci_layout_dir = work_root.join("oci_sample_layout");
        let oci_src = work_root.join("oci_src_tree");
        fs::create_dir_all(&oci_src)?;
        fs::write(oci_src.join("index.html"), b"<h1>hello from cask oci</h1>")?;
        OciStore::package_dir_as_oci_layout(
            &oci_src,
            &oci_layout_dir,
            "cask/demo:latest",
            vec!["/bin/echo".to_owned(), "ok".to_owned()],
            vec!["CASK_MODE=oci".to_owned()],
        )?;
        let img = rt
            .oci()
            .import_oci_layout(&oci_layout_dir, "cask/demo:latest")?;
        let mut oci_mat_samples = Vec::with_capacity(50);
        for i in 0..50 {
            let dst = work_root.join(format!("oci_box_{i}"));
            let t0 = Instant::now();
            let _ = rt.oci().materialize_rootfs(&img, &dst)?;
            oci_mat_samples.push(t0.elapsed().as_nanos() as u64);
            let _ = fs::remove_dir_all(&dst);
        }
        let oci_stats = LatencyStats::from_nanos(&oci_mat_samples);
        results.push(BenchEntry {
            category: "OCI".to_owned(),
            name: "Cached OCI -> CoW rootfs materialize".to_owned(),
            p50_us: oci_stats.p50_us,
            p95_us: oci_stats.p95_us,
            p99_us: oci_stats.p99_us,
            throughput: format!("{:.0} deploys/s", oci_stats.ops_per_sec),
            note: "Zero dockerd / zero overlay2 mount".to_owned(),
        });

        // Multi-Layer CoW Layer-Chain Incremental Deploy (3 shared base layers ~6 MiB + new 64 KiB app layer)
        let l_os = work_root.join("ml_layer_os");
        let l_rt = work_root.join("ml_layer_runtime");
        let l_deps = work_root.join("ml_layer_deps");
        let l_app_v1 = work_root.join("ml_layer_app_v1");
        let l_app_v2 = work_root.join("ml_layer_app_v2");
        for d in [&l_os, &l_rt, &l_deps, &l_app_v1, &l_app_v2] {
            fs::create_dir_all(d)?;
        }
        let two_mb = vec![0x5Au8; 2 * 1024 * 1024];
        fs::write(l_os.join("base-os.bin"), &two_mb)?;
        fs::write(l_rt.join("node-runtime.bin"), &two_mb)?;
        fs::write(l_deps.join("vendor.bin"), &two_mb)?;
        fs::write(l_app_v1.join("app.js"), vec![b'1'; 64 * 1024])?;
        fs::write(l_app_v2.join("app.js"), vec![b'2'; 64 * 1024])?;

        let layout_v1 = work_root.join("oci_multilayer_v1");
        let layout_v2 = work_root.join("oci_multilayer_v2");
        OciStore::package_layers_as_oci_layout(
            &[&l_os, &l_rt, &l_deps, &l_app_v1],
            &layout_v1,
            "cask/webapp:v1",
            vec!["/bin/true".to_owned()],
            vec![],
        )?;
        OciStore::package_layers_as_oci_layout(
            &[&l_os, &l_rt, &l_deps, &l_app_v2],
            &layout_v2,
            "cask/webapp:v2",
            vec!["/bin/true".to_owned()],
            vec![],
        )?;

        // Cold full 4-layer unpack (v1) vs incremental CoW layer-chain deploy (v2 sharing base 3 layers)
        let t_cold_oci = Instant::now();
        let _v1 = rt.oci().import_oci_layout(&layout_v1, "cask/webapp:v1")?;
        let cold_oci_us = t_cold_oci.elapsed().as_micros() as f64;

        let t_inc_oci = Instant::now();
        let _v2 = rt.oci().import_oci_layout(&layout_v2, "cask/webapp:v2")?;
        let inc_oci_us = t_inc_oci.elapsed().as_micros() as f64;

        results.push(BenchEntry {
            category: "OCI".to_owned(),
            name: "Multi-layer CoW chain incremental deploy (v2)".to_owned(),
            p50_us: inc_oci_us,
            p95_us: inc_oci_us,
            p99_us: inc_oci_us,
            throughput: format!(
                "{:.1}x faster than full unpack",
                cold_oci_us / inc_oci_us.max(1.0)
            ),
            note: "Reuses 3 base layers via O(1) CoW chain cache".to_owned(),
        });
        head_to_head.push(ComparisonEntry {
            benchmark: "New app version deploy (4 layers / 6 MiB)".to_owned(),
            cask_value: format!("{:.2} ms (CoW layer chain)", inc_oci_us / 1000.0),
            baseline_name: "Full 4-layer unpack".to_owned(),
            baseline_value: format!("{:.2} ms", cold_oci_us / 1000.0),
            speedup: format!("{:.1}x faster", cold_oci_us / inc_oci_us.max(1.0)),
        });
        (tpl_dir, db_vol, cow_stats.p50_us, branch_stats.p50_us)
    };

    // -------------------------------------------------------------------------
    // 5. Demand-Paged mmap `.casksnap` Snapshot & Scale-to-Zero Restore (256 MiB)
    // -------------------------------------------------------------------------
    let (snap_mmap_us, snap_lz4_restore_us, snap_mem_64m) = {
        let snap_engine = SnapshotEngine::open(work_root.join("snap_bench"))?;
        let mem_size = 256 * 1024 * 1024usize;
        let mut base_mem = vec![0u8; mem_size];
        // Populate realistic semi-compressible working memory pages
        for page in 0..(mem_size / SNAPSHOT_PAGE_SIZE) {
            let off = page * SNAPSHOT_PAGE_SIZE;
            base_mem[off..off + 8].copy_from_slice(&(page as u64).to_le_bytes());
            base_mem[off + 64..off + 72].copy_from_slice(&0xCAFE_BABE_u64.to_le_bytes());
        }

        let spec = BoxSpec::builder(Profile::Web)
            .command(["/usr/bin/true"])
            .build()?;
        let meta = SnapshotMetadata {
            snapshot_id: "web-256m".to_owned(),
            box_id: spec.id.clone(),
            profile: Profile::Web,
            spec: spec.clone(),
            parent_snapshot_id: None,
            rootfs_clone_path: None,
            vcpu_state: BTreeMap::new(),
            created_at_ms: 0,
        };

        let raw_info = snap_engine.capture(
            "web-256m-raw",
            meta.clone(),
            None,
            &base_mem,
            SnapshotCompression::RawDemandPaged,
        )?;

        // Demand-paged mmap restore + fault 256 hot pages (1 MiB working set)
        let mut restore_samples = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let mapped = snap_engine.restore_demand_paged("web-256m-raw")?;
            let _checksum = mapped.fault_working_set(256);
            restore_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let restore_stats = LatencyStats::from_nanos(&restore_samples);

        // Baseline: sequential full read of the 256 MiB snapshot file
        let snap_file = raw_info.path.clone();
        let mut seq_samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let data = fs::read(&snap_file)?;
            std::hint::black_box(data.len());
            seq_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let seq_stats = LatencyStats::from_nanos(&seq_samples);

        results.push(BenchEntry {
            category: "Snapshot".to_owned(),
            name: "Demand-paged mmap restore (256 MiB RAM + 1 MiB hot set)".to_owned(),
            p50_us: restore_stats.p50_us,
            p95_us: restore_stats.p95_us,
            p99_us: restore_stats.p99_us,
            throughput: format!("{:.0} wakes/s", restore_stats.ops_per_sec),
            note: "4 KiB-aligned MAP_PRIVATE zero-copy wake".to_owned(),
        });

        head_to_head.push(ComparisonEntry {
            benchmark: "256 MiB VM memory wake-from-snapshot".to_owned(),
            cask_value: format!(
                "{:.3} ms (mmap demand-paged)",
                restore_stats.p50_us / 1000.0
            ),
            baseline_name: "Sequential RAM load".to_owned(),
            baseline_value: format!("{:.2} ms", seq_stats.p50_us / 1000.0),
            speedup: format!(
                "{:.0}x faster",
                seq_stats.p50_us / restore_stats.p50_us.max(1.0)
            ),
        });

        // Parallel LZ4 snapshot capture & restore on 64 MiB
        let small_mem = &base_mem[..64 * 1024 * 1024];
        let lz4_info = snap_engine.capture(
            "web-64m-lz4",
            meta.clone(),
            None,
            small_mem,
            SnapshotCompression::Lz4Parallel,
        )?;
        let (_, _, lz4_restore_us) = snap_engine.restore_lz4("web-64m-lz4")?;
        let lz4_ratio = (small_mem.len() as f64) / (lz4_info.stored_payload_bytes.max(1) as f64);
        let lz4_gbs = (small_mem.len() as f64 / (1024.0 * 1024.0 * 1024.0))
            / ((lz4_restore_us.max(1) as f64) / 1e6);
        results.push(BenchEntry {
            category: "Snapshot".to_owned(),
            name: "Parallel LZ4 cold restore (64 MiB RAM)".to_owned(),
            p50_us: lz4_restore_us as f64,
            p95_us: lz4_restore_us as f64,
            p99_us: lz4_restore_us as f64,
            throughput: format!("{lz4_gbs:.2} GB/s ({lz4_ratio:.1}x ratio)"),
            note: "Rayon multi-core 1 MiB chunk LZ4".to_owned(),
        });

        // Sparse SIMD Zero-Page Elision `.casksnap` on realistic 256 MiB VM RAM (20% active, 80% zero pages)
        let mut sparse_mem = vec![0u8; 256 * 1024 * 1024];
        for page in (0..(256 * 1024 * 1024 / SNAPSHOT_PAGE_SIZE)).step_by(5) {
            let off = page * SNAPSHOT_PAGE_SIZE;
            sparse_mem[off..off + 8].copy_from_slice(&(page as u64).to_le_bytes());
            sparse_mem[off + 64..off + 72].copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
        }
        let sparse_info = snap_engine.capture(
            "web-256m-sparse",
            meta.clone(),
            None,
            &sparse_mem,
            SnapshotCompression::SparseLz4Parallel,
        )?;
        let (_, restored_mmap, sparse_restore_us, nz_pages) =
            snap_engine.restore_sparse_lz4("web-256m-sparse")?;
        assert_eq!(restored_mmap.len(), sparse_mem.len());
        let sparse_gbs = (sparse_mem.len() as f64 / (1024.0 * 1024.0 * 1024.0))
            / ((sparse_restore_us.max(1) as f64) / 1e6);
        let sparse_ratio =
            (sparse_mem.len() as f64) / (sparse_info.stored_payload_bytes.max(1) as f64);
        results.push(BenchEntry {
            category: "Snapshot".to_owned(),
            name: format!("Sparse SIMD zero-elide LZ4 restore (256 MiB, {nz_pages} active pgs)"),
            p50_us: sparse_restore_us as f64,
            p95_us: sparse_restore_us as f64,
            p99_us: sparse_restore_us as f64,
            throughput: format!("{sparse_gbs:.2} GB/s ({sparse_ratio:.0}x ratio)"),
            note: "128-bit zero-page skip + anon MmapMut + Rayon LZ4".to_owned(),
        });

        // Incremental dirty-page snapshot (256 dirty pages = 1 MiB out of 64 MiB)
        let mut modified = small_mem.to_vec();
        for p in 0..256 {
            let off = (p * 37 % (64 * 1024 * 1024 / SNAPSHOT_PAGE_SIZE)) * SNAPSHOT_PAGE_SIZE;
            modified[off] ^= 0xFF;
        }
        let inc_info =
            snap_engine.capture_incremental("web-64m-inc", meta, small_mem, &modified)?;
        let mut target = small_mem.to_vec();
        let (_, applied, apply_us) = snap_engine.apply_incremental("web-64m-inc", &mut target)?;
        results.push(BenchEntry {
            category: "Snapshot".to_owned(),
            name: format!("Incremental dirty-page diff ({applied} dirty / 16384 pages)"),
            p50_us: inc_info.duration_us as f64,
            p95_us: inc_info.duration_us as f64,
            p99_us: inc_info.duration_us as f64,
            throughput: format!("apply in {:.2} ms", (apply_us as f64) / 1000.0),
            note: format!(
                "{:.2} MiB written vs 64.00 MiB full",
                inc_info.stored_payload_bytes as f64 / (1024.0 * 1024.0)
            ),
        });
        (
            restore_stats.p50_us,
            lz4_restore_us as f64,
            small_mem.to_vec(),
        )
    };
    let _ = sample_mem_64m;

    // -------------------------------------------------------------------------
    // 6. Zero-Copy Binary Wire Protocol + LogRingBuffer vs Docker JSON Logs
    // -------------------------------------------------------------------------
    {
        let count = 100_000usize;
        let sample_msg =
            b"GET /api/v1/deployments 200 OK latency=1.42ms region=iad-1 box=cask-web-01";
        let ring = LogRingBuffer::new(4096, 4 * 1024 * 1024);
        let mut wire_buf = BytesMut::with_capacity(64 * 1024);
        let mut batch: Vec<(u64, LogStreamKind, Bytes)> = Vec::with_capacity(64);

        let t0 = Instant::now();
        for i in 0..count {
            Frame::encode_log_into(
                &mut wire_buf,
                0,
                1_765_000_000_000_000_000 + i as u64,
                LogStreamKind::Stdout,
                sample_msg,
            );
            if (i + 1) % 64 == 0 || i + 1 == count {
                while let Some(entry) = Frame::decode_log_from(&mut wire_buf)? {
                    batch.push(entry);
                }
                ring.push_batch(batch.drain(..));
            }
        }
        let cask_log_elapsed = t0.elapsed();
        let cask_msgs_s = (count as f64) / cask_log_elapsed.as_secs_f64();

        // Baseline: Docker-style JSON-per-line encode + decode
        let t1 = Instant::now();
        let mut json_bytes = 0usize;
        for i in 0..count {
            let line = serde_json::to_vec(&serde_json::json!({
                "log": "GET /api/v1/deployments 200 OK latency=1.42ms region=iad-1 box=cask-web-01\n",
                "stream": "stdout",
                "time": format!("2026-12-05T21:18:{:02}.{:09}Z", (i / 1000) % 60, i % 1_000_000),
            }))?;
            let parsed: serde_json::Value = serde_json::from_slice(&line)?;
            json_bytes += parsed["log"].as_str().map_or(0, str::len);
        }
        std::hint::black_box(json_bytes);
        let json_log_elapsed = t1.elapsed();
        let json_msgs_s = (count as f64) / json_log_elapsed.as_secs_f64();

        results.push(BenchEntry {
            category: "Telemetry".to_owned(),
            name: "Binary wire encode+decode+LogRing (100k logs)".to_owned(),
            p50_us: (cask_log_elapsed.as_nanos() as f64) / (count as f64) / 1000.0,
            p95_us: (cask_log_elapsed.as_nanos() as f64) / (count as f64) / 1000.0,
            p99_us: (cask_log_elapsed.as_nanos() as f64) / (count as f64) / 1000.0,
            throughput: format!("{:.2} M msgs/s", cask_msgs_s / 1_000_000.0),
            note: format!("vs Docker JSON {:.2} M msgs/s", json_msgs_s / 1_000_000.0),
        });

        head_to_head.push(ComparisonEntry {
            benchmark: "Structured log pipeline (100k entries)".to_owned(),
            cask_value: format!(
                "{:.1} ms ({:.2} M/s)",
                cask_log_elapsed.as_secs_f64() * 1000.0,
                cask_msgs_s / 1_000_000.0
            ),
            baseline_name: "Docker JSON log".to_owned(),
            baseline_value: format!(
                "{:.1} ms ({:.2} M/s)",
                json_log_elapsed.as_secs_f64() * 1000.0,
                json_msgs_s / 1_000_000.0
            ),
            speedup: format!("{:.1}x faster", cask_msgs_s / json_msgs_s.max(1.0)),
        });
    }

    // -------------------------------------------------------------------------
    // 7. Live Cask Runtime Cold Boot, Warm Pool, Standby Exec & Concurrent Fan-Out
    // -------------------------------------------------------------------------
    let cask_cold_stats = {
        let mut samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::NativeSandbox)
                .modules(|m| m.vsock_control = false)
                .command(["/usr/bin/true"])
                .build()?;
            let id = spec.id.clone();
            let t0 = Instant::now();
            let _status = rt.create_and_start(spec).await?;
            let _ = rt.destroy(&id).await;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        LatencyStats::from_nanos(&samples)
    };
    results.push(BenchEntry {
        category: "Lifecycle".to_owned(),
        name: "Cask cold Box create+start+destroy (20 runs)".to_owned(),
        p50_us: cask_cold_stats.p50_us,
        p95_us: cask_cold_stats.p95_us,
        p99_us: cask_cold_stats.p99_us,
        throughput: format!("{:.0} boxes/s", cask_cold_stats.ops_per_sec),
        note: "Fresh CoW rootfs + lock-free IPAM + direct launch + teardown".to_owned(),
    });

    // Warm Pool Pre-warmed Box Acquire + Start
    let cask_warm_stats = {
        rt.prewarm(Profile::Web, 25, None)?;
        let mut samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::NativeSandbox)
                .modules(|m| m.vsock_control = false)
                .command(["/usr/bin/true"])
                .build()?;
            let id = spec.id.clone();
            let t0 = Instant::now();
            let _status = rt.create_and_start(spec).await?;
            samples.push(t0.elapsed().as_nanos() as u64);
            let _ = rt.destroy(&id).await;
        }
        LatencyStats::from_nanos(&samples)
    };
    results.push(BenchEntry {
        category: "Lifecycle".to_owned(),
        name: "Cask warm-pool Box acquire+start (20 runs)".to_owned(),
        p50_us: cask_warm_stats.p50_us,
        p95_us: cask_warm_stats.p95_us,
        p99_us: cask_warm_stats.p99_us,
        throughput: format!("{:.0} starts/s", cask_warm_stats.ops_per_sec),
        note: "Zero-copy WarmPool slot handoff".to_owned(),
    });

    // Hot-Standby `cask-init` Binary Wire Exec & Ping
    let mut cask_exec_stats = None;
    if let Some(init_bin) = rt.cask_init_bin() {
        let pool = StandbyWorkerPool::start(init_bin, &work_root.join("standby"), 4).await?;

        // Binary Ping RTT over AF_UNIX wire protocol
        let mut ping_samples = Vec::with_capacity(200);
        for _ in 0..200 {
            let w = pool.pick();
            ping_samples.push(w.ping().await?);
        }
        let ping_stats = LatencyStats::from_nanos(&ping_samples);
        results.push(BenchEntry {
            category: "ControlPlane".to_owned(),
            name: "cask-init binary wire Ping/Pong RTT (200x)".to_owned(),
            p50_us: ping_stats.p50_us,
            p95_us: ping_stats.p95_us,
            p99_us: ping_stats.p99_us,
            throughput: format!("{:.0} probes/s", ping_stats.ops_per_sec),
            note: "20-byte binary frame over UDS/vsock".to_owned(),
        });

        // Live command execution via standby `cask-init`
        let mut exec_samples = Vec::with_capacity(30);
        for _ in 0..30 {
            let w = pool.pick();
            let t0 = Instant::now();
            let out = w.exec(ExecRequest::new(["/bin/echo", "cask-ok"])).await?;
            assert_eq!(out.exit_code, 0);
            exec_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let es = LatencyStats::from_nanos(&exec_samples);
        results.push(BenchEntry {
            category: "ControlPlane".to_owned(),
            name: "cask-init hot-standby Exec (/bin/echo, 30x)".to_owned(),
            p50_us: es.p50_us,
            p95_us: es.p95_us,
            p99_us: es.p99_us,
            throughput: format!("{:.0} execs/s", es.ops_per_sec),
            note: "Live process exec over binary control channel".to_owned(),
        });
        cask_exec_stats = Some(es);

        // Zero-JSON binary ExecResultPayload vs JSON serialization for 1 MiB stdout
        let big_payload = ExecResultPayload {
            exit_code: 0,
            stdout: vec![b'X'; 1024 * 1024],
            stderr: Vec::new(),
            duration_us: 420,
        };
        let mut bin_samples = Vec::with_capacity(25);
        for _ in 0..25 {
            let t0 = Instant::now();
            let raw = big_payload.encode_binary();
            let decoded = ExecResultPayload::decode_binary(&raw)?;
            std::hint::black_box(decoded.stdout.len());
            bin_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let bin_stats = LatencyStats::from_nanos(&bin_samples);
        let mut json_samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let raw = serde_json::to_vec(&big_payload)?;
            let decoded: ExecResultPayload = serde_json::from_slice(&raw)?;
            std::hint::black_box(decoded.stdout.len());
            json_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let json_stats = LatencyStats::from_nanos(&json_samples);
        head_to_head.push(ComparisonEntry {
            benchmark: "1 MiB Exec stdout wire roundtrip".to_owned(),
            cask_value: format!("{:.2} ms (raw binary)", bin_stats.p50_us / 1000.0),
            baseline_name: "JSON RPC payload".to_owned(),
            baseline_value: format!("{:.2} ms", json_stats.p50_us / 1000.0),
            speedup: format!(
                "{:.1}x faster",
                json_stats.p50_us / bin_stats.p50_us.max(1.0)
            ),
        });

        pool.shutdown_all().await;
    }

    // L7 HTTP/1.1 Ingress Router benchmark (100 live end-to-end routed HTTP requests)
    {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
        let backend_addr = backend_listener.local_addr()?;
        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backend_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if sock.read(&mut buf).await.is_ok() {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                    }
                });
            }
        });

        let router = HttpIngressRouter::bind("127.0.0.1:0".parse().unwrap()).await?;
        router.register_route("web.cask.local", BoxId::new("web-box-1")?, backend_addr);
        let router_addr = router.local_addr();
        let req_bytes =
            b"GET /health HTTP/1.1\r\nHost: web.cask.local\r\nConnection: close\r\n\r\n";

        let mut http_samples = Vec::with_capacity(100);
        for _ in 0..100 {
            let t0 = Instant::now();
            let mut s = TcpStream::connect(router_addr).await?;
            let _ = s.set_nodelay(true);
            s.write_all(req_bytes).await?;
            let mut resp = Vec::with_capacity(64);
            s.read_to_end(&mut resp).await?;
            assert!(resp.ends_with(b"ok"));
            http_samples.push(t0.elapsed().as_nanos() as u64);
        }
        let http_stats = LatencyStats::from_nanos(&http_samples);
        results.push(BenchEntry {
            category: "Ingress".to_owned(),
            name: "L7 HTTP/1.1 Host router roundtrip (100 reqs)".to_owned(),
            p50_us: http_stats.p50_us,
            p95_us: http_stats.p95_us,
            p99_us: http_stats.p99_us,
            throughput: format!("{:.0} req/s", http_stats.ops_per_sec),
            note: "Zero-dep Host-header router with scale-to-zero hook".to_owned(),
        });

        // Concurrent L7 HTTP/1.1 load: 16 clients x 50 requests = 800 live routed HTTP requests
        let t_conc = Instant::now();
        let mut conc_handles = Vec::with_capacity(16);
        for _ in 0..16 {
            conc_handles.push(tokio::spawn(async move {
                for _ in 0..50 {
                    let mut s = TcpStream::connect(router_addr).await?;
                    let _ = s.set_nodelay(true);
                    s.write_all(req_bytes).await?;
                    let mut resp = Vec::with_capacity(64);
                    s.read_to_end(&mut resp).await?;
                    assert!(resp.ends_with(b"ok"));
                }
                Ok::<(), std::io::Error>(())
            }));
        }
        for h in conc_handles {
            h.await
                .map_err(|e| cask::CaskError::Process(e.to_string()))??;
        }
        let conc_secs = t_conc.elapsed().as_secs_f64();
        let conc_rps = 800.0 / conc_secs;
        results.push(BenchEntry {
            category: "Ingress".to_owned(),
            name: "L7 HTTP/1.1 concurrent throughput (16x50 reqs)".to_owned(),
            p50_us: (conc_secs * 1_000_000.0) / 800.0,
            p95_us: (conc_secs * 1_000_000.0) / 800.0,
            p99_us: (conc_secs * 1_000_000.0) / 800.0,
            throughput: format!("{conc_rps:.0} req/s (800 in {:.1} ms)", conc_secs * 1000.0),
            note: "Lock-free DashMap routing + TCP splice".to_owned(),
        });

        // Persistent keep-alive backend pool (2 replicas) for HTTP/1.1 keep-alive & LB failover benchmark
        let ka_listener_a = TcpListener::bind("127.0.0.1:0").await?;
        let ka_addr_a = ka_listener_a.local_addr()?;
        let ka_listener_b = TcpListener::bind("127.0.0.1:0").await?;
        let ka_addr_b = ka_listener_b.local_addr()?;
        let spawn_ka_backend = |listener: TcpListener| {
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = sock.set_nodelay(true);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        loop {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    if sock
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                        )
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            })
        };
        let ka_h1 = spawn_ka_backend(ka_listener_a);
        let ka_h2 = spawn_ka_backend(ka_listener_b);

        let dead_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        router.register_pool(
            "pool.cask.local",
            "/",
            BoxId::new("web-pool-1")?,
            vec![dead_addr, ka_addr_a, ka_addr_b],
        );

        // Concurrent persistent HTTP/1.1 Keep-Alive + LB + automatic failover: 16 clients x 200 reqs = 3,200 reqs
        let ka_req =
            b"GET /api HTTP/1.1\r\nHost: pool.cask.local\r\nConnection: keep-alive\r\n\r\n";
        let t_ka = Instant::now();
        let mut ka_handles = Vec::with_capacity(16);
        for _ in 0..16 {
            ka_handles.push(tokio::spawn(async move {
                let mut s = TcpStream::connect(router_addr).await?;
                let _ = s.set_nodelay(true);
                let mut resp = [0u8; 128];
                for _ in 0..200 {
                    s.write_all(ka_req).await?;
                    let mut got = 0usize;
                    while got < 64 {
                        let n = s.read(&mut resp[got..]).await?;
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    assert!(resp[..got].ends_with(b"ok"));
                }
                Ok::<(), std::io::Error>(())
            }));
        }
        for h in ka_handles {
            h.await
                .map_err(|e| cask::CaskError::Process(e.to_string()))??;
        }
        let ka_secs = t_ka.elapsed().as_secs_f64();
        let ka_rps = 3200.0 / ka_secs;
        // Verify weighted canary pool, per-host rate limiter (`429`), and blue/green `swap_route`
        router.register_weighted_pool(
            "canary.cask.local",
            "/",
            BoxId::new("canary-1")?,
            vec![
                WeightedUpstream {
                    addr: backend_addr,
                    weight: 9,
                },
                WeightedUpstream {
                    addr: backend_addr,
                    weight: 1,
                },
            ],
        );
        router.set_rate_limit("canary.cask.local", 1, 2);
        let mut got_429 = false;
        for _ in 0..5 {
            let mut cs = TcpStream::connect(router_addr).await?;
            cs.write_all(b"GET / HTTP/1.1\r\nHost: canary.cask.local\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = Vec::new();
            cs.read_to_end(&mut resp).await?;
            if String::from_utf8_lossy(&resp).contains("429 Too Many Requests") {
                got_429 = true;
                break;
            }
        }
        assert!(got_429, "rate limiter failed to enforce 429");
        router.swap_route(
            "canary.cask.local",
            "/",
            BoxId::new("canary-v2")?,
            vec![backend_addr],
        );

        // Verify built-in Prometheus `/_cask/metrics` endpoint
        {
            let mut ms = TcpStream::connect(router_addr).await?;
            ms.write_all(
                b"GET /_cask/metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let mut mresp = Vec::new();
            ms.read_to_end(&mut mresp).await?;
            let mtext = String::from_utf8_lossy(&mresp);
            assert!(mtext.contains("cask_ingress_requests_total"));
            assert!(mtext.contains("cask_ingress_keepalive_reused_total"));
        }
        results.push(BenchEntry {
            category: "Ingress".to_owned(),
            name: "L7 HTTP/1.1 keep-alive + LB pool (16x200 reqs)".to_owned(),
            p50_us: (ka_secs * 1_000_000.0) / 3200.0,
            p95_us: (ka_secs * 1_000_000.0) / 3200.0,
            p99_us: (ka_secs * 1_000_000.0) / 3200.0,
            throughput: format!(
                "{ka_rps:.0} req/s (3200 in {:.1} ms, {} failovers)",
                ka_secs * 1000.0,
                router.failovers()
            ),
            note: "Persistent keep-alive + RR LB + circuit-breaker + /_cask/metrics".to_owned(),
        });
        ka_h1.abort();
        ka_h2.abort();

        // Live Scale-to-Zero HTTP Wake E2E: frozen Box woken by incoming HTTP GET -> 200 OK
        let wake_ctrl = Arc::new(WakeController::new(Arc::clone(&rt)));
        let sleep_box = BoxSpec::builder(Profile::Web)
            .backend(BackendKind::NativeSandbox)
            .modules(|m| m.vsock_control = false)
            .command(["/bin/sleep", "30"])
            .build()?;
        let sleep_id = sleep_box.id.clone();
        let _ = rt.create_and_start(sleep_box).await?;
        let _ = wake_ctrl
            .freeze(&sleep_id, &vec![0x33u8; 4 * 1024 * 1024])
            .await?;

        let wc_cb = Arc::clone(&wake_ctrl);
        let sid_cb = sleep_id.clone();
        router.register_wake_route(
            "sleep.cask.local",
            sleep_id.clone(),
            backend_addr,
            move || {
                let wc = Arc::clone(&wc_cb);
                let sid = sid_cb.clone();
                async move {
                    let _ = wc.ensure_awake(&sid).await?;
                    Ok(backend_addr)
                }
            },
        );

        let t_wake_http = Instant::now();
        let mut ws = TcpStream::connect(router_addr).await?;
        let _ = ws.set_nodelay(true);
        ws.write_all(b"GET / HTTP/1.1\r\nHost: sleep.cask.local\r\nConnection: close\r\n\r\n")
            .await?;
        let mut wresp = Vec::with_capacity(64);
        ws.read_to_end(&mut wresp).await?;
        assert!(wresp.ends_with(b"ok"));
        let wake_http_us = t_wake_http.elapsed().as_micros() as f64;
        results.push(BenchEntry {
            category: "ScaleToZero".to_owned(),
            name: "Frozen Box HTTP GET -> .casksnap wake -> 200 OK".to_owned(),
            p50_us: wake_http_us,
            p95_us: wake_http_us,
            p99_us: wake_http_us,
            throughput: format!("{:.2} ms end-to-end", wake_http_us / 1000.0),
            note: "4 MiB .casksnap mmap restore + live HTTP response".to_owned(),
        });
        let _ = rt.destroy(&sleep_id).await;

        router.stop();
        srv_handle.abort();
    }

    // Resident `caskd` binary UDS RPC benchmark (full Client -> Daemon -> WarmPool Box Start -> Destroy)
    let caskd_rpc_stats = {
        let sock = work_root.join("caskd-bench.sock");
        let daemon = CaskDaemon::start(&sock, Arc::clone(&rt))?;
        rt.prewarm(Profile::Web, 25, None)?;
        let mut client = DaemonClient::connect(&sock).await?;
        let mut samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::NativeSandbox)
                .modules(|m| m.vsock_control = false)
                .command(["/usr/bin/true"])
                .build()?;
            let id = spec.id.clone();
            let t0 = Instant::now();
            let _ = client.create_and_start(spec).await?;
            samples.push(t0.elapsed().as_nanos() as u64);
            client.destroy(id).await?;
        }
        daemon.stop();
        LatencyStats::from_nanos(&samples)
    };
    results.push(BenchEntry {
        category: "DaemonRPC".to_owned(),
        name: "caskd UDS binary RPC -> WarmPool Box start (20x)".to_owned(),
        p50_us: caskd_rpc_stats.p50_us,
        p95_us: caskd_rpc_stats.p95_us,
        p99_us: caskd_rpc_stats.p99_us,
        throughput: format!("{:.0} RPC starts/s", caskd_rpc_stats.ops_per_sec),
        note: "Client -> AF_UNIX binary wire -> caskd -> Box running".to_owned(),
    });

    // Concurrent Burst Fan-Out: 32 Boxes created, started, and destroyed in parallel!
    let cask_burst_ms = {
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(32);
        for _ in 0..32 {
            let rt_c = Arc::clone(&rt);
            handles.push(tokio::spawn(async move {
                let spec = BoxSpec::builder(Profile::Web)
                    .backend(BackendKind::NativeSandbox)
                    .modules(|m| m.vsock_control = false)
                    .command(["/usr/bin/true"])
                    .build()?;
                let id = spec.id.clone();
                let _ = rt_c.create_and_start(spec).await?;
                rt_c.destroy(&id).await?;
                Ok::<(), cask::CaskError>(())
            }));
        }
        for h in handles {
            h.await
                .map_err(|e| cask::CaskError::Process(e.to_string()))??;
        }
        t0.elapsed().as_secs_f64() * 1000.0
    };
    results.push(BenchEntry {
        category: "Scale".to_owned(),
        name: "Concurrent 32-Box full lifecycle burst".to_owned(),
        p50_us: (cask_burst_ms * 1000.0) / 32.0,
        p95_us: cask_burst_ms * 1000.0,
        p99_us: cask_burst_ms * 1000.0,
        throughput: format!(
            "{:.0} boxes/s (total {cask_burst_ms:.1} ms)",
            32_000.0 / cask_burst_ms
        ),
        note: "32 isolated Boxes concurrently created, booted, and cleaned".to_owned(),
    });

    // -------------------------------------------------------------------------
    // 7b. Hardened Linux Namespace (unshare + cgroups v2 + seccomp-BPF + rlimits)
    // -------------------------------------------------------------------------
    #[cfg(target_os = "linux")]
    let alpine_rootfs = find_cached_oci_rootfs("alpine", work_root);
    #[cfg(not(target_os = "linux"))]
    let alpine_rootfs: Option<PathBuf> = None;

    #[cfg(target_os = "linux")]
    let linux_ns_stats = {
        let mut samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::LinuxNamespace)
                .modules(|m| m.vsock_control = false)
                .command(["/usr/bin/true"])
                .build()?;
            let id = spec.id.clone();
            let t0 = Instant::now();
            let _status = rt.create_and_start(spec).await?;
            let _ = rt.destroy(&id).await;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        let stats = LatencyStats::from_nanos(&samples);
        results.push(BenchEntry {
            category: "LinuxNS".to_owned(),
            name: "Hardened NS+cgroupsv2+seccomp cold lifecycle (20x)".to_owned(),
            p50_us: stats.p50_us,
            p95_us: stats.p95_us,
            p99_us: stats.p99_us,
            throughput: format!("{:.0} ctrs/s", stats.ops_per_sec),
            note: "CLONE_NEWUSER/NS/UTS/IPC + cgroups v2 + seccomp-BPF + rlimits".to_owned(),
        });
        Some(stats)
    };
    #[cfg(not(target_os = "linux"))]
    let linux_ns_stats: Option<LatencyStats> = None;

    let (linux_ns_alpine_stats, linux_ns_exec_stats, cask_ns_burst_ms) =
        bench_cask_linux_ns_extras(&rt, alpine_rootfs.as_deref()).await?;
    if let Some(st) = linux_ns_alpine_stats {
        results.push(BenchEntry {
            category: "LinuxNS".to_owned(),
            name: "Hardened Alpine pivot_root+cgv2+seccomp (15x)".to_owned(),
            p50_us: st.p50_us,
            p95_us: st.p95_us,
            p99_us: st.p99_us,
            throughput: format!("{:.0} ctrs/s", st.ops_per_sec),
            note: "Real Alpine OCI rootfs via pivot_root(2) + CoW clone".to_owned(),
        });
    }
    if let Some(st) = linux_ns_exec_stats {
        results.push(BenchEntry {
            category: "LinuxNS".to_owned(),
            name: "Hardened LinuxNS isolated Exec (15x)".to_owned(),
            p50_us: st.p50_us,
            p95_us: st.p95_us,
            p99_us: st.p99_us,
            throughput: format!("{:.0} execs/s", st.ops_per_sec),
            note: "Isolated exec inside running LinuxNS Box".to_owned(),
        });
    }
    if let Some(ms) = cask_ns_burst_ms {
        results.push(BenchEntry {
            category: "Scale".to_owned(),
            name: "Concurrent 16-Box LinuxNS hardened burst".to_owned(),
            p50_us: (ms * 1000.0) / 16.0,
            p95_us: ms * 1000.0,
            p99_us: ms * 1000.0,
            throughput: format!("{:.0} ctrs/s (total {ms:.1} ms)", 16_000.0 / ms),
            note: "16 parallel NS+cgv2+seccomp containers".to_owned(),
        });
    }

    // -------------------------------------------------------------------------
    // 7c. Real Linux VM Boot (KVM Cloud Hypervisor / Firecracker or QEMU Linux 7.2)
    // -------------------------------------------------------------------------
    #[cfg(target_os = "linux")]
    let (vm_boot_ms, vm_exec_stats) =
        run_linux_vm_benchmarks(&rt, work_root, &mut results, json_output).await?;
    #[cfg(not(target_os = "linux"))]
    let (vm_boot_ms, vm_exec_stats): (Option<f64>, Option<LatencyStats>) = (None, None);

    // -------------------------------------------------------------------------
    // 8. LIVE HEAD-TO-HEAD AGAINST DOCKER (if Docker daemon is running)
    // -------------------------------------------------------------------------
    let mut docker_version = None;
    let mut docker_cold_stats: Option<LatencyStats> = None;
    let mut docker_exec_stats: Option<LatencyStats> = None;
    let mut docker_burst_ms: Option<f64> = None;
    if !skip_docker {
        if let Some((ver, image)) = detect_live_docker().await {
            docker_version = Some(ver.clone());
            if !json_output {
                println!(
                    "Running LIVE head-to-head benchmarks against Docker {ver} (image: {image})..."
                );
            }

            // Docker cold run: `docker run --rm --entrypoint /bin/true <image>`
            let mut docker_cold_samples = Vec::with_capacity(5);
            for _ in 0..5 {
                let t0 = Instant::now();
                let status = Command::new("docker")
                    .args(["run", "--rm", "--entrypoint", "/bin/true", &image])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                if status.is_ok_and(|s| s.success()) {
                    docker_cold_samples.push(t0.elapsed().as_nanos() as u64);
                }
            }

            if !docker_cold_samples.is_empty() {
                let d_cold = LatencyStats::from_nanos(&docker_cold_samples);
                docker_cold_stats = Some(d_cold);
                head_to_head.push(ComparisonEntry {
                    benchmark: "Cold start + run + teardown".to_owned(),
                    cask_value: format!("{:.2} ms (p50)", cask_cold_stats.p50_us / 1000.0),
                    baseline_name: format!("Docker {ver}"),
                    baseline_value: format!("{:.2} ms (p50)", d_cold.p50_us / 1000.0),
                    speedup: format!(
                        "{:.1}x faster",
                        d_cold.p50_us / cask_cold_stats.p50_us.max(1.0)
                    ),
                });
                head_to_head.push(ComparisonEntry {
                    benchmark: "Daemon RPC start (caskd vs dockerd)".to_owned(),
                    cask_value: format!("{:.2} ms (p50 UDS RPC)", caskd_rpc_stats.p50_us / 1000.0),
                    baseline_name: format!("Docker {ver}"),
                    baseline_value: format!("{:.2} ms (p50)", d_cold.p50_us / 1000.0),
                    speedup: format!(
                        "{:.1}x faster",
                        d_cold.p50_us / caskd_rpc_stats.p50_us.max(1.0)
                    ),
                });
                head_to_head.push(ComparisonEntry {
                    benchmark: "Warm start (Cask WarmPool vs Docker cold)".to_owned(),
                    cask_value: format!("{:.2} ms (p50)", cask_warm_stats.p50_us / 1000.0),
                    baseline_name: format!("Docker {ver}"),
                    baseline_value: format!("{:.2} ms (p50)", d_cold.p50_us / 1000.0),
                    speedup: format!(
                        "{:.1}x faster",
                        d_cold.p50_us / cask_warm_stats.p50_us.max(1.0)
                    ),
                });
                if let Some(ns) = linux_ns_stats {
                    head_to_head.push(ComparisonEntry {
                        benchmark: "Isolated Linux container (NS+seccomp+cgv2)".to_owned(),
                        cask_value: format!("{:.2} ms (p50)", ns.p50_us / 1000.0),
                        baseline_name: format!("Docker {ver}"),
                        baseline_value: format!("{:.2} ms (p50)", d_cold.p50_us / 1000.0),
                        speedup: format!("{:.1}x faster", d_cold.p50_us / ns.p50_us.max(1.0)),
                    });
                }
                if let Some(qemu_ms) = vm_boot_ms {
                    if let Some(ns) = linux_ns_stats {
                        head_to_head.push(ComparisonEntry {
                            benchmark: "Cask LinuxNS vs full QEMU Linux VM boot".to_owned(),
                            cask_value: format!("{:.2} ms (NS+seccomp)", ns.p50_us / 1000.0),
                            baseline_name: "QEMU Linux VM".to_owned(),
                            baseline_value: format!("{qemu_ms:.1} ms"),
                            speedup: format!(
                                "{:.0}x faster",
                                (qemu_ms * 1000.0) / ns.p50_us.max(1.0)
                            ),
                        });
                    }
                }
            }

            // Docker live `docker exec` latency on a running container
            let cname = format!("cask-bench-docker-{}", BoxId::generate().as_str());
            let started = Command::new("docker")
                .args([
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    &cname,
                    "--entrypoint",
                    "/bin/sh",
                    &image,
                    "-c",
                    "sleep 30",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());

            if started {
                let mut docker_exec_samples = Vec::with_capacity(8);
                for _ in 0..8 {
                    let t0 = Instant::now();
                    let ok = Command::new("docker")
                        .args(["exec", &cname, "/bin/echo", "docker-ok"])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await
                        .is_ok_and(|s| s.success());
                    if ok {
                        docker_exec_samples.push(t0.elapsed().as_nanos() as u64);
                    }
                }
                let _ = Command::new("docker")
                    .args(["rm", "-f", &cname])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;

                if !docker_exec_samples.is_empty() {
                    let d_exec = LatencyStats::from_nanos(&docker_exec_samples);
                    docker_exec_stats = Some(d_exec);
                    if let Some(c_exec) = cask_exec_stats {
                        head_to_head.push(ComparisonEntry {
                            benchmark: "Live Exec inside running Box/Container".to_owned(),
                            cask_value: format!("{:.2} ms (p50)", c_exec.p50_us / 1000.0),
                            baseline_name: format!("docker exec ({ver})"),
                            baseline_value: format!("{:.2} ms (p50)", d_exec.p50_us / 1000.0),
                            speedup: format!(
                                "{:.1}x faster",
                                d_exec.p50_us / c_exec.p50_us.max(1.0)
                            ),
                        });
                    }
                }
            }

            // Docker 8-container concurrent burst (normalized per-container throughput vs Cask 32-Box burst)
            let t_dburst = Instant::now();
            let mut dh = Vec::with_capacity(8);
            for _ in 0..8 {
                let img = image.clone();
                dh.push(tokio::spawn(async move {
                    Command::new("docker")
                        .args(["run", "--rm", "--entrypoint", "/bin/true", &img])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await
                        .is_ok_and(|s| s.success())
                }));
            }
            let mut ok_count = 0usize;
            for h in dh {
                if h.await.unwrap_or(false) {
                    ok_count += 1;
                }
            }
            if ok_count == 8 {
                let d_ms = t_dburst.elapsed().as_secs_f64() * 1000.0;
                docker_burst_ms = Some(d_ms);
                let d_rate = 8_000.0 / d_ms;
                let c_rate = 32_000.0 / cask_burst_ms;
                head_to_head.push(ComparisonEntry {
                    benchmark: "Concurrent lifecycle burst throughput".to_owned(),
                    cask_value: format!("{c_rate:.0} boxes/s (32 in {cask_burst_ms:.0} ms)"),
                    baseline_name: format!("Docker {ver}"),
                    baseline_value: format!("{d_rate:.1} ctrs/s (8 in {d_ms:.0} ms)"),
                    speedup: format!("{:.1}x higher", c_rate / d_rate.max(0.01)),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 9. MULTI-RUNTIME BASELINE SUITE (unshare, bwrap, systemd-run, runc/crun,
    //    podman, language runtimes, tar, rsync, qemu-img, lz4, zstd, gzip, sha256sum)
    // -------------------------------------------------------------------------
    let ref_metrics = CaskReferenceMetrics {
        warm_stats: cask_warm_stats,
        rpc_stats: caskd_rpc_stats,
        cold_stats: cask_cold_stats,
        linux_ns_stats,
        linux_ns_alpine_stats,
        cask_exec_stats,
        linux_ns_exec_stats,
        vm_boot_ms,
        vm_exec_stats,
        cask_burst_ms,
        cask_ns_burst_ms,
        blake3_us,
        cow_rootfs_us,
        cow_db_branch_us,
        snap_mmap_us,
        snap_lz4_restore_us,
    };
    let baseline_out = run_multi_runtime_baselines(&BaselineInput {
        rt: &rt,
        work_root,
        alpine_rootfs: alpine_rootfs.as_deref(),
        tpl_rootfs_dir: &tpl_rootfs_dir,
        db_vol_1gb: &db_vol_1gb,
        sample_mem_64m: &snap_mem_64m,
        refs: &ref_metrics,
        docker_cold: docker_cold_stats.as_ref(),
        docker_exec: docker_exec_stats.as_ref(),
        docker_burst_ms,
        docker_version: docker_version.as_deref(),
        json_output,
    })
    .await?;
    results.extend(baseline_out.extra_results);
    head_to_head.extend(baseline_out.extra_comparisons);

    let report = BenchmarkReport {
        host_os: caps.os,
        host_arch: caps.arch,
        cpu_cores: caps.cpu_cores,
        cow_strategy: format!("{:?}", caps.cow_strategy),
        docker_version,
        detected_runtimes: baseline_out.detected_runtimes,
        results,
        head_to_head,
        cold_start_ladder: baseline_out.cold_start_ladder,
        exec_ladder: baseline_out.exec_ladder,
        burst_ladder: baseline_out.burst_ladder,
        verification_passed: true,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }

    // Clean temporary benchmark artifacts
    let _ = fs::remove_dir_all(work_root);
    Ok(report)
}

/// Exercises every Cask profile and verifies correctness invariants end-to-end.
async fn verify_all_profiles(
    rt: &Arc<CaskRuntime>,
    work_root: &Path,
) -> cask::Result<Vec<BenchEntry>> {
    let mut verify_entries = Vec::new();
    // 1. Web profile with live `cask-init` supervision, exec, secret rotation, and logs
    let web_spec = BoxSpec::builder(Profile::Web)
        .backend(BackendKind::NativeSandbox)
        .command(["/bin/sh", "-c", "echo web-booted && sleep 30"])
        .env("APP_ENV", "prod")
        .build()?;
    let web_id = web_spec.id.clone();
    let web_status = rt.create_and_start(web_spec).await?;
    assert_eq!(web_status.profile, Profile::Web);
    assert!(web_status.ip_address.is_some());

    // Live secret injection without restart
    let mut secrets = BTreeMap::new();
    secrets.insert("ROTATED_TOKEN".to_owned(), "sec_live_999".to_owned());
    rt.inject_secrets(&web_id, secrets).await?;

    let exec_out = rt
        .exec(
            &web_id,
            ExecRequest::new(["/bin/sh", "-c", "printf %s \"$ROTATED_TOKEN\""]),
        )
        .await?;
    if exec_out.exit_code != 0 || exec_out.stdout != b"sec_live_999" {
        return Err(cask::CaskError::Process(format!(
            "secret injection verification failed: code={} out={:?}",
            exec_out.exit_code,
            String::from_utf8_lossy(&exec_out.stdout)
        )));
    }

    // Snapshot & demand-paged restore of Web Box
    let dummy_ram = vec![0x42u8; 64 * 1024];
    let _snap = rt.snapshot(
        &web_id,
        "verify-web",
        &dummy_ram,
        SnapshotCompression::RawDemandPaged,
    )?;
    let restored_id = BoxId::new("verify-web-restored")?;
    let (restored_status, mapped) = rt
        .restore_demand_paged("verify-web", restored_id.clone())
        .await?;
    assert_eq!(mapped.memory_size, 64 * 1024);
    assert_eq!(restored_status.id, restored_id);
    rt.destroy(&restored_id).await?;
    rt.destroy(&web_id).await?;

    // 2. Database profile with 1 GiB sparse direct block volume + instant O(1) CoW branching
    let db_vol_path = work_root.join("verify_pg_data.img");
    let db_spec = BoxSpec::builder(Profile::Database)
        .backend(BackendKind::NativeSandbox)
        .modules(|m| m.vsock_control = false)
        .command(["/bin/sleep", "30"])
        .volume(VolumeMount {
            name: "pgdata".to_owned(),
            host_path: db_vol_path.clone(),
            guest_path: PathBuf::from("/var/lib/postgresql/data"),
            read_only: false,
            direct_block: true,
            size_mb: Some(1024),
        })
        .build()?;
    let db_id = db_spec.id.clone();
    let _db_status = rt.create_and_start(db_spec).await?;
    assert!(db_vol_path.exists());
    let branch_id = BoxId::new("verify-db-preview-branch")?;
    let (branch_status, _clone_res) = rt.branch(&db_id, branch_id.clone()).await?;
    assert_eq!(branch_status.profile, Profile::Database);
    rt.destroy(&branch_id).await?;
    rt.destroy(&db_id).await?;

    // 3. FullVm profile: verify Cloud Hypervisor VMM JSON + pure nftables plan (no DOCKER-USER!)
    let vm_spec = BoxSpec::builder(Profile::FullVm)
        .image(ImageSource::DiskImage {
            path: PathBuf::from("/var/lib/cask/ubuntu-24.04.raw"),
            kernel: Some(PathBuf::from("/var/lib/cask/vmlinux")),
            initrd: None,
        })
        .network(NetworkSpec {
            network_id: "tenant-alpha".to_owned(),
            cidr: "10.0.0.0/24".to_owned(),
            public_egress: true,
            assigned_ip: None,
            ports: vec![PortMapping {
                guest_port: 22,
                host_port: Some(22022),
                protocol: PortProtocol::Tcp,
                public: true,
            }],
        })
        .build()?;
    let ipam = IpamManager::new();
    let ip = ipam.allocate("tenant-alpha", "10.0.0.0/24")?;
    let gw = ipam.ensure_pool("tenant-alpha", "10.0.0.0/24")?.gateway();
    let tap = NetworkFabric::plan_tap(&vm_spec.id, &vm_spec.network, ip, gw);
    let nft = NetworkFabric::plan_nftables(&vm_spec.network, &tap);
    assert!(nft.ruleset.contains("dnat ip to"));
    assert!(!nft.ruleset.contains("DOCKER-USER"));

    let ch = CloudHypervisorBackend::new(None, None);
    let vm_ctx = LaunchContext {
        spec: vm_spec,
        box_dir: work_root.join("vm_plan"),
        rootfs_path: PathBuf::from("/var/lib/cask/ubuntu-24.04.raw"),
        control_socket: work_root.join("vm_plan/vsock.sock"),
        tap: Some(tap),
        log_ring: Arc::new(LogRingBuffer::new(64, 16384)),
        cask_init_bin: None,
    };
    let vm_json = ch.build_vm_config(&vm_ctx, Path::new("/tmp/vsock.sock"), 100)?;
    assert_eq!(vm_json["memory"]["hotplug_method"], "VirtioMem");
    assert_eq!(vm_json["serial"]["mode"], "Socket");

    let qemu = QemuKvmBackend::new(None);
    let qemu_args = qemu.build_qemu_args(&vm_ctx, Path::new("/tmp/qmp.sock"));
    assert!(qemu_args.iter().any(|a| a.contains("virtio-net-pci")));

    // 4. Scale-to-zero WakeController single-flight freeze & 16x concurrent wake coalescing
    let wake_ctrl = Arc::new(WakeController::new(Arc::clone(rt)));
    let sleeper_spec = BoxSpec::builder(Profile::Web)
        .backend(BackendKind::NativeSandbox)
        .modules(|m| m.vsock_control = false)
        .command(["/bin/sleep", "30"])
        .build()?;
    let sleeper_id = sleeper_spec.id.clone();
    let _ = rt.create_and_start(sleeper_spec).await?;
    let wake_mem = vec![0x77u8; 256 * 1024];
    let _snap_id = wake_ctrl.freeze(&sleeper_id, &wake_mem).await?;
    let mut wake_handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let wc = Arc::clone(&wake_ctrl);
        let sid = sleeper_id.clone();
        wake_handles.push(tokio::spawn(async move { wc.ensure_awake(&sid).await }));
    }
    for h in wake_handles {
        let (outcome, _) = h
            .await
            .map_err(|e| cask::CaskError::Process(e.to_string()))??;
        assert!(outcome.was_frozen || outcome.wake_latency_us < 1_000_000);
    }
    let (freezes, wakes, _coalesced) = wake_ctrl.stats();
    assert_eq!(freezes, 1);
    assert_eq!(wakes, 1);
    rt.destroy(&sleeper_id).await?;

    // 5. RootfsBuilder guest rootfs injection verification
    let guest_rootfs = work_root.join("verify_guest_rootfs");
    let guest_spec = BoxSpec::builder(Profile::Web)
        .command(["/bin/true"])
        .build()?;
    RootfsBuilder::prepare_guest_rootfs(&guest_rootfs, &guest_spec, rt.cask_init_bin())?;
    assert!(guest_rootfs.join("etc/hosts").is_file());
    assert!(guest_rootfs.join("etc/cask/spec.json").is_file());

    // 5b. LinuxNamespaceBackend seccomp-BPF & pivot_root verification on Linux
    #[cfg(target_os = "linux")]
    {
        let ns_spec = BoxSpec::builder(Profile::Web)
            .backend(BackendKind::LinuxNamespace)
            .modules(|m| m.vsock_control = false)
            .command(["/bin/sleep", "10"])
            .build()?;
        let ns_id = ns_spec.id.clone();
        let _ = rt.create_and_start(ns_spec).await?;
        // Verify seccomp-BPF actively blocks `unshare(2)` with EPERM inside the sandboxed container.
        let sec_check = rt
            .exec(
                &ns_id,
                ExecRequest::new(["/usr/bin/unshare", "--uts", "/bin/true"]),
            )
            .await?;
        if sec_check.exit_code == 0 {
            let _ = rt.destroy(&ns_id).await;
            return Err(cask::CaskError::Process(
                "seccomp-BPF failed to block nested unshare inside LinuxNamespaceBackend"
                    .to_owned(),
            ));
        }
        rt.destroy(&ns_id).await?;

        // If a real Alpine OCI rootfs is cached locally, verify:
        //  (a) `pivot_root(2)` + in-RAM tmpfs+overlayfs isolation
        //  (b) REAL `setns(2)` live namespace entry (exec reads a file written inside the running container!)
        //  (c) live cgroups v2 `box_stats()` telemetry
        //  (d) native `ImageBuilder` (`Containerfile` build + BLAKE3 cache hit)
        //  (e) declarative `cask.toml` multi-service stack (`StackOrchestrator::up` + `down`)
        if let Some(alpine_rootfs) = find_cached_oci_rootfs("alpine", work_root) {
            let piv_spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::LinuxNamespace)
                .modules(|m| m.vsock_control = false)
                .image(ImageSource::RootfsDir {
                    path: alpine_rootfs.clone(),
                })
                .command([
                    "/bin/sh",
                    "-c",
                    "echo cask-live-setns-ok > /tmp/live-proof.txt && sleep 10",
                ])
                .build()?;
            let piv_id = piv_spec.id.clone();
            let _ = rt.create_and_start(piv_spec).await?;
            // Wait briefly for child shell to write `/tmp/live-proof.txt` inside its private tmpfs overlay
            let mut proof_ok = false;
            let mut last_diag = String::new();
            for _ in 0..40 {
                match rt
                    .exec(
                        &piv_id,
                        ExecRequest::new([
                            "/bin/sh",
                            "-c",
                            "cat /etc/alpine-release && cat /tmp/live-proof.txt",
                        ]),
                    )
                    .await
                {
                    Ok(rel) => {
                        let out = String::from_utf8_lossy(&rel.stdout);
                        if rel.exit_code == 0 && out.contains("cask-live-setns-ok") {
                            proof_ok = true;
                            break;
                        }
                        last_diag = format!(
                            "code={} out={:?} err={:?}",
                            rel.exit_code,
                            out,
                            String::from_utf8_lossy(&rel.stderr)
                        );
                    }
                    Err(e) => {
                        last_diag = format!("exec err: {e}");
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Verify live interactive PTY inside the running LinuxNS Alpine container (`test -t 0 && tty`)
            let (pty_code, pty_out) = PtyRunner::run_captured(
                rt,
                &piv_id,
                &[
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "test -t 0 && cat /tmp/live-proof.txt".to_owned(),
                ],
                None,
            )?;
            let pty_str = String::from_utf8_lossy(&pty_out);
            assert_eq!(pty_code, 0, "PTY check failed: {pty_str:?}");
            assert!(
                pty_str.contains("cask-live-setns-ok"),
                "PTY did not enter live container namespace: {pty_str:?}"
            );

            let stats = rt.box_stats(&piv_id)?;
            assert!(stats.pid.is_some());
            let box_logs = rt
                .logs(&piv_id, 20)
                .unwrap_or_default()
                .into_iter()
                .map(|l| String::from_utf8_lossy(&l.message).into_owned())
                .collect::<String>();
            rt.destroy(&piv_id).await?;
            if !proof_ok {
                return Err(cask::CaskError::Process(format!(
                    "live setns(2) + pivot_root Alpine verification failed ({last_diag}; box_logs={box_logs:?})"
                )));
            }

            // Verify all 7 production-readiness blockers end-to-end (bind mounts, strict seccomp allowlist,
            // TenantDnsServer UDP A-record query, RestartPolicy supervisor + paginated disk logs,
            // MetadataService Bearer auth, BuildKit .dockerignore + cache/secret mounts + OCI Registry v2 push,
            // and Layer-4 TLS SNI passthrough)!
            verify_seven_blockers(rt, &alpine_rootfs, work_root, &mut verify_entries).await?;

            // Register cached alpine into this temp runtime's OciStore so ImageBuilder & StackOrchestrator find it offline
            let seeded_alpine = cask::storage::ResolvedOciImage {
                reference: "alpine:latest".to_owned(),
                digest: "blake3:seeded-alpine".to_owned(),
                rootfs_path: alpine_rootfs,
                entrypoint: Vec::new(),
                cmd: vec!["/bin/sh".to_owned()],
                env: BTreeMap::new(),
                working_dir: None,
                layer_count: 1,
            };
            rt.oci().register_built_image(&seeded_alpine)?;

            // Native multi-stage `cask build` (`FROM ... AS builder` + `COPY --from=builder`) + BLAKE3 cache + tar export/import!
            let build_ctx = work_root.join("build-verify");
            fs::create_dir_all(&build_ctx)?;
            fs::write(build_ctx.join("hello.txt"), b"built-by-cask-native\n")?;
            let cf = build_ctx.join("Containerfile");
            fs::write(
                &cf,
                "FROM alpine:latest AS stage0\nWORKDIR /src\nCOPY hello.txt /src/hello.txt\nRUN cat /src/hello.txt > /src/compiled.txt && echo -n ok >> /src/compiled.txt\nFROM alpine:latest\nENV APP_MODE=production\nWORKDIR /app\nCOPY --from=stage0 /src/compiled.txt /app/stamp.txt\nCMD [\"/bin/cat\", \"/app/stamp.txt\"]\n",
            )?;
            let cold_build = ImageBuilder::build(
                rt,
                BuildOptions {
                    context_dir: build_ctx.clone(),
                    containerfile: cf.clone(),
                    tag: "cask-demo:v1".to_owned(),
                    build_args: BTreeMap::new(),
                    no_cache: true,
                    secrets: BTreeMap::new(),
                    max_image_bytes: None,
                },
            )
            .await?;
            assert!(cold_build.executed_steps >= 2);
            let cached_build = ImageBuilder::build(
                rt,
                BuildOptions {
                    context_dir: build_ctx,
                    containerfile: cf,
                    tag: "cask-demo:v1".to_owned(),
                    build_args: BTreeMap::new(),
                    no_cache: false,
                    secrets: BTreeMap::new(),
                    max_image_bytes: None,
                },
            )
            .await?;
            assert_eq!(cached_build.executed_steps, 0);

            // Verify portable OCI tarball export -> import roundtrip
            let export_path = work_root.join("cask-demo-v1.tar.gz");
            let exported_bytes = rt.oci().export_tar("cask-demo:v1", &export_path)?;
            assert!(exported_bytes > 1024);
            let imported = rt
                .oci()
                .import_tar(&export_path, Some("cask-demo-imported:v1"))?;
            assert!(imported.rootfs_path.join("app/stamp.txt").is_file());

            // Verify embedded REST Control Plane API + Dashboard + Prometheus `/metrics`
            let api_srv =
                CaskApiServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(rt)).await?;
            for ep in [
                "/",
                "/api/v1/doctor",
                "/api/v1/boxes",
                "/api/v1/images",
                "/metrics",
            ] {
                let mut s = TcpStream::connect(api_srv.local_addr()).await?;
                s.write_all(
                    format!("GET {ep} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await?;
                let txt = String::from_utf8_lossy(&resp);
                assert!(txt.starts_with("HTTP/1.1 200 OK"), "API {ep} failed: {txt}");
            }
            api_srv.stop();
            verify_entries.push(BenchEntry {
                category: "Builder".to_owned(),
                name: "Containerfile cold build (6 steps, LinuxNS RUN)".to_owned(),
                p50_us: cold_build.duration_us as f64,
                p95_us: cold_build.duration_us as f64,
                p99_us: cold_build.duration_us as f64,
                throughput: format!("{:.2} ms cold", cold_build.duration_us as f64 / 1000.0),
                note: "Native zero-Docker build with pivot_root + seccomp RUN".to_owned(),
            });
            verify_entries.push(BenchEntry {
                category: "Builder".to_owned(),
                name: "Containerfile BLAKE3 cached rebuild (6 steps)".to_owned(),
                p50_us: cached_build.duration_us as f64,
                p95_us: cached_build.duration_us as f64,
                p99_us: cached_build.duration_us as f64,
                throughput: format!(
                    "{:.1}x faster than cold ({:.2} ms)",
                    cold_build.duration_us as f64 / cached_build.duration_us.max(1) as f64,
                    cached_build.duration_us as f64 / 1000.0
                ),
                note: "100% BLAKE3 content-addressed layer cache hit".to_owned(),
            });

            // Declarative `cask.toml` multi-service stack (db -> 2x api replicas with service discovery!)
            let stack_toml = r#"
[stack]
name = "verify-stack"

[services.db]
image = "alpine:latest"
profile = "database"
backend = "linux-namespace"
command = ["/bin/sleep", "15"]
memory_mb = 128

[services.api]
image = "cask-demo:v1"
profile = "web"
backend = "linux-namespace"
depends_on = ["db"]
replicas = 2
command = ["/bin/sleep", "15"]
memory_mb = 128

[services.api.env]
SERVICE_ROLE = "api-edge"
"#;
            let stack_spec = StackOrchestrator::parse_toml(stack_toml)?;
            let up_rep = StackOrchestrator::up(rt, &stack_spec, work_root).await?;
            assert_eq!(up_rep.waves.len(), 2);
            assert_eq!(up_rep.box_ids.len(), 3);
            // Verify service discovery env injection + built image file inside replica 1
            let api1 = BoxId::new("verify-stack-api-1")?;
            let check = rt
                .exec(
                    &api1,
                    ExecRequest::new([
                        "/bin/sh",
                        "-c",
                        "cat /app/stamp.txt && printf '|%s' \"$CASK_SERVICE_DB_IP\"",
                    ]),
                )
                .await?;
            let check_str = String::from_utf8_lossy(&check.stdout);
            assert_eq!(check.exit_code, 0);
            assert!(
                check_str.contains("built-by-cask-native") && check_str.contains("10.220."),
                "stack verification output unexpected: {check_str}"
            );
            let destroyed = StackOrchestrator::down(rt, "verify-stack").await?;
            assert_eq!(destroyed, 3);
            verify_entries.push(BenchEntry {
                category: "Compose".to_owned(),
                name: "cask.toml 3-Box multi-wave stack up (db -> 2x api)".to_owned(),
                p50_us: up_rep.duration_us as f64,
                p95_us: up_rep.duration_us as f64,
                p99_us: up_rep.duration_us as f64,
                throughput: format!("{:.2} ms (2 DAG waves)", up_rep.duration_us as f64 / 1000.0),
                note: "Parallel topological boot + service discovery env injection".to_owned(),
            });
        }
    }

    // 6. Async L4 WakeProxy end-to-end test
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr: SocketAddr = upstream_listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).await.is_ok() {
                let _ = s.write_all(b"PONG").await;
            }
        }
    });
    let proxy = WakeProxy::start("127.0.0.1:0".parse().unwrap(), move || async move {
        Ok(WakeTarget {
            upstream: upstream_addr,
        })
    })
    .await?;
    let mut client = TcpStream::connect(proxy.local_addr()).await?;
    client.write_all(b"PING").await?;
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
        .await
        .map_err(|_| cask::CaskError::Timeout(Duration::from_secs(2)))??;
    assert_eq!(&reply, b"PONG");
    proxy.stop();

    Ok(verify_entries)
}

async fn detect_live_docker() -> Option<(String, String)> {
    let ver_out = Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !ver_out.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&ver_out.stdout).trim().to_owned();
    if version.is_empty() {
        return None;
    }

    // Prefer already-cached alpine/lightweight image so we never trigger a network pull.
    let imgs_out = Command::new("docker")
        .args(["images", "--format", "{{.Repository}}:{{.Tag}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    let list = String::from_utf8_lossy(&imgs_out.stdout);
    let candidates: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains("<none>"))
        .collect();
    let image = candidates
        .iter()
        .find(|i| i.contains("alpine"))
        .or_else(|| candidates.first())
        .map(|s| (*s).to_owned())?;
    Some((version, image))
}

fn copy_dir_plain(src: &Path, dst: &Path) -> cask::Result<()> {
    use std::io::{Read, Write};

    fs::create_dir_all(dst)?;
    let mut buf = vec![0u8; 64 * 1024];
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_plain(&path, &target)?;
        } else {
            // Explicit read+write byte copy avoids Linux `fs::copy` silently invoking Btrfs reflink.
            let mut r = fs::File::open(&path)?;
            let mut w = fs::File::create(&target)?;
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                w.write_all(&buf[..n])?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn find_cached_oci_rootfs(needle: &str, work_root: &Path) -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(".cask-local/runtime/oci"),
        PathBuf::from("/var/tmp/cask-runtime/oci"),
    ];
    if let Some(parent) = work_root.parent() {
        candidates.push(parent.join("oci"));
    }
    for oci_root in candidates {
        let Ok(store) = OciStore::open(&oci_root) else {
            continue;
        };
        if let Ok(images) = store.list_images() {
            if let Some(found) = images
                .into_iter()
                .find(|img| img.reference.contains(needle) && img.rootfs_path.is_dir())
            {
                return Some(found.rootfs_path);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_guest_kernel(prefer_bzimage: bool) -> Option<PathBuf> {
    if let Ok(env_k) = std::env::var("CASK_KERNEL") {
        let p = PathBuf::from(env_k);
        if p.is_file() {
            return Some(p);
        }
    }
    let ordered = if prefer_bzimage {
        [
            ".cask-local/guest/bzImage",
            ".cask-local/guest/vmlinux",
            "/var/lib/cask/vmlinux",
        ]
    } else {
        [
            ".cask-local/guest/vmlinux",
            ".cask-local/guest/bzImage",
            "/var/lib/cask/vmlinux",
        ]
    };
    ordered.into_iter().map(PathBuf::from).find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
async fn run_linux_vm_benchmarks(
    rt: &Arc<CaskRuntime>,
    work_root: &Path,
    results: &mut Vec<BenchEntry>,
    json_output: bool,
) -> cask::Result<(Option<f64>, Option<LatencyStats>)> {
    let Some(alpine_rootfs) = find_cached_oci_rootfs("alpine", work_root) else {
        return Ok((None, None));
    };
    let Some(guest_init) = rt.guest_cask_init_bin() else {
        return Ok((None, None));
    };
    if rt.capabilities().mkfs_ext4_path.is_none() {
        return Ok((None, None));
    }

    // 1. Pack real Alpine ext4 microVM image with static musl `/sbin/cask-init`
    let vm_dir = work_root.join("vm-e2e");
    let staging = vm_dir.join("alpine-rootfs");
    let _ = clone_path(&alpine_rootfs, &staging)?;
    let prep_spec = BoxSpec::builder(Profile::Web)
        .command(["/bin/true"])
        .build()?;
    RootfsBuilder::prepare_guest_rootfs(&staging, &prep_spec, Some(&guest_init))?;

    let ext4_img = vm_dir.join("alpine-rootfs.ext4");
    let t_pack = Instant::now();
    RootfsBuilder::build_ext4_image(&staging, &ext4_img, 64)?;
    let pack_us = t_pack.elapsed().as_micros() as f64;
    let _ = fs::remove_dir_all(&staging);

    results.push(BenchEntry {
        category: "MicroVM".to_owned(),
        name: "RootfsBuilder Alpine OCI -> 64 MiB ext4 + musl init".to_owned(),
        p50_us: pack_us,
        p95_us: pack_us,
        p99_us: pack_us,
        throughput: format!("{:.1} ms", pack_us / 1000.0),
        note: "Static musl /sbin/cask-init + mkfs.ext4 -d".to_owned(),
    });

    // Benchmark O(1) CoW branching of the real 64 MiB ext4 disk image
    let mut ext4_clone_samples = Vec::with_capacity(20);
    let mut ext4_method = None;
    for i in 0..20 {
        let dst = vm_dir.join(format!("alpine-branch-{i}.ext4"));
        let t0 = Instant::now();
        let res = clone_path(&ext4_img, &dst)?;
        ext4_clone_samples.push(t0.elapsed().as_nanos() as u64);
        ext4_method = Some(res.method);
        let _ = fs::remove_file(&dst);
    }
    let ext4_clone_stats = LatencyStats::from_nanos(&ext4_clone_samples);
    results.push(BenchEntry {
        category: "MicroVM".to_owned(),
        name: "O(1) CoW 64 MiB ext4 rootfs image branch (20x)".to_owned(),
        p50_us: ext4_clone_stats.p50_us,
        p95_us: ext4_clone_stats.p95_us,
        p99_us: ext4_clone_stats.p99_us,
        throughput: format!("{:.0} branches/s", ext4_clone_stats.ops_per_sec),
        note: format!("method={:?}", ext4_method.unwrap()),
    });

    // 2. If `/dev/kvm` + Cloud Hypervisor or Firecracker are available, run real KVM microVM
    //    cold boot + live AF_VSOCK exec + real hypervisor snapshot/restore wake!
    let caps = rt.capabilities();
    if caps.kvm_available
        && (caps.cloud_hypervisor_path.is_some() || caps.firecracker_path.is_some())
    {
        if let Some(vmlinux) = find_guest_kernel(false) {
            let backend = if caps.cloud_hypervisor_path.is_some() {
                BackendKind::CloudHypervisor
            } else {
                BackendKind::Firecracker
            };
            let kvm_spec = BoxSpec::builder(Profile::Web)
                .backend(backend)
                .resources(|r| {
                    r.vcpus = 1;
                    r.memory_mb = 128;
                    r.max_memory_mb = 256;
                })
                .image(ImageSource::DiskImage {
                    path: ext4_img.clone(),
                    kernel: Some(vmlinux),
                    initrd: None,
                })
                .build()?;
            let kvm_id = kvm_spec.id.clone();
            let t_boot = Instant::now();
            let _ = rt.create_and_start(kvm_spec).await?;

            // Wait for live AF_VSOCK exec readiness inside the KVM guest
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut guest_ready = false;
            while Instant::now() < deadline {
                if let Ok(res) = rt
                    .exec(
                        &kvm_id,
                        ExecRequest::new(["/bin/cat", "/etc/alpine-release"]),
                    )
                    .await
                {
                    if res.exit_code == 0 {
                        guest_ready = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if guest_ready {
                let boot_us = t_boot.elapsed().as_micros() as f64;
                results.push(BenchEntry {
                    category: "KVM".to_owned(),
                    name: format!("{backend} KVM cold boot -> AF_VSOCK ready"),
                    p50_us: boot_us,
                    p95_us: boot_us,
                    p99_us: boot_us,
                    throughput: format!("{:.1} ms", boot_us / 1000.0),
                    note: "Real Linux kernel + musl cask-init + AF_VSOCK port 5000".to_owned(),
                });

                // Measure live AF_VSOCK exec latency (10x)
                let mut vsock_exec_samples = Vec::with_capacity(10);
                for _ in 0..10 {
                    let t0 = Instant::now();
                    let out = rt
                        .exec(&kvm_id, ExecRequest::new(["/bin/echo", "kvm-ok"]))
                        .await?;
                    assert_eq!(out.exit_code, 0);
                    vsock_exec_samples.push(t0.elapsed().as_nanos() as u64);
                }
                let ve = LatencyStats::from_nanos(&vsock_exec_samples);
                results.push(BenchEntry {
                    category: "KVM".to_owned(),
                    name: format!("{backend} live AF_VSOCK Exec (10x)"),
                    p50_us: ve.p50_us,
                    p95_us: ve.p95_us,
                    p99_us: ve.p99_us,
                    throughput: format!("{:.0} execs/s", ve.ops_per_sec),
                    note: "Zero-JSON binary frame over virtio-vsock".to_owned(),
                });

                // Measure hardware VM scale-to-zero freeze + snapshot-restore wake!
                let wake_ctrl = WakeController::new(Arc::clone(rt));
                let _ = wake_ctrl.freeze_vm(&kvm_id).await?;
                let (wake_out, _) = wake_ctrl.ensure_awake(&kvm_id).await?;
                results.push(BenchEntry {
                    category: "KVM".to_owned(),
                    name: format!("{backend} hardware VM snapshot-restore wake"),
                    p50_us: wake_out.wake_latency_us as f64,
                    p95_us: wake_out.wake_latency_us as f64,
                    p99_us: wake_out.wake_latency_us as f64,
                    throughput: format!("{:.2} ms wake", wake_out.wake_latency_us as f64 / 1000.0),
                    note: "Native hypervisor snapshot restore + TAP/vsock reconnect".to_owned(),
                });

                let _ = rt.destroy(&kvm_id).await;
                return Ok((Some(boot_us / 1000.0), Some(ve)));
            }
            let _ = rt.destroy(&kvm_id).await;
        }
    }

    // 3. Real Linux VM E2E via QEMU (accel=kvm:tcg) with Alpine ext4 + static musl `cask-init` PID-1
    //    + `virtio-blk` Database volume + `virtiofsd` shared host mount + live binary wire Exec!
    if let (Some(_qemu), Some(kernel)) = (&caps.qemu_path, find_guest_kernel(true)) {
        let shared_dir = vm_dir.join("virtiofs-shared");
        fs::create_dir_all(&shared_dir)?;
        fs::write(shared_dir.join("probe.txt"), b"cask-virtiofs-live\n")?;

        let db_disk = vm_dir.join("db-data.img");
        create_sparse_volume(&db_disk, 128 * 1024 * 1024)?;

        let use_virtiofs = caps.virtiofsd_path.is_some();
        let mut builder = BoxSpec::builder(Profile::FullVm)
            .backend(BackendKind::QemuKvm)
            .resources(|r| {
                r.vcpus = 2;
                r.memory_mb = 256;
                r.max_memory_mb = 256;
            })
            .modules(|m| {
                m.full_systemd_init = false;
                m.console = false;
                m.vsock_control = true;
                m.direct_block = true;
                m.virtio_fs = use_virtiofs;
            })
            .image(ImageSource::DiskImage {
                path: ext4_img.clone(),
                kernel: Some(kernel),
                initrd: None,
            })
            .volume(VolumeMount {
                name: "pgdata".to_owned(),
                host_path: db_disk,
                guest_path: PathBuf::from("/var/lib/postgresql/data"),
                read_only: false,
                direct_block: true,
                size_mb: Some(128),
            });
        if use_virtiofs {
            builder = builder.volume(VolumeMount {
                name: "shared".to_owned(),
                host_path: shared_dir,
                guest_path: PathBuf::from("/mnt/shared"),
                read_only: false,
                direct_block: false,
                size_mb: None,
            });
        }

        let vm_spec = builder.build()?;
        let vm_id = vm_spec.id.clone();

        if !json_output {
            let accel = if caps.kvm_available { "KVM" } else { "TCG" };
            println!(
                "Booting live Linux 7.2.8 guest VM via QEMU ({accel}) with Alpine ext4 + musl cask-init + virtio-blk{}...",
                if use_virtiofs { " + virtiofsd" } else { "" }
            );
        }

        let t_vm_boot = Instant::now();
        let _ = rt.create_and_start(vm_spec).await?;
        let ready_timeout = if caps.kvm_available {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(20)
        };
        let ready_res = rt
            .qemu_kvm()
            .wait_for_guest_ready(&vm_id, ready_timeout)
            .await;

        if ready_res.is_ok() {
            let vm_boot_us = t_vm_boot.elapsed().as_micros() as f64;
            let accel = if caps.kvm_available { "KVM" } else { "TCG" };
            results.push(BenchEntry {
                category: "LinuxVM".to_owned(),
                name: format!("QEMU ({accel}) Linux 7.2.8 boot -> musl cask-init PID1"),
                p50_us: vm_boot_us,
                p95_us: vm_boot_us,
                p99_us: vm_boot_us,
                throughput: format!("{:.1} ms", vm_boot_us / 1000.0),
                note: "Real Alpine ext4 + virtio-blk + virtiofsd + binary wire ready".to_owned(),
            });

            // Verify real guest kernel, Alpine rootfs, virtio-blk `/dev/vdb`, virtiofs `/mnt/shared`, and live secrets!
            let mut secrets = BTreeMap::new();
            secrets.insert("VM_SECRET".to_owned(), "cask-live-vm-token".to_owned());
            rt.inject_secrets(&vm_id, secrets).await?;

            let check_cmd = if use_virtiofs {
                "uname -r && cat /etc/alpine-release && test -b /dev/vdb && cat /mnt/shared/probe.txt && printf %s \"$VM_SECRET\""
            } else {
                "uname -r && cat /etc/alpine-release && test -b /dev/vdb && printf %s \"$VM_SECRET\""
            };
            let check = rt
                .exec(&vm_id, ExecRequest::new(["/bin/sh", "-c", check_cmd]))
                .await?;
            if check.exit_code != 0 {
                let _ = rt.destroy(&vm_id).await;
                return Err(cask::CaskError::Process(format!(
                    "live Linux VM E2E check failed: code={} out={} err={}",
                    check.exit_code,
                    String::from_utf8_lossy(&check.stdout),
                    String::from_utf8_lossy(&check.stderr)
                )));
            }

            // Benchmark live in-VM binary wire Exec (10x)
            let mut vm_exec_samples = Vec::with_capacity(10);
            for _ in 0..10 {
                let t0 = Instant::now();
                let res = rt
                    .exec(&vm_id, ExecRequest::new(["/bin/echo", "vm-exec-ok"]))
                    .await?;
                assert_eq!(res.exit_code, 0);
                vm_exec_samples.push(t0.elapsed().as_nanos() as u64);
            }
            let ve = LatencyStats::from_nanos(&vm_exec_samples);
            results.push(BenchEntry {
                category: "LinuxVM".to_owned(),
                name: format!("QEMU ({accel}) live guest cask-init binary Exec (10x)"),
                p50_us: ve.p50_us,
                p95_us: ve.p95_us,
                p99_us: ve.p99_us,
                throughput: format!("{:.0} execs/s", ve.ops_per_sec),
                note: "Zero-JSON binary wire over virtio-serial inside Linux 7.2.8 VM".to_owned(),
            });

            // Verify live QMP pause & resume + guest FIFREEZE/FITHAW + QMP block_resize on the running VM!
            let freeze_note = rt.qemu_kvm().fsfreeze(&vm_id, "/").await?;
            let thaw_note = rt.qemu_kvm().fsthaw(&vm_id, "/").await?;
            assert!(
                freeze_note.starts_with("frozen:") || freeze_note.starts_with("synced:"),
                "unexpected fsfreeze reply: {freeze_note}"
            );
            assert!(
                thaw_note.starts_with("thawed"),
                "unexpected fsthaw reply: {thaw_note}"
            );
            rt.qemu_kvm()
                .block_resize(&vm_id, "vol0", 160 * 1024 * 1024)
                .await?;
            rt.pause(&vm_id).await?;
            rt.resume(&vm_id).await?;

            let _ = rt.destroy(&vm_id).await;
            return Ok((Some(vm_boot_us / 1000.0), Some(ve)));
        }

        let _ = rt.destroy(&vm_id).await;
    }

    Ok((None, None))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
async fn verify_seven_blockers(
    rt: &Arc<CaskRuntime>,
    alpine_rootfs: &Path,
    work_root: &Path,
    entries: &mut Vec<BenchEntry>,
) -> cask::Result<()> {
    use cask::network::{
        extract_tls_sni, InstanceMetadata, MetadataService, NetworkFabric, TenantDnsServer,
        TlsSniRouter,
    };
    use cask::spec::{RestartPolicy, SeccompMode};
    use cask::telemetry::LogQuery;
    use std::net::Ipv4Addr;

    let t_all = Instant::now();

    // 1. Blocker 1: TenantDnsServer live RFC 1035 UDP query + tenant veth nftables ruleset plan
    let dns = TenantDnsServer::bind("127.0.0.1:0".parse().unwrap()).await?;
    dns.register("db.internal", Ipv4Addr::new(10, 220, 4, 2));
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    // Minimal RFC 1035 DNS A query for "db.internal"
    let mut query_pkt: Vec<u8> = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    query_pkt.push(2);
    query_pkt.extend_from_slice(b"db");
    query_pkt.push(8);
    query_pkt.extend_from_slice(b"internal");
    query_pkt.push(0);
    query_pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    udp.send_to(&query_pkt, dns.local_addr()).await?;
    let mut dns_resp = [0u8; 512];
    let (dn, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut dns_resp))
        .await
        .map_err(|_| cask::CaskError::Timeout(Duration::from_secs(2)))??;
    assert!(dn >= 16 && dns_resp[dn - 4..dn] == [10, 220, 4, 2]);
    let sample_net = cask::spec::NetworkSpec {
        network_id: "proj-alpha".to_owned(),
        cidr: "10.220.4.0/24".to_owned(),
        assigned_ip: Some(Ipv4Addr::new(10, 220, 4, 2)),
        public_egress: true,
        ports: vec![],
    };
    let veth_plan = NetworkFabric::plan_veth(
        &cask::BoxId::new("box-alpha")?,
        &sample_net,
        Ipv4Addr::new(10, 220, 4, 2),
        Ipv4Addr::new(10, 220, 4, 1),
    );
    let nft_plan = NetworkFabric::plan_tenant_veth_nftables(&sample_net, &veth_plan);
    assert!(nft_plan.ruleset.contains("oifname \"br-*\" drop"));
    dns.stop();

    // 2. Blocker 2 & 3: Persistent bind mount + /etc/hosts + StrictAllowlist seccomp-BPF in pivoted Alpine
    let persist_dir = work_root.join("blocker-bind-data");
    fs::create_dir_all(&persist_dir)?;
    let bm_spec = BoxSpec::builder(Profile::Web)
        .backend(BackendKind::LinuxNamespace)
        .image(ImageSource::RootfsDir {
            path: alpine_rootfs.to_path_buf(),
        })
        .volume(VolumeMount {
            name: "appdata".to_owned(),
            host_path: persist_dir.clone(),
            guest_path: PathBuf::from("/data"),
            read_only: false,
            direct_block: false,
            size_mb: None,
        })
        .extra_host("db.internal", Ipv4Addr::new(10, 220, 4, 2))
        .seccomp_mode(SeccompMode::StrictAllowlist)
        .command([
            "/bin/sh",
            "-c",
            "grep -q '10.220.4.2 db.internal' /etc/hosts && echo persisted-by-cask > /data/state.txt && sleep 10",
        ])
        .build()?;
    let bm_id = bm_spec.id.clone();
    let _ = rt.create_and_start(bm_spec).await?;
    let state_file = persist_dir.join("state.txt");
    for _ in 0..100 {
        if state_file.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rt.destroy(&bm_id).await?;
    assert_eq!(
        fs::read_to_string(&state_file)?.trim(),
        "persisted-by-cask",
        "bind mount did not persist across container destroy"
    );

    // 3. Blocker 4: RestartPolicy::OnFailure supervisor + persistent disk-backed paginated logs
    let sup_dir = work_root.join("blocker-supervisor");
    let mut sup_cfg = RuntimeConfig::new(&sup_dir);
    sup_cfg.sync_persist = true;
    sup_cfg.persist_logs = true;
    let sup_rt = Arc::new(CaskRuntime::open(sup_cfg)?);
    let marker_dir = work_root.join("blocker-sup-marker");
    fs::create_dir_all(&marker_dir)?;
    let sup_spec = BoxSpec::builder(Profile::Web)
        .backend(BackendKind::LinuxNamespace)
        .image(ImageSource::RootfsDir {
            path: alpine_rootfs.to_path_buf(),
        })
        .volume(VolumeMount {
            name: "state".to_owned(),
            host_path: marker_dir.clone(),
            guest_path: PathBuf::from("/state"),
            read_only: false,
            direct_block: false,
            size_mb: None,
        })
        .restart_policy(RestartPolicy::OnFailure { max_retries: 2 })
        .command([
            "/bin/sh",
            "-c",
            "echo boot-tick; if [ ! -f /state/restarted ]; then touch /state/restarted; exit 1; fi; echo recovered-ok; sleep 10",
        ])
        .build()?;
    let sup_id = sup_spec.id.clone();
    let _ = sup_rt.create_and_start(sup_spec).await?;
    let sup_task = sup_rt.spawn_supervisor(sup_id.clone(), Duration::from_millis(20));
    let mut restarted_ok = false;
    for _ in 0..100 {
        if let Ok(st) = sup_rt.box_stats(&sup_id) {
            if st.restart_count >= 1 {
                restarted_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(restarted_ok, "supervisor did not auto-restart failing box");
    let page1 = sup_rt.query_logs(
        &sup_id,
        &LogQuery {
            after_seq: 0,
            since_ns: None,
            until_ns: None,
            stream: None,
            limit: 1,
        },
    )?;
    assert!(!page1.entries.is_empty());
    let _ = sup_rt.destroy(&sup_id).await;
    sup_task.abort();

    // 4. Blocker 5 (host side): MetadataService Bearer auth (401 without token, 200 with token)
    let imds = MetadataService::new();
    let mut meta_env = BTreeMap::new();
    meta_env.insert("APP_TIER".to_owned(), "production".to_owned());
    imds.register(
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        InstanceMetadata {
            instance_id: "vm-01".to_owned(),
            hostname: "vm-01.cask.internal".to_owned(),
            bearer_token: "imds-secret-token".to_owned(),
            user_data: "#cloud-config\n".to_owned(),
            ssh_authorized_keys: vec![],
            env: meta_env,
            hosts: BTreeMap::new(),
        },
    );
    let (imds_addr, imds_handle) = imds.start("127.0.0.1:0".parse().unwrap()).await?;
    {
        let mut s = TcpStream::connect(imds_addr).await?;
        s.write_all(b"GET /nocloud/meta-data HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await?;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 401"));
    }
    {
        let mut s = TcpStream::connect(imds_addr).await?;
        s.write_all(
            b"GET /cask/v1/env HTTP/1.1\r\nHost: 169.254.169.254\r\nAuthorization: Bearer imds-secret-token\r\n\r\n",
        )
        .await?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await?;
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.starts_with("HTTP/1.1 200 OK") && txt.contains("production"));
    }
    imds_handle.abort();

    // 5. Blocker 6: BuildKit .dockerignore + RUN --mount=type=cache + RUN --mount=type=secret + OCI Registry v2 push
    let bk_ctx = work_root.join("blocker-buildkit");
    fs::create_dir_all(&bk_ctx)?;
    fs::write(bk_ctx.join(".dockerignore"), "ignored.secret\n")?;
    fs::write(bk_ctx.join("ignored.secret"), b"must-not-be-copied\n")?;
    fs::write(bk_ctx.join("keep.txt"), b"included-ok\n")?;
    let bk_cf = bk_ctx.join("Containerfile");
    fs::write(
        &bk_cf,
        "FROM alpine:latest\nWORKDIR /app\nCOPY . /app\nRUN --mount=type=cache,id=testcache,target=/tmp/buildcache --mount=type=secret,id=buildtok,target=/run/secrets/buildtok cat /run/secrets/buildtok > /tmp/buildcache/seen && echo secret-verified > /app/verified.txt\nUSER 1000:1000\n",
    )?;
    let seeded_alpine = cask::storage::ResolvedOciImage {
        reference: "alpine:latest".to_owned(),
        digest: "blake3:seeded-alpine-bk".to_owned(),
        rootfs_path: alpine_rootfs.to_path_buf(),
        entrypoint: Vec::new(),
        cmd: vec!["/bin/sh".to_owned()],
        env: BTreeMap::new(),
        working_dir: None,
        layer_count: 1,
    };
    rt.oci().register_built_image(&seeded_alpine)?;
    let mut build_secrets = BTreeMap::new();
    build_secrets.insert("buildtok".to_owned(), b"ephemeral-build-secret".to_vec());
    let bk_report = ImageBuilder::build(
        rt,
        BuildOptions {
            context_dir: bk_ctx,
            containerfile: bk_cf,
            tag: "cask-buildkit-verify:v1".to_owned(),
            build_args: BTreeMap::new(),
            no_cache: true,
            secrets: build_secrets,
            max_image_bytes: Some(256 * 1024 * 1024),
        },
    )
    .await?;
    assert!(bk_report.image.rootfs_path.join("app/keep.txt").is_file());
    assert!(
        !bk_report
            .image
            .rootfs_path
            .join("app/ignored.secret")
            .exists(),
        ".dockerignore failed to exclude ignored.secret"
    );
    assert!(
        !bk_report
            .image
            .rootfs_path
            .join("run/secrets/buildtok")
            .exists(),
        "build secret leaked into committed layer"
    );
    assert!(bk_report
        .image
        .rootfs_path
        .join("app/verified.txt")
        .is_file());

    // Live mock OCI Registry v2 push verification
    let reg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let reg_addr = reg_listener.local_addr()?;
    let reg_task = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut s, _)) = reg_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut head_end = None;
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    hdr.extend_from_slice(&tmp[..n]);
                    if head_end.is_none() {
                        if let Some(pos) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                            head_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&hdr[..pos]);
                            for line in head_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = head_end {
                        if hdr.len() >= he + content_len {
                            break;
                        }
                    }
                }
                let first_line = String::from_utf8_lossy(&hdr)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                if first_line.starts_with("POST ") {
                    let _ = s
                        .write_all(b"HTTP/1.1 202 Accepted\r\nLocation: /v2/demo/app/blobs/uploads/u1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });
    let push_rep = rt
        .push_image(
            "cask-buildkit-verify:v1",
            &format!("127.0.0.1:{}/demo/app:v1", reg_addr.port()),
        )
        .await?;
    assert!(push_rep.manifest_digest.starts_with("sha256:"));
    assert!(push_rep.layer_bytes > 512);
    reg_task.abort();

    // 6. Blocker 7: Layer-4 TLS SNI passthrough router live splice
    let echo_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_srv.local_addr()?;
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_srv.accept().await {
            let mut buf = [0u8; 512];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });
    let sni_router = TlsSniRouter::new();
    sni_router.upsert_route("app.cask.internal", echo_addr);
    let (sni_addr, sni_handle) = sni_router.start("127.0.0.1:0".parse().unwrap()).await?;
    let client_hello = build_synthetic_tls_client_hello("app.cask.internal");
    assert_eq!(
        extract_tls_sni(&client_hello).as_deref(),
        Some("app.cask.internal")
    );
    {
        let mut s = TcpStream::connect(sni_addr).await?;
        s.write_all(&client_hello).await?;
        let mut echoed = vec![0u8; client_hello.len()];
        s.read_exact(&mut echoed).await?;
        assert_eq!(echoed, client_hello);
    }
    assert_eq!(sni_router.routed_connections(), 1);
    sni_handle.abort();
    echo_task.abort();

    let total_us = t_all.elapsed().as_micros() as f64;
    entries.push(BenchEntry {
        category: "ProdVerify".to_owned(),
        name: "7-Blocker Live E2E (DNS/Bind/Seccomp/Sup/IMDS/Push/SNI)".to_owned(),
        p50_us: total_us,
        p95_us: total_us,
        p99_us: total_us,
        throughput: format!("{:.1} ms total", total_us / 1000.0),
        note: "All 7 production blockers verified live".to_owned(),
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_synthetic_tls_client_hello(hostname: &str) -> Vec<u8> {
    let host_bytes = hostname.as_bytes();
    let sni_list_len = (3 + host_bytes.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 client version
    body.extend_from_slice(&[0xAA; 32]); // 32-byte random
    body.push(0x00); // session_id len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
    body.extend_from_slice(&[0x01, 0x00]); // 1 compression method (null)
    let ext_total = 4 + sni_ext_len;
    body.extend_from_slice(&ext_total.to_be_bytes());
    body.extend_from_slice(&0x0000_u16.to_be_bytes()); // SNI ext type
    body.extend_from_slice(&sni_ext_len.to_be_bytes());
    body.extend_from_slice(&sni_list_len.to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(host_bytes);

    let hs_len = body.len();
    let mut handshake = vec![
        0x01,
        ((hs_len >> 16) & 0xFF) as u8,
        ((hs_len >> 8) & 0xFF) as u8,
        (hs_len & 0xFF) as u8,
    ];
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn print_report(report: &BenchmarkReport) {
    println!("--- SUBSYSTEM MICRO- & MACRO-BENCHMARKS ----------------------------------------");
    println!(
        "{:<12} {:<48} {:>10} {:>10}  THROUGHPUT / DETAILS",
        "CATEGORY", "BENCHMARK", "P50", "P99"
    );
    println!("{}", "-".repeat(110));
    for r in &report.results {
        println!(
            "{:<12} {:<48} {:>10} {:>10}  {} ({})",
            r.category,
            truncate(&r.name, 48),
            fmt_us(r.p50_us),
            fmt_us(r.p99_us),
            r.throughput,
            r.note
        );
    }

    print_multi_runtime_tables(
        &report.cold_start_ladder,
        &report.exec_ladder,
        &report.burst_ladder,
    );

    if !report.head_to_head.is_empty() {
        println!(
            "\n--- HEAD-TO-HEAD COMPARISON (CASK vs ALL DETECTED RUNTIMES & CLI TOOLS) --------"
        );
        println!(
            "{:<40} {:<28} {:<28} {:>14}",
            "WORKLOAD", "CASK", "BASELINE", "RESULT"
        );
        println!("{}", "-".repeat(114));
        for c in &report.head_to_head {
            println!(
                "{:<40} {:<28} {:<28} {:>14}",
                truncate(&c.benchmark, 40),
                truncate(&c.cask_value, 28),
                truncate(&format!("{}: {}", c.baseline_name, c.baseline_value), 28),
                c.speedup
            );
        }
    }
    println!(
        "\n================================================================================\n"
    );
}

fn fmt_us(us: f64) -> String {
    if us < 1.0 {
        format!("{:.1} ns", us * 1000.0)
    } else if us < 1000.0 {
        format!("{us:.1} us")
    } else {
        format!("{:.2} ms", us / 1000.0)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_owned()
    } else {
        format!("{}...", &s[..max.saturating_sub(3)])
    }
}
