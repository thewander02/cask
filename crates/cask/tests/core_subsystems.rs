use bytes::{Bytes, BytesMut};
use cask_runtime::compose::StackOrchestrator;
use cask_runtime::network::{HttpIngressRouter, IpamManager, SubnetPool, WeightedUpstream};
use cask_runtime::protocol::wire::{
    ConfigureNetPayload, ExecPayload, ExecResultPayload, Frame, FrameHeader, LogRecord,
    LogStreamKind, OpCode, HEADER_LEN, MAX_PAYLOAD_LEN,
};
use cask_runtime::snapshot::{
    SnapshotCompression, SnapshotEngine, SnapshotMetadata, SNAPSHOT_PAGE_SIZE,
};
use cask_runtime::storage::builder::{BuildInstruction, ImageBuilder, RunMount};
use cask_runtime::storage::cas::ContentStore;
use cask_runtime::storage::cow::{clone_path, create_sparse_volume};
use cask_runtime::{
    BackendKind, BoxId, BoxSpec, CaskApiServer, CaskRuntime, Profile, ResourceLimits, RuntimeConfig,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cask-int-{name}-{}-{}",
        std::process::id(),
        cask_runtime::now_ns()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn spec_validation_and_profile_defaults() {
    assert!(BoxId::new("valid-box_01").is_ok());
    assert!(BoxId::new("").is_err());
    assert!(BoxId::new("../evil").is_err());
    assert!(BoxId::new("space bad").is_err());
    assert!(BoxId::new("a".repeat(65)).is_err());

    let bad_vcpu = ResourceLimits {
        vcpus: 0,
        ..Profile::Web.default_resources()
    };
    assert!(bad_vcpu.validate().is_err());

    let bad_mem = ResourceLimits {
        memory_mb: 512,
        max_memory_mb: 256,
        ..Profile::Web.default_resources()
    };
    assert!(bad_mem.validate().is_err());

    let db_mods = Profile::Database.default_modules();
    assert!(db_mods.direct_block);
    assert!(db_mods.direct_io_tuning);
    assert!(!db_mods.snapshot_wake);

    let empty_native = BoxSpec::builder(Profile::Web)
        .backend(BackendKind::NativeSandbox)
        .build();
    assert!(empty_native.is_err());
}

#[test]
fn wire_protocol_roundtrips_and_corruption_rejection() {
    // 1. Frame with CRC32C, partial read, and bit-flip rejection.
    let frame = Frame::new(OpCode::Ping, 42, Bytes::from_static(b"cask-payload")).with_crc();
    let mut buf = BytesMut::new();
    frame.encode_into(&mut buf).unwrap();

    let mut partial = BytesMut::from(&buf[..HEADER_LEN + 3]);
    assert!(Frame::decode_from(&mut partial).unwrap().is_none());

    let mut corrupt = buf.clone();
    corrupt[HEADER_LEN] ^= 0xFF;
    assert!(Frame::decode_from(&mut corrupt).is_err());

    let decoded = Frame::decode_from(&mut buf).unwrap().unwrap();
    assert_eq!(decoded, frame);

    // 2. Oversized payload header must be rejected immediately.
    let mut huge_hdr = [0u8; HEADER_LEN];
    FrameHeader {
        op: OpCode::Exec,
        flags: 0,
        stream_id: 1,
        payload_len: (MAX_PAYLOAD_LEN as u32) + 1,
        checksum: 0,
    }
    .encode_into(&mut huge_hdr);
    assert!(FrameHeader::decode(&huge_hdr).is_err());

    // 3. Binary ExecPayload / ExecResultPayload / ConfigureNetPayload / LogRecord roundtrips.
    let mut env = BTreeMap::new();
    env.insert("KEY".to_owned(), "VALUE".to_owned());
    let exec_req = ExecPayload {
        command: vec!["/bin/sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()],
        workdir: Some("/app".to_owned()),
        env,
    };
    let exec_bytes = exec_req.encode_binary();
    let exec_dec = ExecPayload::decode_binary(&exec_bytes).unwrap();
    assert_eq!(exec_dec.command, exec_req.command);
    assert_eq!(exec_dec.workdir, exec_req.workdir);
    assert_eq!(exec_dec.env, exec_req.env);

    let result_payload = ExecResultPayload {
        exit_code: 0,
        duration_us: 1234,
        stdout: b"hello\n".to_vec(),
        stderr: Vec::new(),
    };
    let res_bytes = result_payload.encode_binary();
    let res_dec = ExecResultPayload::decode_binary(&res_bytes).unwrap();
    assert_eq!(res_dec.exit_code, 0);
    assert_eq!(res_dec.duration_us, 1234);
    assert_eq!(res_dec.stdout, b"hello\n");

    let net = ConfigureNetPayload {
        iface: "eth0".to_owned(),
        ip: [10, 220, 0, 5],
        prefix_len: 24,
        gateway: Some([10, 220, 0, 1]),
        mtu: Some(1500),
        dns: vec![[1, 1, 1, 1]],
    };
    let net_dec = ConfigureNetPayload::decode_binary(&net.encode_binary()).unwrap();
    assert_eq!(net_dec, net);

    let mut log_buf = BytesMut::new();
    Frame::encode_log_into(&mut log_buf, 9, 999_000, LogStreamKind::Stderr, b"warn!");
    let log_frame = Frame::decode_from(&mut log_buf).unwrap().unwrap();
    let rec = LogRecord::decode(log_frame.payload).unwrap();
    assert_eq!(rec.timestamp_ns, 999_000);
    assert_eq!(rec.stream, LogStreamKind::Stderr);
    assert_eq!(&rec.payload[..], b"warn!");
}

#[test]
fn ipam_allocation_exhaustion_reserve_and_concurrent_uniqueness() {
    assert!(SubnetPool::from_cidr("invalid").is_err());
    assert!(SubnetPool::from_cidr("10.0.0.0/8").is_err());
    assert!(SubnetPool::from_cidr("10.0.0.0/31").is_err());

    // /29 has 8 addresses: .0 net, .1 gw, .2..=.6 hosts (5 usable), .7 broadcast.
    let pool = SubnetPool::from_cidr("10.220.0.0/29").unwrap();
    assert_eq!(pool.capacity(), 5);
    assert_eq!(pool.gateway(), Ipv4Addr::new(10, 220, 0, 1));
    assert!(pool.reserve(Ipv4Addr::new(10, 220, 0, 4)));
    assert!(!pool.reserve(Ipv4Addr::new(10, 220, 0, 4)));

    let mut got = HashSet::new();
    got.insert(Ipv4Addr::new(10, 220, 0, 4));
    for _ in 0..4 {
        let ip = pool.allocate().unwrap();
        assert!(got.insert(ip));
    }
    assert!(pool.allocate().is_err());
    assert!(pool.release(Ipv4Addr::new(10, 220, 0, 4)));
    assert_eq!(pool.allocate().unwrap(), Ipv4Addr::new(10, 220, 0, 4));

    // Concurrent lock-free stress across 8 threads on a /20 (4093 hosts): zero duplicate IPs.
    let mgr = Arc::new(IpamManager::new());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let m = Arc::clone(&mgr);
            std::thread::spawn(move || {
                let mut local = Vec::with_capacity(400);
                for _ in 0..400 {
                    local.push(m.allocate("stress", "10.221.0.0/20").unwrap());
                }
                local
            })
        })
        .collect();
    let mut all = HashSet::new();
    for t in threads {
        for ip in t.join().unwrap() {
            assert!(all.insert(ip), "duplicate IP allocated concurrently: {ip}");
        }
    }
    assert_eq!(all.len(), 3200);
}

#[test]
fn snapshot_modes_roundtrip_and_corrupt_snapshot_rejection() {
    let dir = temp_dir("snap");
    let engine = SnapshotEngine::open(&dir).unwrap();
    let spec = BoxSpec::builder(Profile::Web)
        .id(BoxId::new("snap-box").unwrap())
        .command(["/bin/true"])
        .build()
        .unwrap();
    let meta = SnapshotMetadata {
        snapshot_id: "s1".to_owned(),
        box_id: spec.id.clone(),
        profile: spec.profile,
        spec,
        parent_snapshot_id: None,
        rootfs_clone_path: None,
        vcpu_state: BTreeMap::new(),
        created_at_ms: 0,
    };

    // 64 pages = 256 KiB mostly zeroed with 3 dirty pages.
    let mut mem = vec![0u8; 64 * SNAPSHOT_PAGE_SIZE];
    mem[0..16].copy_from_slice(b"page-zero-marker");
    mem[17 * SNAPSHOT_PAGE_SIZE..17 * SNAPSHOT_PAGE_SIZE + 8].copy_from_slice(b"page-17!");
    mem[63 * SNAPSHOT_PAGE_SIZE..63 * SNAPSHOT_PAGE_SIZE + 8].copy_from_slice(b"lastpage");

    // 1. RawDemandPaged
    engine
        .capture(
            "raw1",
            meta.clone(),
            None,
            &mem,
            SnapshotCompression::RawDemandPaged,
        )
        .unwrap();
    let mapped = engine.restore_demand_paged("raw1").unwrap();
    assert_eq!(mapped.memory_slice(), &mem[..]);

    // 2. Lz4Parallel
    engine
        .capture(
            "lz4",
            meta.clone(),
            None,
            &mem,
            SnapshotCompression::Lz4Parallel,
        )
        .unwrap();
    let (_, lz4_buf, _) = engine.restore_lz4("lz4").unwrap();
    assert_eq!(lz4_buf, mem);

    // 3. SparseLz4Parallel
    let sparse_info = engine
        .capture(
            "sparse1",
            meta.clone(),
            None,
            &mem,
            SnapshotCompression::SparseLz4Parallel,
        )
        .unwrap();
    assert_eq!(sparse_info.dirty_pages, 3);
    let (_, sparse_mmap, _, nz) = engine.restore_sparse_lz4("sparse1").unwrap();
    assert_eq!(nz, 3);
    assert_eq!(&sparse_mmap[..], &mem[..]);

    // 4. IncrementalDirty
    let mut mutated = mem.clone();
    mutated[5 * SNAPSHOT_PAGE_SIZE] = 0xAA;
    let inc_info = engine
        .capture_incremental("inc1", meta, &mem, &mutated)
        .unwrap();
    assert_eq!(inc_info.dirty_pages, 1);
    let mut restored_base = mem.clone();
    let (_, applied, _) = engine
        .apply_incremental("inc1", &mut restored_base)
        .unwrap();
    assert_eq!(applied, 1);
    assert_eq!(restored_base, mutated);

    // 5. Corrupt SparseLz4Parallel snapshot with duplicate page index must be rejected safely.
    let sparse_path = engine.snapshot_path("sparse1");
    let mut corrupt_bytes = fs::read(&sparse_path).unwrap();
    let payload_off = u64::from_le_bytes(corrupt_bytes[40..48].try_into().unwrap()) as usize;
    // Overwrite second non-zero index (payload[12..16]) with the first index (payload[8..12]).
    let first_idx = corrupt_bytes[payload_off + 8..payload_off + 12].to_vec();
    corrupt_bytes[payload_off + 12..payload_off + 16].copy_from_slice(&first_idx);
    fs::write(engine.snapshot_path("sparse-dup"), &corrupt_bytes).unwrap();
    assert!(engine.restore_sparse_lz4("sparse-dup").is_err());

    // 6. Out-of-bounds page index must be rejected safely.
    let mut oob_bytes = fs::read(&sparse_path).unwrap();
    oob_bytes[payload_off + 8..payload_off + 12].copy_from_slice(&9999u32.to_le_bytes());
    fs::write(engine.snapshot_path("sparse-oob"), &oob_bytes).unwrap();
    assert!(engine.restore_sparse_lz4("sparse-oob").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn storage_cow_cas_containerfile_and_compose_parsers() {
    let dir = temp_dir("storage");

    // CAS put/get/verify
    let cas = ContentStore::open(dir.join("cas")).unwrap();
    let (digest, blob_path) = cas.put_bytes(b"hello content store").unwrap();
    assert!(cas.exists(&digest));
    assert_eq!(fs::read(&blob_path).unwrap(), b"hello content store");

    // CoW clone + sparse volume
    let src = dir.join("src_tree");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("sub/file.txt"), b"cow data").unwrap();
    let dst = dir.join("dst_tree");
    clone_path(&src, &dst).unwrap();
    assert_eq!(fs::read(dst.join("sub/file.txt")).unwrap(), b"cow data");

    let sparse = dir.join("disk.img");
    create_sparse_volume(&sparse, 16 * 1024 * 1024).unwrap();
    assert_eq!(fs::metadata(&sparse).unwrap().len(), 16 * 1024 * 1024);

    // Containerfile parser: multi-stage, line continuation, RUN --mount=type=cache|secret
    let cf = r#"
        # Multi-stage build
        FROM alpine:3.20 AS builder
        WORKDIR /src
        RUN --mount=type=cache,target=/var/cache/apk \
            --mount=type=secret,id=npm_token,target=/run/secrets/npm \
            echo building
        FROM alpine:3.20
        COPY --from=builder /src/out /app/out
        CMD ["/app/out"]
    "#;
    let insns = ImageBuilder::parse_containerfile(cf).unwrap();
    assert!(matches!(
        &insns[0],
        BuildInstruction::From { image, alias: Some(a) } if image == "alpine:3.20" && a == "builder"
    ));
    assert!(matches!(
        &insns[2],
        BuildInstruction::Run { mounts, .. }
            if mounts.len() == 2
                && matches!(&mounts[0], RunMount::Cache { target, .. } if target == "/var/cache/apk")
                && matches!(&mounts[1], RunMount::Secret { id, .. } if id == "npm_token")
    ));
    assert!(matches!(
        &insns[4],
        BuildInstruction::Copy { from_stage: Some(s), .. } if s == "builder"
    ));

    // Compose TOML parser + topological waves + cycle detection
    let stack = StackOrchestrator::parse_toml(
        r#"
        name = "demo-stack"

        [services.db]
        image = "postgres:16"
        profile = "database"

        [services.api]
        image = "myapp:latest"
        depends_on = ["db"]
        replicas = 2

        [services.web]
        image = "frontend:latest"
        depends_on = ["api"]
        "#,
    )
    .unwrap();
    let waves = StackOrchestrator::plan_waves(&stack).unwrap();
    assert_eq!(waves, vec![vec!["db"], vec!["api"], vec!["web"]]);

    let cyclic = StackOrchestrator::parse_toml(
        r#"
        name = "cycle"
        [services.a]
        depends_on = ["b"]
        [services.b]
        depends_on = ["a"]
        "#,
    )
    .unwrap();
    assert!(StackOrchestrator::plan_waves(&cyclic).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_router_routes_rate_limits_and_swaps() {
    async fn spawn_echo_upstream(tag: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if s.read(&mut buf).await.unwrap_or(0) > 0 {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}",
                            tag.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        addr
    }

    async fn http_get(addr: std::net::SocketAddr, host: &str, path: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    let up_v1 = spawn_echo_upstream("v1").await;
    let up_v2 = spawn_echo_upstream("v2").await;

    let router = HttpIngressRouter::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    router.register_weighted_pool(
        "app.local",
        "/",
        BoxId::new("app-v1").unwrap(),
        vec![WeightedUpstream {
            addr: up_v1,
            weight: 1,
        }],
    );
    router.register_pool(
        "app.local",
        "/v2",
        BoxId::new("app-v2").unwrap(),
        vec![up_v2],
    );

    assert!(http_get(router.local_addr(), "app.local", "/")
        .await
        .ends_with("v1"));
    assert!(http_get(router.local_addr(), "app.local", "/v2/status")
        .await
        .ends_with("v2"));
    assert!(http_get(router.local_addr(), "app.local", "/_cask/health")
        .await
        .starts_with("HTTP/1.1 200 OK"));

    // Atomic blue/green swap on `/`.
    router.swap_route("app.local", "/", BoxId::new("app-v2").unwrap(), vec![up_v2]);
    assert!(http_get(router.local_addr(), "app.local", "/")
        .await
        .ends_with("v2"));

    // Rate limit: 1 req/s with burst 1 -> second immediate request gets 429.
    router.set_rate_limit("limited.local", 1, 1);
    router.register_route("limited.local", BoxId::new("lim").unwrap(), up_v1);
    let r1 = http_get(router.local_addr(), "limited.local", "/").await;
    let r2 = http_get(router.local_addr(), "limited.local", "/").await;
    assert!(r1.starts_with("HTTP/1.1 200 OK"));
    assert!(r2.starts_with("HTTP/1.1 429"));
    assert!(router.rate_limited() >= 1);
}

#[tokio::test]
async fn api_server_enforces_bearer_auth_and_security_headers() {
    async fn send_raw(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    let dir = temp_dir("api");
    let mut cfg = RuntimeConfig::new(&dir);
    cfg.persist_status = false;
    let rt = Arc::new(CaskRuntime::open(cfg).unwrap());
    let server = CaskApiServer::bind_with_auth(
        "127.0.0.1:0".parse().unwrap(),
        rt,
        Some("top-secret-token".to_owned()),
    )
    .await
    .unwrap();

    // Dashboard `/` serves with security headers.
    let dash = send_raw(
        server.local_addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(dash.starts_with("HTTP/1.1 200 OK"));
    assert!(dash.contains("X-Content-Type-Options: nosniff"));
    assert!(dash.contains("X-Frame-Options: DENY"));

    // Unauthenticated API call -> 401.
    let unauth = send_raw(
        server.local_addr(),
        "GET /api/v1/doctor HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    // Wrong token -> 401.
    let wrong = send_raw(
        server.local_addr(),
        "GET /api/v1/boxes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer nope\r\n\r\n",
    )
    .await;
    assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized"));

    // Valid token -> 200 JSON.
    let ok = send_raw(
        server.local_addr(),
        "GET /api/v1/doctor HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token\r\n\r\n",
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"));
    assert!(ok.contains("\"cpu_cores\""));

    server.stop();
    let _ = fs::remove_dir_all(&dir);
}
