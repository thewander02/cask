use cask_runtime::snapshot::SnapshotCompression;
use cask_runtime::{
    BackendKind, BoxId, BoxSpec, CaskRuntime, ExecRequest, ImageSource, Profile, RuntimeConfig,
};
#[cfg(target_os = "linux")]
use cask_runtime::{PtyRunner, SeccompMode};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cask-rt-{name}-{}-{}",
        std::process::id(),
        cask_runtime::now_ns()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn native_sandbox_lifecycle_branch_snapshot_and_reconcile() {
    let dir = temp_dir("native-lifecycle");
    let mut cfg = RuntimeConfig::new(&dir);
    cfg.sync_persist = true;
    cfg.cask_init_bin = None;
    let rt = CaskRuntime::open(cfg.clone()).unwrap();

    let id = BoxId::new("web-test-1").unwrap();
    let spec = BoxSpec::builder(Profile::Web)
        .id(id.clone())
        .backend(BackendKind::NativeSandbox)
        .command(["/bin/sleep", "30"])
        .env("INITIAL_VAR", "hello")
        .build()
        .unwrap();

    let status = rt.create_and_start(spec).await.unwrap();
    assert_eq!(status.id, id);
    assert!(status.ip_address.is_some());

    // Live secret injection + exec.
    let mut secrets = BTreeMap::new();
    secrets.insert("API_SECRET".to_owned(), "s3cr3t".to_owned());
    rt.inject_secrets(&id, secrets).await.unwrap();

    let exec_out = rt
        .exec(
            &id,
            ExecRequest {
                command: vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "printf '%s:%s' \"$INITIAL_VAR\" \"$API_SECRET\"".to_owned(),
                ],
                workdir: None,
                env: BTreeMap::new(),
                timeout: Some(std::time::Duration::from_secs(5)),
            },
        )
        .await
        .unwrap();
    assert_eq!(exec_out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&exec_out.stdout), "hello:s3cr3t");

    // Verify secrets were NOT written to spec.json on disk.
    let spec_disk = fs::read_to_string(rt.box_dir(&id).unwrap().join("spec.json")).unwrap();
    assert!(!spec_disk.contains("s3cr3t"));
    assert!(!spec_disk.contains("INITIAL_VAR"));

    // Branch the running box.
    let branch_id = BoxId::new("web-test-branch").unwrap();
    let (branched, _cow) = rt.branch(&id, branch_id.clone()).await.unwrap();
    assert_eq!(branched.id, branch_id);
    assert_ne!(branched.ip_address, status.ip_address);

    // Duplicate branch ID must error without clobbering existing box.
    assert!(rt.branch(&id, branch_id.clone()).await.is_err());

    // Snapshot & demand-paged restore.
    let mem = vec![0x5Au8; 4 * 4096];
    rt.snapshot(&id, "snap-web-1", &mem, SnapshotCompression::RawDemandPaged)
        .unwrap();
    let restored_id = BoxId::new("web-test-restored").unwrap();
    let (restored_st, mapped) = rt
        .restore_demand_paged("snap-web-1", restored_id.clone())
        .await
        .unwrap();
    assert_eq!(restored_st.id, restored_id);
    assert_eq!(mapped.memory_slice(), &mem[..]);

    // Reopen runtime and verify persisted boxes reconcile cleanly with reserved IPs.
    let rt2 = CaskRuntime::open(cfg).unwrap();
    assert!(rt2.status(&id).is_ok());
    assert!(rt2.status(&branch_id).is_ok());

    // Clean up all boxes.
    rt.destroy(&restored_id).await.unwrap();
    rt.destroy(&branch_id).await.unwrap();
    rt.destroy(&id).await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_ns_auto_backend_seccomp_overlay_branch_and_pty() {
    let dir = temp_dir("linux-ns");
    let mut cfg = RuntimeConfig::new(&dir);
    cfg.sync_persist = true;
    let rt = CaskRuntime::open(cfg).unwrap();

    // 1. BackendKind::Auto must prefer LinuxNamespace over NativeSandbox when KVM VMMs are absent.
    let auto_id = BoxId::new("auto-ns").unwrap();
    let auto_spec = BoxSpec::builder(Profile::Web)
        .id(auto_id.clone())
        .backend(BackendKind::Auto)
        .command(["/bin/sleep", "30"])
        .build()
        .unwrap();
    let auto_st = rt.create_and_start(auto_spec).await.unwrap();
    assert_ne!(
        auto_st.backend,
        BackendKind::NativeSandbox,
        "Auto backend on Linux must not silently fall back to unisolated NativeSandbox"
    );
    rt.destroy(&auto_id).await.unwrap();

    // 2. StrictAllowlist seccomp mode + exec honoring the box's seccomp mode.
    let strict_id = BoxId::new("strict-ns").unwrap();
    let strict_spec = BoxSpec::builder(Profile::Builder)
        .id(strict_id.clone())
        .backend(BackendKind::LinuxNamespace)
        .seccomp_mode(SeccompMode::StrictAllowlist)
        .command(["/bin/sleep", "30"])
        .build()
        .unwrap();
    rt.create_and_start(strict_spec).await.unwrap();
    let res = rt
        .exec(
            &strict_id,
            ExecRequest {
                command: vec!["/bin/echo".to_owned(), "strict-ok".to_owned()],
                workdir: None,
                env: BTreeMap::new(),
                timeout: Some(std::time::Duration::from_secs(5)),
            },
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "strict-ok");

    // 3. PtyRunner::run_captured runs with rlimits + seccomp inside the box.
    let (pty_code, pty_out) = PtyRunner::run_captured(
        &rt,
        &strict_id,
        &["/bin/echo".to_owned(), "pty-hello".to_owned()],
        None,
    )
    .unwrap();
    assert_eq!(pty_code, 0);
    assert!(String::from_utf8_lossy(&pty_out).contains("pty-hello"));
    rt.destroy(&strict_id).await.unwrap();

    // 4. Branching a LinuxNamespace box with a RootfsDir (overlay.lower) must keep `overlay.lower` alive!
    let base_rootfs = dir.join("fake-rootfs");
    fs::create_dir_all(base_rootfs.join("etc")).unwrap();
    fs::write(base_rootfs.join("etc/marker"), b"v1").unwrap();

    let src_id = BoxId::new("ovl-src").unwrap();
    let src_spec = BoxSpec::builder(Profile::Web)
        .id(src_id.clone())
        .backend(BackendKind::LinuxNamespace)
        .image(ImageSource::RootfsDir {
            path: base_rootfs.clone(),
        })
        .command(["/bin/sleep", "30"])
        .build()
        .unwrap();
    rt.create_and_start(src_spec).await.unwrap();

    let br_id = BoxId::new("ovl-branch").unwrap();
    let (br_status, _) = rt.branch(&src_id, br_id.clone()).await.unwrap();
    assert_eq!(br_status.id, br_id);

    let br_box_dir = rt.box_dir(&br_id).unwrap();
    let lower_file = br_box_dir.join("overlay.lower");
    assert!(
        lower_file.is_file(),
        "expected overlay.lower on LinuxNS branch"
    );
    let lower_target = PathBuf::from(fs::read_to_string(&lower_file).unwrap().trim());
    assert!(
        lower_target.is_dir(),
        "branch() must NOT delete overlay.lower directory: {}",
        lower_target.display()
    );
    assert_eq!(fs::read(lower_target.join("etc/marker")).unwrap(), b"v1");

    rt.destroy(&br_id).await.unwrap();
    rt.destroy(&src_id).await.unwrap();
    assert!(!br_box_dir.exists());
    let _ = fs::remove_dir_all(&dir);
}
