use crate::bench::{BenchEntry, ComparisonEntry};
use cask::storage::cow::clone_path;
use cask::telemetry::LatencyStats;
use cask::{BackendKind, BoxSpec, CaskRuntime, ExecRequest, ImageSource, Profile};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct LadderEntry {
    pub runtime: String,
    pub isolation_tier: String,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub vs_cask_ns: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BurstEntry {
    pub runtime: String,
    pub isolation_tier: String,
    pub concurrency: usize,
    pub total_ms: f64,
    pub rate_per_sec: f64,
    pub vs_docker: String,
}

pub struct CaskReferenceMetrics {
    pub warm_stats: LatencyStats,
    pub rpc_stats: LatencyStats,
    pub cold_stats: LatencyStats,
    pub linux_ns_stats: Option<LatencyStats>,
    pub linux_ns_alpine_stats: Option<LatencyStats>,
    pub cask_exec_stats: Option<LatencyStats>,
    pub linux_ns_exec_stats: Option<LatencyStats>,
    pub vm_boot_ms: Option<f64>,
    pub vm_exec_stats: Option<LatencyStats>,
    pub cask_burst_ms: f64,
    pub cask_ns_burst_ms: Option<f64>,
    pub blake3_us: f64,
    pub cow_rootfs_us: f64,
    pub cow_db_branch_us: f64,
    pub snap_mmap_us: f64,
    pub snap_lz4_restore_us: f64,
}

pub struct BaselineSuiteOutput {
    pub cold_start_ladder: Vec<LadderEntry>,
    pub exec_ladder: Vec<LadderEntry>,
    pub burst_ladder: Vec<BurstEntry>,
    pub extra_results: Vec<BenchEntry>,
    pub extra_comparisons: Vec<ComparisonEntry>,
    pub detected_runtimes: Vec<String>,
}

pub struct BaselineInput<'a> {
    pub rt: &'a Arc<CaskRuntime>,
    pub work_root: &'a Path,
    pub alpine_rootfs: Option<&'a Path>,
    pub tpl_rootfs_dir: &'a Path,
    pub db_vol_1gb: &'a Path,
    pub sample_mem_64m: &'a [u8],
    pub refs: &'a CaskReferenceMetrics,
    pub docker_cold: Option<&'a LatencyStats>,
    pub docker_exec: Option<&'a LatencyStats>,
    pub docker_burst_ms: Option<f64>,
    pub docker_version: Option<&'a str>,
    pub json_output: bool,
}

/// Runs live head-to-head benchmarks against every detected container runtime,
/// sandbox, VM, storage tool, and language runtime on this host.
#[allow(clippy::too_many_lines)]
pub async fn run_multi_runtime_baselines(
    input: &BaselineInput<'_>,
) -> cask::Result<BaselineSuiteOutput> {
    let rt = input.rt;
    let work_root = input.work_root;
    let alpine_rootfs = input.alpine_rootfs;
    let tpl_rootfs_dir = input.tpl_rootfs_dir;
    let db_vol_1gb = input.db_vol_1gb;
    let sample_mem_64m = input.sample_mem_64m;
    let refs = input.refs;
    let docker_cold = input.docker_cold;
    let docker_exec = input.docker_exec;
    let docker_burst_ms = input.docker_burst_ms;
    let docker_version = input.docker_version;
    let json_output = input.json_output;
    let base_dir = work_root.join("baselines");
    fs::create_dir_all(&base_dir)?;

    let mut cold_ladder: Vec<LadderEntry> = Vec::new();
    let mut exec_ladder: Vec<LadderEntry> = Vec::new();
    let mut burst_ladder: Vec<BurstEntry> = Vec::new();
    let mut extra_results: Vec<BenchEntry> = Vec::new();
    let mut extra_comparisons: Vec<ComparisonEntry> = Vec::new();
    let mut detected_runtimes: Vec<String> = Vec::new();

    // Reference anchor for "vs Cask NS" ratio column (hardened LinuxNS if available, else NativeSandbox)
    let anchor_us = refs
        .linux_ns_stats
        .map_or(refs.cold_stats.p50_us, |s| s.p50_us)
        .max(1.0);

    let fmt_vs_anchor = |p50_us: f64| -> String {
        let ratio = p50_us / anchor_us;
        if (ratio - 1.0).abs() < 0.05 {
            "1.0x (baseline)".to_owned()
        } else if ratio < 1.0 {
            format!("{:.1}x faster", 1.0 / ratio.max(0.001))
        } else {
            format!("{ratio:.1}x slower")
        }
    };

    // Seed Cask tiers into the cold-start ladder
    cold_ladder.push(LadderEntry {
        runtime: "Cask WarmPool".to_owned(),
        isolation_tier: "Pre-warmed slot (CoW + IPAM)".to_owned(),
        p50_ms: refs.warm_stats.p50_us / 1000.0,
        p95_ms: refs.warm_stats.p95_us / 1000.0,
        p99_ms: refs.warm_stats.p99_us / 1000.0,
        vs_cask_ns: fmt_vs_anchor(refs.warm_stats.p50_us),
    });
    cold_ladder.push(LadderEntry {
        runtime: "Cask caskd UDS RPC".to_owned(),
        isolation_tier: "Daemon binary RPC + WarmPool".to_owned(),
        p50_ms: refs.rpc_stats.p50_us / 1000.0,
        p95_ms: refs.rpc_stats.p95_us / 1000.0,
        p99_ms: refs.rpc_stats.p99_us / 1000.0,
        vs_cask_ns: fmt_vs_anchor(refs.rpc_stats.p50_us),
    });
    cold_ladder.push(LadderEntry {
        runtime: "Cask NativeSandbox".to_owned(),
        isolation_tier: "Fresh CoW rootfs + IPAM + launch".to_owned(),
        p50_ms: refs.cold_stats.p50_us / 1000.0,
        p95_ms: refs.cold_stats.p95_us / 1000.0,
        p99_ms: refs.cold_stats.p99_us / 1000.0,
        vs_cask_ns: fmt_vs_anchor(refs.cold_stats.p50_us),
    });
    if let Some(ns) = refs.linux_ns_stats {
        cold_ladder.push(LadderEntry {
            runtime: "Cask LinuxNS".to_owned(),
            isolation_tier: "USER/NS/UTS/IPC + cgv2 + seccomp".to_owned(),
            p50_ms: ns.p50_us / 1000.0,
            p95_ms: ns.p95_us / 1000.0,
            p99_ms: ns.p99_us / 1000.0,
            vs_cask_ns: "1.0x (anchor)".to_owned(),
        });
    }
    if let Some(ns_alp) = refs.linux_ns_alpine_stats {
        cold_ladder.push(LadderEntry {
            runtime: "Cask LinuxNS (Alpine)".to_owned(),
            isolation_tier: "pivot_root Alpine + cgv2 + seccomp".to_owned(),
            p50_ms: ns_alp.p50_us / 1000.0,
            p95_ms: ns_alp.p95_us / 1000.0,
            p99_ms: ns_alp.p99_us / 1000.0,
            vs_cask_ns: fmt_vs_anchor(ns_alp.p50_us),
        });
    }
    if let Some(vm_ms) = refs.vm_boot_ms {
        let vm_us = vm_ms * 1000.0;
        let accel = if rt.capabilities().kvm_available {
            "KVM"
        } else {
            "TCG"
        };
        cold_ladder.push(LadderEntry {
            runtime: format!("Cask QEMU Linux 7.2 VM ({accel})"),
            isolation_tier: "Full Linux kernel + virtio-blk/fs".to_owned(),
            p50_ms: vm_ms,
            p95_ms: vm_ms,
            p99_ms: vm_ms,
            vs_cask_ns: fmt_vs_anchor(vm_us),
        });
    }

    // Seed Cask tiers into the Exec ladder
    if let Some(ce) = refs.cask_exec_stats {
        exec_ladder.push(LadderEntry {
            runtime: "Cask cask-init (AF_UNIX)".to_owned(),
            isolation_tier: "Binary wire hot-standby PID1".to_owned(),
            p50_ms: ce.p50_us / 1000.0,
            p95_ms: ce.p95_us / 1000.0,
            p99_ms: ce.p99_us / 1000.0,
            vs_cask_ns: "1.0x (fastest)".to_owned(),
        });
    }
    if let Some(nse) = refs.linux_ns_exec_stats {
        let base_e = refs
            .cask_exec_stats
            .map_or(nse.p50_us, |s| s.p50_us)
            .max(1.0);
        exec_ladder.push(LadderEntry {
            runtime: "Cask LinuxNS isolated exec".to_owned(),
            isolation_tier: "NS + cgv2 + seccomp-BPF".to_owned(),
            p50_ms: nse.p50_us / 1000.0,
            p95_ms: nse.p95_us / 1000.0,
            p99_ms: nse.p99_us / 1000.0,
            vs_cask_ns: format!("{:.1}x vs wire", nse.p50_us / base_e),
        });
    }
    if let Some(vme) = refs.vm_exec_stats {
        let base_e = refs
            .cask_exec_stats
            .map_or(vme.p50_us, |s| s.p50_us)
            .max(1.0);
        let accel = if rt.capabilities().kvm_available {
            "KVM"
        } else {
            "TCG"
        };
        exec_ladder.push(LadderEntry {
            runtime: format!("Cask QEMU VM cask-init ({accel})"),
            isolation_tier: "virtio-serial inside Linux 7.2 VM".to_owned(),
            p50_ms: vme.p50_us / 1000.0,
            p95_ms: vme.p95_us / 1000.0,
            p99_ms: vme.p99_us / 1000.0,
            vs_cask_ns: format!("{:.1}x vs wire", vme.p50_us / base_e),
        });
    }

    // Seed Docker if already measured
    if let (Some(d_cold), Some(d_ver)) = (docker_cold, docker_version) {
        detected_runtimes.push(format!("Docker {d_ver}"));
        cold_ladder.push(LadderEntry {
            runtime: format!("Docker {d_ver}"),
            isolation_tier: "dockerd + containerd + runc + overlay2".to_owned(),
            p50_ms: d_cold.p50_us / 1000.0,
            p95_ms: d_cold.p95_us / 1000.0,
            p99_ms: d_cold.p99_us / 1000.0,
            vs_cask_ns: fmt_vs_anchor(d_cold.p50_us),
        });
    }
    if let (Some(d_exec), Some(d_ver)) = (docker_exec, docker_version) {
        let base_e = refs
            .cask_exec_stats
            .map_or(d_exec.p50_us, |s| s.p50_us)
            .max(1.0);
        exec_ladder.push(LadderEntry {
            runtime: format!("docker exec ({d_ver})"),
            isolation_tier: "dockerd -> containerd -> runc exec".to_owned(),
            p50_ms: d_exec.p50_us / 1000.0,
            p95_ms: d_exec.p95_us / 1000.0,
            p99_ms: d_exec.p99_us / 1000.0,
            vs_cask_ns: format!("{:.1}x vs wire", d_exec.p50_us / base_e),
        });
    }

    let docker_burst_rate = docker_burst_ms.map(|ms| 8_000.0 / ms.max(0.01));
    let fmt_vs_docker_rate = |rate: f64| -> String {
        match docker_burst_rate {
            Some(dr) => format!("{:.1}x vs Docker", rate / dr.max(0.01)),
            None => "-".to_owned(),
        }
    };

    let cask_rate = 32_000.0 / refs.cask_burst_ms.max(0.01);
    burst_ladder.push(BurstEntry {
        runtime: "Cask NativeSandbox".to_owned(),
        isolation_tier: "CoW rootfs + IPAM".to_owned(),
        concurrency: 32,
        total_ms: refs.cask_burst_ms,
        rate_per_sec: cask_rate,
        vs_docker: fmt_vs_docker_rate(cask_rate),
    });
    if let Some(ns_ms) = refs.cask_ns_burst_ms {
        let ns_rate = 16_000.0 / ns_ms.max(0.01);
        burst_ladder.push(BurstEntry {
            runtime: "Cask LinuxNS".to_owned(),
            isolation_tier: "NS + cgv2 + seccomp".to_owned(),
            concurrency: 16,
            total_ms: ns_ms,
            rate_per_sec: ns_rate,
            vs_docker: fmt_vs_docker_rate(ns_rate),
        });
    }
    if let (Some(d_ms), Some(d_ver)) = (docker_burst_ms, docker_version) {
        let d_rate = 8_000.0 / d_ms.max(0.01);
        burst_ladder.push(BurstEntry {
            runtime: format!("Docker {d_ver}"),
            isolation_tier: "dockerd + overlay2".to_owned(),
            concurrency: 8,
            total_ms: d_ms,
            rate_per_sec: d_rate,
            vs_docker: "1.0x (Docker)".to_owned(),
        });
    }

    if !json_output {
        println!(
            "Running LIVE multi-runtime baselines (bare OS, unshare, bwrap, systemd-run, runc/crun, podman, language runtimes, storage/compression CLI tools)..."
        );
    }

    // -------------------------------------------------------------------------
    // 1. Bare Linux fork+exec OS Floor (`/usr/bin/true`)
    // -------------------------------------------------------------------------
    if let Some(bare) = bench_cmd("/usr/bin/true", &[], 20).await {
        cold_ladder.push(LadderEntry {
            runtime: "Bare Linux fork+exec".to_owned(),
            isolation_tier: "None (OS floor: /usr/bin/true)".to_owned(),
            p50_ms: bare.p50_us / 1000.0,
            p95_ms: bare.p95_us / 1000.0,
            p99_ms: bare.p99_us / 1000.0,
            vs_cask_ns: fmt_vs_anchor(bare.p50_us),
        });
    }

    // -------------------------------------------------------------------------
    // 2. util-linux `unshare` (raw user/uts/ipc/pid/mount namespaces)
    // -------------------------------------------------------------------------
    if let Some(ver) = tool_version("unshare", &["--version"]).await {
        let args = [
            "--user",
            "--map-root-user",
            "--uts",
            "--ipc",
            "--pid",
            "--fork",
            "--mount-proc",
            "/bin/true",
        ];
        if let Some(st) = bench_cmd("unshare", &args, 15).await {
            let short = parse_version_token(&ver).unwrap_or_else(|| "util-linux".to_owned());
            detected_runtimes.push(format!("unshare {short}"));
            cold_ladder.push(LadderEntry {
                runtime: format!("unshare {short}"),
                isolation_tier: "USER/UTS/IPC/PID NS (no pivot/seccomp/cg)".to_owned(),
                p50_ms: st.p50_us / 1000.0,
                p95_ms: st.p95_us / 1000.0,
                p99_ms: st.p99_us / 1000.0,
                vs_cask_ns: fmt_vs_anchor(st.p50_us),
            });
            extra_comparisons.push(ComparisonEntry {
                benchmark: "Cold NS start vs util-linux unshare".to_owned(),
                cask_value: format!("{:.2} ms (Cask LinuxNS)", anchor_us / 1000.0),
                baseline_name: format!("unshare {short}"),
                baseline_value: format!("{:.2} ms (no seccomp/cg)", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, anchor_us),
            });

            if let Some(ms) = bench_burst_cmd("unshare", &args, 16).await {
                let rate = 16_000.0 / ms.max(0.01);
                burst_ladder.push(BurstEntry {
                    runtime: format!("unshare {short}"),
                    isolation_tier: "Raw namespaces".to_owned(),
                    concurrency: 16,
                    total_ms: ms,
                    rate_per_sec: rate,
                    vs_docker: fmt_vs_docker_rate(rate),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Bubblewrap (`bwrap`) — sandbox used by Flatpak, Nix, Buildbox, AI agents
    // -------------------------------------------------------------------------
    if let Some(ver) = tool_version("bwrap", &["--version"]).await {
        let short = parse_version_token(&ver).unwrap_or_default();
        let bwrap_args: Vec<String> = if let Some(alp) = alpine_rootfs {
            vec![
                "--bind".to_owned(),
                alp.display().to_string(),
                "/".to_owned(),
                "--proc".to_owned(),
                "/proc".to_owned(),
                "--dev".to_owned(),
                "/dev".to_owned(),
                "--unshare-all".to_owned(),
                "--uid".to_owned(),
                "0".to_owned(),
                "--gid".to_owned(),
                "0".to_owned(),
                "/bin/true".to_owned(),
            ]
        } else {
            vec![
                "--ro-bind".to_owned(),
                "/".to_owned(),
                "/".to_owned(),
                "--unshare-all".to_owned(),
                "--die-with-parent".to_owned(),
                "/bin/true".to_owned(),
            ]
        };
        let arg_refs: Vec<&str> = bwrap_args.iter().map(String::as_str).collect();
        if let Some(st) = bench_cmd("bwrap", &arg_refs, 15).await {
            let label = format!("bwrap {short}");
            detected_runtimes.push(label.clone());
            let tier = if alpine_rootfs.is_some() {
                "pivot_root Alpine + --unshare-all (no cg)".to_owned()
            } else {
                "Host ro-bind + --unshare-all".to_owned()
            };
            cold_ladder.push(LadderEntry {
                runtime: label.clone(),
                isolation_tier: tier,
                p50_ms: st.p50_us / 1000.0,
                p95_ms: st.p95_us / 1000.0,
                p99_ms: st.p99_us / 1000.0,
                vs_cask_ns: fmt_vs_anchor(st.p50_us),
            });
            let cask_ref_us = refs.linux_ns_alpine_stats.map_or(anchor_us, |s| s.p50_us);
            extra_comparisons.push(ComparisonEntry {
                benchmark: "Alpine sandbox start vs Bubblewrap".to_owned(),
                cask_value: format!("{:.2} ms (Cask NS+cg+sec)", cask_ref_us / 1000.0),
                baseline_name: label.clone(),
                baseline_value: format!("{:.2} ms (Alpine)", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, cask_ref_us),
            });

            if let Some(ms) = bench_burst_cmd("bwrap", &arg_refs, 16).await {
                let rate = 16_000.0 / ms.max(0.01);
                burst_ladder.push(BurstEntry {
                    runtime: label,
                    isolation_tier: "Alpine pivot_root + NS".to_owned(),
                    concurrency: 16,
                    total_ms: ms,
                    rate_per_sec: rate,
                    vs_docker: fmt_vs_docker_rate(rate),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 4. `systemd-run --user` (cgroups v2 transient unit with MemoryMax + TasksMax)
    // -------------------------------------------------------------------------
    if let Some(ver) = tool_version("systemd-run", &["--version"]).await {
        let short = parse_version_token(&ver).unwrap_or_else(|| "systemd".to_owned());
        let args = [
            "--user",
            "--wait",
            "--quiet",
            "--collect",
            "-p",
            "MemoryMax=64M",
            "-p",
            "TasksMax=64",
            "/bin/true",
        ];
        if let Some(st) = bench_cmd("systemd-run", &args, 10).await {
            let label = format!("systemd-run {short}");
            detected_runtimes.push(label.clone());
            cold_ladder.push(LadderEntry {
                runtime: label.clone(),
                isolation_tier: "cgroups v2 unit (D-Bus, no NS/seccomp)".to_owned(),
                p50_ms: st.p50_us / 1000.0,
                p95_ms: st.p95_us / 1000.0,
                p99_ms: st.p99_us / 1000.0,
                vs_cask_ns: fmt_vs_anchor(st.p50_us),
            });
            extra_comparisons.push(ComparisonEntry {
                benchmark: "cgroups v2 isolated start vs systemd-run".to_owned(),
                cask_value: format!("{:.2} ms (Cask LinuxNS)", anchor_us / 1000.0),
                baseline_name: label.clone(),
                baseline_value: format!("{:.2} ms (D-Bus unit)", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, anchor_us),
            });

            if let Some(ms) = bench_burst_cmd("systemd-run", &args, 8).await {
                let rate = 8_000.0 / ms.max(0.01);
                burst_ladder.push(BurstEntry {
                    runtime: label,
                    isolation_tier: "cgroups v2 D-Bus unit".to_owned(),
                    concurrency: 8,
                    total_ms: ms,
                    rate_per_sec: rate,
                    vs_docker: fmt_vs_docker_rate(rate),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. OCI Runtimes: `runc` and `crun` (rootless OCI bundle with real Alpine rootfs)
    // -------------------------------------------------------------------------
    if let Some(alp) = alpine_rootfs {
        for oci_bin in ["runc", "crun"] {
            if let Some(ver) = tool_version(oci_bin, &["--version"]).await {
                let short = parse_version_token(&ver).unwrap_or_default();
                let label = format!("{oci_bin} {short}");
                if let Some((cold_st, exec_st, burst_ms)) =
                    bench_oci_runtime(oci_bin, &base_dir.join(format!("oci-{oci_bin}")), alp).await
                {
                    detected_runtimes.push(label.clone());
                    cold_ladder.push(LadderEntry {
                        runtime: label.clone(),
                        isolation_tier: "OCI rootless bundle (Alpine pivot_root)".to_owned(),
                        p50_ms: cold_st.p50_us / 1000.0,
                        p95_ms: cold_st.p95_us / 1000.0,
                        p99_ms: cold_st.p99_us / 1000.0,
                        vs_cask_ns: fmt_vs_anchor(cold_st.p50_us),
                    });

                    let cask_alp_us = refs.linux_ns_alpine_stats.map_or(anchor_us, |s| s.p50_us);
                    extra_comparisons.push(ComparisonEntry {
                        benchmark: format!("OCI Alpine cold run vs {oci_bin}"),
                        cask_value: format!("{:.2} ms (Cask NS+Alpine)", cask_alp_us / 1000.0),
                        baseline_name: label.clone(),
                        baseline_value: format!("{:.2} ms (rootless OCI)", cold_st.p50_us / 1000.0),
                        speedup: ratio_label(cold_st.p50_us, cask_alp_us),
                    });

                    if let Some(es) = exec_st {
                        let base_e = refs
                            .cask_exec_stats
                            .map_or(es.p50_us, |s| s.p50_us)
                            .max(1.0);
                        exec_ladder.push(LadderEntry {
                            runtime: format!("{oci_bin} exec ({short})"),
                            isolation_tier: "OCI rootless exec into Alpine".to_owned(),
                            p50_ms: es.p50_us / 1000.0,
                            p95_ms: es.p95_us / 1000.0,
                            p99_ms: es.p99_us / 1000.0,
                            vs_cask_ns: format!("{:.1}x vs wire", es.p50_us / base_e),
                        });
                        if let Some(ce) = refs.cask_exec_stats {
                            extra_comparisons.push(ComparisonEntry {
                                benchmark: format!("Live Exec vs {oci_bin} exec"),
                                cask_value: format!(
                                    "{:.2} ms (cask-init wire)",
                                    ce.p50_us / 1000.0
                                ),
                                baseline_name: format!("{oci_bin} exec {short}"),
                                baseline_value: format!("{:.2} ms (p50)", es.p50_us / 1000.0),
                                speedup: ratio_label(es.p50_us, ce.p50_us),
                            });
                        }
                    }

                    if let Some(b_ms) = burst_ms {
                        let rate = 16_000.0 / b_ms.max(0.01);
                        burst_ladder.push(BurstEntry {
                            runtime: label,
                            isolation_tier: "OCI rootless Alpine".to_owned(),
                            concurrency: 16,
                            total_ms: b_ms,
                            rate_per_sec: rate,
                            vs_docker: fmt_vs_docker_rate(rate),
                        });
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // 6. Podman (if installed & has a cached local image)
    // -------------------------------------------------------------------------
    if let Some(ver) = tool_version("podman", &["--version"]).await {
        if let Some(img) = detect_podman_image().await {
            let short = parse_version_token(&ver).unwrap_or_default();
            let label = format!("Podman {short}");
            let run_args = ["run", "--rm", "--entrypoint", "/bin/true", img.as_str()];
            if let Some(st) = bench_cmd("podman", &run_args, 5).await {
                detected_runtimes.push(label.clone());
                cold_ladder.push(LadderEntry {
                    runtime: label.clone(),
                    isolation_tier: "Daemonless OCI (conmon + crun/runc)".to_owned(),
                    p50_ms: st.p50_us / 1000.0,
                    p95_ms: st.p95_us / 1000.0,
                    p99_ms: st.p99_us / 1000.0,
                    vs_cask_ns: fmt_vs_anchor(st.p50_us),
                });
                extra_comparisons.push(ComparisonEntry {
                    benchmark: "Cold container start vs Podman".to_owned(),
                    cask_value: format!("{:.2} ms (Cask LinuxNS)", anchor_us / 1000.0),
                    baseline_name: label.clone(),
                    baseline_value: format!("{:.2} ms (p50)", st.p50_us / 1000.0),
                    speedup: ratio_label(st.p50_us, anchor_us),
                });
                if let Some(ms) = bench_burst_cmd("podman", &run_args, 8).await {
                    let rate = 8_000.0 / ms.max(0.01);
                    burst_ladder.push(BurstEntry {
                        runtime: label,
                        isolation_tier: "Podman daemonless".to_owned(),
                        concurrency: 8,
                        total_ms: ms,
                        rate_per_sec: rate,
                        vs_docker: fmt_vs_docker_rate(rate),
                    });
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // 7. Language / Serverless Runtime Cold Starts (Bun, Python, Deno, Node.js)
    // -------------------------------------------------------------------------
    let lang_probes: [(&str, &[&str], &str); 4] = [
        (
            "bun",
            &["-e", ""],
            "JS/TS runtime cold start (no isolation)",
        ),
        ("python3", &["-c", ""], "CPython interpreter cold start"),
        ("deno", &["eval", ""], "V8/Deno runtime cold start"),
        ("node", &["-e", ""], "V8/Node.js runtime cold start"),
    ];
    for (bin, args, tier) in lang_probes {
        if let Some(ver) = tool_version(bin, &["--version"]).await {
            if let Some(st) = bench_cmd(bin, args, 10).await {
                let short = parse_version_token(&ver).unwrap_or_default();
                let label = format!("{bin} {short}");
                detected_runtimes.push(label.clone());
                cold_ladder.push(LadderEntry {
                    runtime: label,
                    isolation_tier: tier.to_owned(),
                    p50_ms: st.p50_us / 1000.0,
                    p95_ms: st.p95_us / 1000.0,
                    p99_ms: st.p99_us / 1000.0,
                    vs_cask_ns: fmt_vs_anchor(st.p50_us),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 8. Storage, Branching, Compression & Hashing CLI Tool Baselines
    // -------------------------------------------------------------------------
    // 8a. 64 MiB file hashing: Cask Rayon BLAKE3 vs GNU `sha256sum`
    let hash_file = base_dir.join("payload_64m.bin");
    fs::write(&hash_file, sample_mem_64m)?;
    if let Some(st) = bench_cmd("sha256sum", &[&hash_file.display().to_string()], 3).await {
        let gbs = (sample_mem_64m.len() as f64 / (1024.0 * 1024.0 * 1024.0)) / (st.p50_us / 1e6);
        extra_comparisons.push(ComparisonEntry {
            benchmark: "Image layer hashing (64 MiB) vs sha256sum".to_owned(),
            cask_value: format!("{:.2} ms (BLAKE3 Rayon)", refs.blake3_us / 1000.0),
            baseline_name: "GNU sha256sum".to_owned(),
            baseline_value: format!("{:.2} ms ({gbs:.2} GB/s)", st.p50_us / 1000.0),
            speedup: ratio_label(st.p50_us, refs.blake3_us),
        });
    }

    // 8b. 15 MiB / 120-file rootfs materialization: Cask Btrfs FICLONE vs `rsync -a` & `tar`
    if tool_version("rsync", &["--version"]).await.is_some() {
        let mut samples = Vec::with_capacity(5);
        for i in 0..5 {
            let dst = base_dir.join(format!("rsync_dst_{i}"));
            let src_arg = format!("{}/", tpl_rootfs_dir.display());
            let dst_arg = format!("{}/", dst.display());
            let t0 = Instant::now();
            let ok = Command::new("rsync")
                .args(["-a", &src_arg, &dst_arg])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            if ok {
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            let _ = fs::remove_dir_all(&dst);
        }
        if !samples.is_empty() {
            let st = LatencyStats::from_nanos(&samples);
            extra_comparisons.push(ComparisonEntry {
                benchmark: "Rootfs clone (15 MiB) vs rsync -a".to_owned(),
                cask_value: format!("{:.2} ms (Btrfs FICLONE)", refs.cow_rootfs_us / 1000.0),
                baseline_name: "rsync -a".to_owned(),
                baseline_value: format!("{:.2} ms", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, refs.cow_rootfs_us),
            });
        }
    }

    if tool_version("tar", &["--version"]).await.is_some() {
        let tar_archive = base_dir.join("rootfs_15m.tar");
        let packed = Command::new("tar")
            .args([
                "-cf",
                &tar_archive.display().to_string(),
                "-C",
                &tpl_rootfs_dir.display().to_string(),
                ".",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if packed {
            let mut samples = Vec::with_capacity(5);
            for i in 0..5 {
                let dst = base_dir.join(format!("tar_dst_{i}"));
                fs::create_dir_all(&dst)?;
                let t0 = Instant::now();
                let ok = Command::new("tar")
                    .args([
                        "-xf",
                        &tar_archive.display().to_string(),
                        "-C",
                        &dst.display().to_string(),
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await
                    .is_ok_and(|s| s.success());
                if ok {
                    samples.push(t0.elapsed().as_nanos() as u64);
                }
                let _ = fs::remove_dir_all(&dst);
            }
            if !samples.is_empty() {
                let st = LatencyStats::from_nanos(&samples);
                extra_comparisons.push(ComparisonEntry {
                    benchmark: "Rootfs unpack (15 MiB) vs GNU tar -xf".to_owned(),
                    cask_value: format!("{:.2} ms (Btrfs FICLONE)", refs.cow_rootfs_us / 1000.0),
                    baseline_name: "GNU tar -xf".to_owned(),
                    baseline_value: format!("{:.2} ms", st.p50_us / 1000.0),
                    speedup: ratio_label(st.p50_us, refs.cow_rootfs_us),
                });
            }
        }
    }

    // 8c. 1 GiB DB Volume Branching: Cask O(1) FICLONE vs `qemu-img create -f qcow2 -b` vs `cp --reflink=never`
    if tool_version("qemu-img", &["--version"]).await.is_some() {
        let mut samples = Vec::with_capacity(10);
        for i in 0..10 {
            let dst = base_dir.join(format!("db_branch_{i}.qcow2"));
            let t0 = Instant::now();
            let ok = Command::new("qemu-img")
                .args([
                    "create",
                    "-f",
                    "qcow2",
                    "-b",
                    &db_vol_1gb.display().to_string(),
                    "-F",
                    "raw",
                    &dst.display().to_string(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            if ok {
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            let _ = fs::remove_file(&dst);
        }
        if !samples.is_empty() {
            let st = LatencyStats::from_nanos(&samples);
            extra_comparisons.push(ComparisonEntry {
                benchmark: "1 GiB DB volume branch vs qemu-img qcow2".to_owned(),
                cask_value: format!("{:.3} ms (O(1) FICLONE)", refs.cow_db_branch_us / 1000.0),
                baseline_name: "qemu-img qcow2 -b".to_owned(),
                baseline_value: format!("{:.2} ms", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, refs.cow_db_branch_us),
            });
        }
    }

    // 8d. 64 MiB Memory Snapshot Compression & Restore: Cask vs `lz4`, `zstd`, `gzip`
    let compress_tools: [(&str, &str); 3] = [
        ("lz4", "lz4 CLI"),
        ("zstd", "zstd -1 CLI"),
        ("gzip", "gzip -1 CLI"),
    ];
    for (bin, label) in compress_tools {
        if tool_version(bin, &["--version"]).await.is_none() {
            continue;
        }
        let comp_path = base_dir.join(format!("mem_64m.{bin}"));
        let decomp_path = base_dir.join(format!("mem_64m.{bin}.raw"));

        let compressed_ok = match bin {
            "gzip" => {
                let out = Command::new("gzip")
                    .args(["-1", "-f", "-c"])
                    .arg(&hash_file)
                    .output()
                    .await;
                out.is_ok_and(|o| o.status.success() && fs::write(&comp_path, &o.stdout).is_ok())
            }
            "zstd" => Command::new("zstd")
                .args(["-1", "-f", "-q", "-o"])
                .arg(&comp_path)
                .arg(&hash_file)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success()),
            _ => Command::new("lz4")
                .args(["-f", "-q"])
                .arg(&hash_file)
                .arg(&comp_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success()),
        };

        if !compressed_ok {
            continue;
        }

        let mut dec_samples = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            let ok = match bin {
                "gzip" => {
                    let out = Command::new("gzip")
                        .args(["-d", "-c"])
                        .arg(&comp_path)
                        .output()
                        .await;
                    out.is_ok_and(|o| o.status.success() && o.stdout.len() == sample_mem_64m.len())
                }
                "zstd" => Command::new("zstd")
                    .args(["-d", "-f", "-q", "-o"])
                    .arg(&decomp_path)
                    .arg(&comp_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await
                    .is_ok_and(|s| s.success()),
                _ => Command::new("lz4")
                    .args(["-d", "-f", "-q"])
                    .arg(&comp_path)
                    .arg(&decomp_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await
                    .is_ok_and(|s| s.success()),
            };
            if ok {
                dec_samples.push(t0.elapsed().as_nanos() as u64);
            }
            let _ = fs::remove_file(&decomp_path);
        }
        let _ = fs::remove_file(&comp_path);

        if !dec_samples.is_empty() {
            let st = LatencyStats::from_nanos(&dec_samples);
            let gbs =
                (sample_mem_64m.len() as f64 / (1024.0 * 1024.0 * 1024.0)) / (st.p50_us / 1e6);
            extra_results.push(BenchEntry {
                category: "Baseline".to_owned(),
                name: format!("{label} decompress (64 MiB RAM snapshot)"),
                p50_us: st.p50_us,
                p95_us: st.p95_us,
                p99_us: st.p99_us,
                throughput: format!("{gbs:.2} GB/s"),
                note: "Sequential CLI decompress to memory/disk".to_owned(),
            });
            extra_comparisons.push(ComparisonEntry {
                benchmark: format!("64 MiB RAM snapshot restore vs {label}"),
                cask_value: format!(
                    "{:.2} ms (Rayon LZ4) / {:.3} ms (mmap)",
                    refs.snap_lz4_restore_us / 1000.0,
                    refs.snap_mmap_us / 1000.0
                ),
                baseline_name: label.to_owned(),
                baseline_value: format!("{:.2} ms ({gbs:.2} GB/s)", st.p50_us / 1000.0),
                speedup: ratio_label(st.p50_us, refs.snap_lz4_restore_us),
            });
        }
    }

    // Sort ladders fastest-to-slowest for crisp readability
    cold_ladder.sort_by(|a, b| a.p50_ms.total_cmp(&b.p50_ms));
    exec_ladder.sort_by(|a, b| a.p50_ms.total_cmp(&b.p50_ms));
    burst_ladder.sort_by(|a, b| b.rate_per_sec.total_cmp(&a.rate_per_sec));

    let _ = fs::remove_dir_all(&base_dir);

    Ok(BaselineSuiteOutput {
        cold_start_ladder: cold_ladder,
        exec_ladder,
        burst_ladder,
        extra_results,
        extra_comparisons,
        detected_runtimes,
    })
}

/// Benchmarks Cask's hardened `LinuxNamespaceBackend` on a real Alpine OCI rootfs (`pivot_root`),
/// plus live `exec_isolated` and 16-container concurrent burst.
#[cfg(target_os = "linux")]
pub async fn bench_cask_linux_ns_extras(
    rt: &Arc<CaskRuntime>,
    alpine_rootfs: Option<&Path>,
) -> cask::Result<(Option<LatencyStats>, Option<LatencyStats>, Option<f64>)> {
    // 1. Real Alpine OCI `pivot_root` + cgroups v2 + seccomp-BPF cold start+teardown (15x)
    let alpine_stats = if let Some(alp) = alpine_rootfs {
        let mut samples = Vec::with_capacity(15);
        for _ in 0..15 {
            let spec = BoxSpec::builder(Profile::Web)
                .backend(BackendKind::LinuxNamespace)
                .modules(|m| m.vsock_control = false)
                .image(ImageSource::RootfsDir {
                    path: alp.to_path_buf(),
                })
                .command(["/bin/true"])
                .build()?;
            let id = spec.id.clone();
            let t0 = Instant::now();
            let _ = rt.create_and_start(spec).await?;
            let _ = rt.destroy(&id).await;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        Some(LatencyStats::from_nanos(&samples))
    } else {
        None
    };

    // 2. Live `LinuxNamespace` isolated exec (15x)
    let exec_stats = {
        let mut builder = BoxSpec::builder(Profile::Web)
            .backend(BackendKind::LinuxNamespace)
            .modules(|m| m.vsock_control = false)
            .command(["/bin/sleep", "30"]);
        if let Some(alp) = alpine_rootfs {
            builder = builder.image(ImageSource::RootfsDir {
                path: alp.to_path_buf(),
            });
        }
        let spec = builder.build()?;
        let id = spec.id.clone();
        let _ = rt.create_and_start(spec).await?;
        let mut samples = Vec::with_capacity(15);
        for _ in 0..15 {
            let t0 = Instant::now();
            let out = rt
                .exec(&id, ExecRequest::new(["/bin/echo", "ns-exec-ok"]))
                .await?;
            if out.exit_code == 0 {
                samples.push(t0.elapsed().as_nanos() as u64);
            }
        }
        let _ = rt.destroy(&id).await;
        (!samples.is_empty()).then(|| LatencyStats::from_nanos(&samples))
    };

    // 3. Concurrent 16-container hardened `LinuxNamespace` burst
    let burst_ms = {
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let rt_c = Arc::clone(rt);
            handles.push(tokio::spawn(async move {
                let spec = BoxSpec::builder(Profile::Web)
                    .backend(BackendKind::LinuxNamespace)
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
        Some(t0.elapsed().as_secs_f64() * 1000.0)
    };

    Ok((alpine_stats, exec_stats, burst_ms))
}

#[cfg(not(target_os = "linux"))]
pub async fn bench_cask_linux_ns_extras(
    _rt: &Arc<CaskRuntime>,
    _alpine_rootfs: Option<&Path>,
) -> cask::Result<(Option<LatencyStats>, Option<LatencyStats>, Option<f64>)> {
    Ok((None, None, None))
}

async fn bench_oci_runtime(
    oci_bin: &str,
    dir: &Path,
    alpine_rootfs: &Path,
) -> Option<(LatencyStats, Option<LatencyStats>, Option<f64>)> {
    let bundle = dir.join("bundle");
    let rootfs = bundle.join("rootfs");
    let state = dir.join("state");
    fs::create_dir_all(&state).ok()?;
    clone_path(alpine_rootfs, &rootfs).ok()?;

    // Generate rootless OCI spec via `<oci_bin> spec --rootless`
    let spec_ok = Command::new(oci_bin)
        .args(["spec", "--rootless"])
        .current_dir(&bundle)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !spec_ok {
        return None;
    }

    let cfg_path = bundle.join("config.json");
    let raw = fs::read_to_string(&cfg_path).ok()?;
    let mut cfg: serde_json::Value = serde_json::from_str(&raw).ok()?;
    cfg["process"]["terminal"] = serde_json::Value::Bool(false);
    cfg["process"]["args"] = serde_json::json!(["/bin/true"]);
    cfg["root"]["readonly"] = serde_json::Value::Bool(true);
    fs::write(&cfg_path, serde_json::to_vec(&cfg).ok()?).ok()?;

    // Cold run (10x): `<oci_bin> --root <state> run -b <bundle> <id>`
    let mut cold_samples = Vec::with_capacity(10);
    for i in 0..10 {
        let cid = format!("cask-bench-{oci_bin}-{i}");
        let t0 = Instant::now();
        let ok = Command::new(oci_bin)
            .args([
                "--root",
                &state.display().to_string(),
                "run",
                "-b",
                &bundle.display().to_string(),
                &cid,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ok {
            cold_samples.push(t0.elapsed().as_nanos() as u64);
        }
    }
    if cold_samples.is_empty() {
        return None;
    }
    let cold_stats = LatencyStats::from_nanos(&cold_samples);

    // Concurrent 16-container burst with shared read-only Alpine bundle
    let t_burst = Instant::now();
    let mut handles = Vec::with_capacity(16);
    for i in 0..16 {
        let bin = oci_bin.to_owned();
        let st_str = state.display().to_string();
        let b_str = bundle.display().to_string();
        handles.push(tokio::spawn(async move {
            let cid = format!("cask-burst-{bin}-{i}");
            Command::new(&bin)
                .args(["--root", &st_str, "run", "-b", &b_str, &cid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success())
        }));
    }
    let mut ok_n = 0usize;
    for h in handles {
        if h.await.unwrap_or(false) {
            ok_n += 1;
        }
    }
    let burst_ms = (ok_n == 16).then(|| t_burst.elapsed().as_secs_f64() * 1000.0);

    // Live `<oci_bin> exec` inside a detached running container (10x)
    cfg["process"]["args"] = serde_json::json!(["/bin/sleep", "30"]);
    fs::write(&cfg_path, serde_json::to_vec(&cfg).ok()?).ok()?;
    let bg_id = format!("cask-bg-{oci_bin}");
    let bg_ok = Command::new(oci_bin)
        .args([
            "--root",
            &state.display().to_string(),
            "run",
            "-d",
            "-b",
            &bundle.display().to_string(),
            &bg_id,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());

    let exec_stats = if bg_ok {
        let mut exec_samples = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let ok = Command::new(oci_bin)
                .args([
                    "--root",
                    &state.display().to_string(),
                    "exec",
                    &bg_id,
                    "/bin/echo",
                    "oci-exec-ok",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            if ok {
                exec_samples.push(t0.elapsed().as_nanos() as u64);
            }
        }
        let _ = Command::new(oci_bin)
            .args([
                "--root",
                &state.display().to_string(),
                "kill",
                &bg_id,
                "KILL",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let _ = Command::new(oci_bin)
            .args([
                "--root",
                &state.display().to_string(),
                "delete",
                "-f",
                &bg_id,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        (!exec_samples.is_empty()).then(|| LatencyStats::from_nanos(&exec_samples))
    } else {
        None
    };

    Some((cold_stats, exec_stats, burst_ms))
}

async fn bench_cmd(program: &str, args: &[&str], iters: usize) -> Option<LatencyStats> {
    // Warmup probe to verify command works cleanly
    let probe = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .ok()?;
    if !probe.success() {
        return None;
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ok {
            samples.push(t0.elapsed().as_nanos() as u64);
        }
    }
    (!samples.is_empty()).then(|| LatencyStats::from_nanos(&samples))
}

async fn bench_burst_cmd(program: &str, args: &[&str], concurrency: usize) -> Option<f64> {
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let prog = program.to_owned();
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        handles.push(tokio::spawn(async move {
            Command::new(&prog)
                .args(&owned_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success())
        }));
    }
    let mut ok_n = 0usize;
    for h in handles {
        if h.await.unwrap_or(false) {
            ok_n += 1;
        }
    }
    (ok_n == concurrency).then(|| t0.elapsed().as_secs_f64() * 1000.0)
}

async fn tool_version(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s
        .lines()
        .next()
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| {
            std::str::from_utf8(&out.stderr)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
        });
    Some(line.trim().to_owned())
}

async fn detect_podman_image() -> Option<String> {
    let out = Command::new("podman")
        .args(["images", "--format", "{{.Repository}}:{{.Tag}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let list = String::from_utf8_lossy(&out.stdout);
    let candidates: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains("<none>"))
        .collect();
    candidates
        .iter()
        .find(|i| i.contains("alpine"))
        .or_else(|| candidates.first())
        .map(|s| (*s).to_owned())
}

fn parse_version_token(line: &str) -> Option<String> {
    line.split_whitespace()
        .find(|tok| {
            let trimmed = tok.trim_start_matches('v');
            trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
                && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .map(|s| s.trim_start_matches('v').trim_end_matches('.').to_owned())
}

fn ratio_label(baseline_us: f64, cask_us: f64) -> String {
    let r = baseline_us / cask_us.max(1.0);
    if r >= 1.0 {
        format!("{r:.1}x faster")
    } else {
        format!("{:.1}x slower", 1.0 / r.max(0.001))
    }
}

/// Pretty-prints the multi-runtime comparison ladders (cold start, live exec, burst throughput).
pub fn print_multi_runtime_tables(
    cold_ladder: &[LadderEntry],
    exec_ladder: &[LadderEntry],
    burst_ladder: &[BurstEntry],
) {
    if !cold_ladder.is_empty() {
        println!(
            "\n--- COLD LIFECYCLE LADDER (ALL DETECTED RUNTIMES, FASTEST -> SLOWEST) ----------"
        );
        println!(
            "{:<32} {:<38} {:>9} {:>9} {:>14}",
            "RUNTIME", "ISOLATION TIER", "P50", "P99", "VS CASK NS"
        );
        println!("{}", "-".repeat(110));
        for row in cold_ladder {
            println!(
                "{:<32} {:<38} {:>9} {:>9} {:>14}",
                trim_str(&row.runtime, 32),
                trim_str(&row.isolation_tier, 38),
                fmt_ms(row.p50_ms),
                fmt_ms(row.p99_ms),
                row.vs_cask_ns
            );
        }
    }

    if !exec_ladder.is_empty() {
        println!(
            "\n--- LIVE EXEC LADDER (RUNNING CONTAINER / SANDBOX / VM) ------------------------"
        );
        println!(
            "{:<32} {:<38} {:>9} {:>9} {:>14}",
            "RUNTIME", "CONTROL CHANNEL", "P50", "P99", "RATIO"
        );
        println!("{}", "-".repeat(110));
        for row in exec_ladder {
            println!(
                "{:<32} {:<38} {:>9} {:>9} {:>14}",
                trim_str(&row.runtime, 32),
                trim_str(&row.isolation_tier, 38),
                fmt_ms(row.p50_ms),
                fmt_ms(row.p99_ms),
                row.vs_cask_ns
            );
        }
    }

    if !burst_ladder.is_empty() {
        println!(
            "\n--- CONCURRENT LIFECYCLE BURST THROUGHPUT (HIGHEST -> LOWEST) ------------------"
        );
        println!(
            "{:<30} {:<26} {:>7} {:>10} {:>14} {:>14}",
            "RUNTIME", "ISOLATION", "CONC", "TOTAL", "THROUGHPUT", "VS DOCKER"
        );
        println!("{}", "-".repeat(110));
        for row in burst_ladder {
            println!(
                "{:<30} {:<26} {:>7} {:>9.1}ms {:>11.1}/s {:>14}",
                trim_str(&row.runtime, 30),
                trim_str(&row.isolation_tier, 26),
                row.concurrency,
                row.total_ms,
                row.rate_per_sec,
                row.vs_docker
            );
        }
    }
}

fn fmt_ms(ms: f64) -> String {
    if ms < 1.0 {
        format!("{:.1} us", ms * 1000.0)
    } else if ms < 1000.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}

fn trim_str(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_owned()
    } else {
        format!("{}...", &s[..max.saturating_sub(3)])
    }
}
