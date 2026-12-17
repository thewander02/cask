# Cask

[![CI](https://github.com/thewander02/cask/actions/workflows/ci.yml/badge.svg)](https://github.com/thewander02/cask/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/cask-runtime.svg)](https://crates.io/crates/cask-runtime)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license)

**Cask** is a standalone, zero-daemon (or optional resident `caskd`), modular hybrid container and microVM runtime written in Rust.

It unifies lightweight container ergonomics (websites, APIs, ephemeral builders) with hardware-isolated microVM and full-VM capabilities (managed databases, custom Linux guests) behind a single composable `BoxSpec` and pluggable `BoxBackend` architecture — **with zero dependency on `dockerd`, `containerd`, or `runc`**.

## Installation

### CLI (`cask`)

Install from [crates.io](https://crates.io/crates/cask-box):

```sh
cargo install cask-box
```

Or download a prebuilt binary from [GitHub Releases](https://github.com/thewander02/cask/releases).

### Rust Library (`cask-runtime`)

```sh
cargo add cask-runtime
```

### Guest PID-1 Supervisor (`cask-init`)

```sh
cargo install cask-init
```

## Workspace Layout

This workspace can be embedded directly as a Rust library (`cask-runtime`), installed as the `cask` CLI (`cask-box`), or run as a resident daemon (`cask daemon`):

- `crates/cask` (`cask-runtime`) — Core runtime library:
  - Modular `BoxSpec`, `Profile::{Web, Database, FullVm, Builder}`, and 10 toggleable `ModuleSet` flags.
  - Native parallel OCI Registry v2 pull client (`RegistryClient` — Docker Hub, GHCR, any public or private OCI registry with Bearer & Basic auth, `~/.docker/config.json` / Podman `auth.json` / `credHelpers` / env tokens, multi-arch resolution, parallel SHA-256-verified layer downloads), **multi-stage `Containerfile` / `Dockerfile` builder** (`ImageBuilder`: `FROM ... AS <stage>` + `COPY --from=<stage>`, BLAKE3 content-addressed layer caching — **0.11 ms / 678× faster cached rebuilds**, isolated `LinuxNamespace` `RUN`), **portable `.tar.gz` `export`/`import`**, **CoW layer-chain caching** (`OciStore`), and bootable microVM `RootfsBuilder` (static musl `/sbin/cask-init` + `mkfs.ext4 -d`).
  - Declarative multi-service stack orchestrator (`StackOrchestrator`: zero-dependency `cask.toml` / `cask.json` parser, topological parallel DAG waves, `depends_on` health checks, multi-replica scaling, automatic `CASK_SERVICE_<NAME>_IP` service discovery — **14.2 ms 3-Box stack up**, `cask up` / `cask down`).
  - O(1) Copy-on-Write storage (`APFS clonefile(2)`, parallel Linux `ioctl(FICLONE)`, `zfs clone`), sparse direct block volumes, and multi-core SIMD BLAKE3 CAS.
  - 4 KiB-aligned demand-paged `mmap` `.casksnap` snapshot engine + **128-bit SIMD zero-page elision `SparseLz4Parallel`** (**16.0 GB/s restore, 831× compression ratio** into demand-zeroed anonymous `MmapMut`) + Rayon multi-core THP LZ4 + parallel dirty-page incremental diffing.
  - Zero-JSON binary wire protocol (`CASK` v1: 20-byte fixed header + raw binary `ExecPayload`/`ExecResultPayload`/`ConfigureNetPayload` + zero-allocation `LogFrame`) over native Linux `AF_VSOCK` (`VsockListener`/`VsockStream`), `AF_UNIX`, and QEMU `virtio-serial`.
  - Interactive POSIX PTY terminal sessions (`PtyRunner` — `openpty` + raw `termios` + live `setns(2)` entry into running containers via `cask shell <id>`).
  - Lock-free `AtomicU64` bitmap CIDR IPAM (**179 M ops/s** with crash-recovery IP reservation & overlapping tenant VRFs), real Linux bridge/TAP/atomic `nftables` fabric (zero `DOCKER-USER`), `virtiofsd` sidecar lifecycle, zero-dep L7 `HttpIngressRouter` (**64.7k req/s** persistent keep-alive + shared upstream pool, multi-replica & weighted canary round-robin LB, per-host token-bucket `429` rate limiting, atomic blue/green `swap_route`, 5s circuit-breaker failover, longest-prefix path routing, WebSocket upgrade splice, scale-to-zero wake, built-in Prometheus `/_cask/metrics` & `/_cask/health`), and L4 `WakeProxy`.
  - Embedded zero-dep REST/JSON Control Plane API + Live Dark-Mode Web Dashboard (`CaskApiServer` — `cask ui` or `cask daemon --http 127.0.0.1:4380`, serving `/`, `/api/v1/{doctor,boxes,images,snapshots}`, `/metrics`), optional resident `CaskDaemon` (`caskd`) binary UDS RPC (`--daemon` / `CASK_DAEMON`), live cgroups v2 `cask stats` telemetry, sharded `WarmPool`, hot-standby `StandbyWorkerPool`, and 5 pluggable execution backends.
- `crates/cask-init` — Minimal (~1.1 MiB static-pie `x86_64-unknown-linux-musl` stripped, `default-features = false` pure Rust) guest PID-1 / sandbox supervisor with concurrent `AF_VSOCK` (`VMADDR_CID_ANY`, port 5000), `AF_UNIX`, and `virtio-serial` listeners, zero-DHCP raw-ioctl guest `lo`/`eth0` bringup (`cask.net=` cmdline & `OpCode::ConfigureNet`), `virtiofs` cmdline mounting, and PID-1 zombie reaping.
- `crates/cask-cli` (`cask-box`, installs the `cask` binary) — Standalone `cask` CLI (`doctor`, `pull`, `images`, `build`, `export`, `import`, `pack-rootfs`, `up`, `down`, `create`, `ps`, `stats`, `logs`, `inspect`, `exec`, `shell`, `secret`, `branch`, `snapshots`, `stop`, `rm`, `run`, `ui`, `daemon`, `bench`) and live multi-runtime benchmark suite.
- `scripts/build-guest-assets.sh` — Reproducibly builds static musl `cask-init` and downloads/strips the minimal Linux microVM kernel (`virtio-blk`, `virtio-net`, `virtio-vsock`, `virtio-fs`, `virtio-mem`, `virtio-console`, `ext4`).

## Modular Profiles

| Profile | Target Workload | Storage & Memory | Isolation & Control |
| --- | --- | --- | --- |
| `Profile::Web` | Websites, APIs, microservices | O(1) CoW OCI rootfs, `virtio-mem`, demand-paged `.casksnap` / hypervisor scale-to-zero wake | KVM microVM / hardened Linux NS / native sandbox, L7 HTTP router, `vsock` binary logs & live secret injection |
| `Profile::Database` | PostgreSQL, Redis, stateful engines | Dedicated sparse `virtio-blk` / ZFS zvol, direct I/O tuning, O(1) CoW DB branching | Isolated kernel page cache, live RAM resize, graceful drain |
| `Profile::FullVm` | Full Linux OS / dev boxes | Writable OS disk image + `virtiofsd` mounts | Cloud Hypervisor / QEMU-KVM, `systemd` or `cask-init`, serial/VNC/SSH console |
| `Profile::Builder` | Untrusted user builds | Disposable CoW rootfs + strict CPU/RAM/PID quotas | Hardened namespaces (`pivot_root` + cgroups v2 + seccomp-BPF) or ephemeral microVM |

## Execution Backends

1. **Cloud Hypervisor (`BackendKind::CloudHypervisor`)** — Native Rust HTTP-over-UDS VMM driver for Linux KVM microVMs and full VMs (`virtio-blk`, `virtiofsd`, `virtio-net`, `virtio-vsock`, `virtio-mem`, `vm.snapshot` + `vm.restore`).
2. **Firecracker (`BackendKind::Firecracker`)** — Native Rust HTTP-over-UDS driver for ultra-dense KVM microVMs with `/snapshot/create` + `/snapshot/load` dirty-page diff snapshots.
3. **QEMU/KVM (`BackendKind::QemuKvm`)** — Full VM driver (automatic `kvm:tcg` acceleration) with QMP-over-UDS lifecycle control, `virtio-blk`, `virtiofsd`, `virtio-serial` binary `cask-init` control, TAP networking, and serial sockets.
4. **Linux Namespaces (`BackendKind::LinuxNamespace`)** — Zero-daemon Linux namespaces (`CLONE_NEWUSER`/`NS`/`UTS`/`IPC` + optional air-gapped `CLONE_NEWNET`) + private in-RAM `tmpfs`+`overlayfs` + `pivot_root(2)` + real `setns(2)` live namespace entry on `exec` + delegated cgroups v2 (`memory.max`, `cpu.max`, `pids.max`, `cgroup.kill`, live telemetry) + Linux Landlock LSM + `setrlimit` + 36-syscall seccomp-BPF filter.
5. **Native Sandbox (`BackendKind::NativeSandbox`)** — Portable, high-speed sandbox using APFS `clonefile(2)` / Linux `FICLONE` CoW storage + isolated process groups + `cask-init` binary wire control (runs natively on macOS and Linux).

## CLI Quick Start

```sh
cargo build --release --workspace
./scripts/build-guest-assets.sh                        # Static musl cask-init + stripped Linux kernel
CASK=./target/release/cask

$CASK doctor
$CASK pull alpine:latest                              # Direct OCI Registry v2 pull (zero Docker)
$CASK build -t myapp:v1 .                              # Multi-stage Containerfile build (BLAKE3 cache)
$CASK export myapp:v1 /tmp/myapp.tar.gz                # Portable compressed image archive
$CASK import /tmp/myapp.tar.gz -t myapp:imported
$CASK images
$CASK up -f cask.toml                                  # Multi-service parallel DAG stack + discovery
$CASK stats                                            # Live cgroups v2 memory / CPU / PIDs
$CASK down my-stack
$CASK pack-rootfs alpine:latest /tmp/alpine.ext4       # Bootable ext4 microVM disk + musl cask-init
$CASK create --backend linux-namespace --image alpine:latest --id app1 -- /bin/sleep 60
$CASK secret app1 DB_URL=postgres://cask.internal/prod # Live secret injection (zero restart)
$CASK exec app1 -- /bin/sh -c 'echo "$DB_URL"'         # Live setns(2) entry into running container
$CASK shell app1                                       # Interactive PTY terminal inside running container
$CASK logs app1 -n 50
$CASK branch app1 app1-pr42                            # Instant O(1) CoW Box & DB branching
$CASK snapshots
$CASK ps
$CASK rm app1-pr42 && $CASK rm app1
$CASK ui --listen 127.0.0.1:4380                       # Live Web Control Plane Dashboard & REST API
$CASK daemon --socket /tmp/caskd.sock --prewarm 16 --http 127.0.0.1:4380
$CASK bench                                            # Live head-to-head vs Docker, runc, bwrap, QEMU & CLI tools
```

## Measured Multi-Runtime Benchmark Results

Host: Arch Linux `7.3.6-arch1-2` (`x86_64`), AMD Ryzen 5 5500 (12 threads), 64 GiB RAM, NVMe Btrfs (`FICLONE`), measured live via `./target/release/cask bench`.

### Cold Lifecycle Ladder (`start + run /bin/true + teardown`, fastest → slowest)

| Runtime | Isolation Tier | p50 | p99 | vs Cask LinuxNS |
| --- | --- | ---: | ---: | ---: |
| **Cask WarmPool** | Pre-warmed slot (CoW + lock-free IPAM) | **0.17 ms** | 0.20 ms | 17.8× faster |
| **Cask `caskd` UDS RPC** | Resident daemon binary RPC + WarmPool | **0.21 ms** | 0.27 ms | 13.7× faster |
| **Cask NativeSandbox** | Fresh CoW rootfs + IPAM + direct launch | **0.40 ms** | 0.73 ms | 7.3× faster |
| Bare Linux `fork+exec` | None (OS floor: `/usr/bin/true`) | 0.44 ms | 0.52 ms | 6.7× faster |
| `bun` 1.4.2 | JS/TS runtime cold start (no isolation) | 1.00 ms | 1.24 ms | 2.9× faster |
| `unshare` 2.42.4 | `USER/UTS/IPC/PID` NS (no `pivot_root`/seccomp/cgv2) | 1.44 ms | 1.56 ms | 2.0× faster |
| **Cask LinuxNS** | `USER/NS/UTS/IPC` + cgroups v2 + seccomp-BPF | **2.94 ms** | 10.84 ms | **1.0× (anchor)** |
| `bwrap` 0.13.1 (Bubblewrap) | Alpine `pivot_root` + `--unshare-all` (no cgv2/seccomp) | 3.17 ms | 3.77 ms | 1.1× slower |
| **Cask LinuxNS (Alpine)** | Alpine `pivot_root` + in-RAM `overlayfs` + cgv2 + seccomp | **4.65 ms** | 17.99 ms | 1.6× slower |
| `python3` 3.14.10 | CPython interpreter cold start | 11.76 ms | 12.05 ms | 4.0× slower |
| `node` 24.21.0 | V8/Node.js runtime cold start | 22.01 ms | 22.79 ms | 7.5× slower |
| `systemd-run` 262 (`--user`) | Transient cgroups v2 unit via D-Bus (no NS/seccomp) | 22.71 ms | 26.05 ms | 7.7× slower |
| `runc` 1.6.0 | Rootless OCI Alpine bundle (`pivot_root` + NS) | 24.47 ms | 30.79 ms | 8.3× slower |
| `deno` 2.9.8 | V8/Deno runtime cold start | 36.56 ms | 40.28 ms | 12.5× slower |
| Docker Engine 29.10.1 | `dockerd` + `containerd` + `runc` + `overlay2` | 361.16 ms | 478.71 ms | 123.0× slower |
| **Cask QEMU Linux 7.2 VM (TCG)** | Full Linux 7.2.8 kernel + Alpine ext4 + `virtio-blk`/`virtiofsd` | **2.12 s** | 2.12 s | 723.0× slower |

> Note: On this host AMD SVM is disabled in BIOS (`/dev/kvm` absent), so QEMU runs in TCG software emulation (~2.12 s). With KVM enabled, `cask bench` automatically benchmarks Cloud Hypervisor / Firecracker hardware microVMs (`AF_VSOCK` + hypervisor snapshot-restore).

### Live `exec` Latency Inside a Running Container / Sandbox / VM

| Runtime | Control Channel | p50 | p99 | vs `cask-init` |
| --- | --- | ---: | ---: | ---: |
| **Cask `cask-init` (`AF_UNIX`)** | 20-byte binary wire hot-standby PID-1 | **0.58 ms** | 0.71 ms | **1.0× (fastest)** |
| **Cask LinuxNS isolated `exec`** | In-RAM `overlayfs` + `pivot_root` + seccomp-BPF | **3.04 ms** | 3.91 ms | 5.3× |
| **Cask QEMU Linux 7.2 VM (`TCG`)** | `virtio-serial` binary wire inside running Linux VM | **3.64 ms** | 4.54 ms | 6.3× |
| `runc exec` 1.6.0 | Rootless OCI exec into running Alpine container | 13.47 ms | 14.22 ms | 23.4× |
| `docker exec` 29.10.1 | `dockerd` → `containerd` → `runc exec` | 56.20 ms | 56.66 ms | 97.7× |

### Concurrent Lifecycle Burst Throughput

| Runtime | Isolation | Concurrency | Total Time | Throughput | vs Docker |
| --- | --- | ---: | ---: | ---: | ---: |
| **Cask NativeSandbox** | CoW rootfs + IPAM | 32 | 6.4 ms | **4,988/s** | **678.7×** |
| `unshare` 2.42.4 | Raw namespaces | 16 | 3.8 ms | 4,169/s | 567.4× |
| `bwrap` 0.13.1 | Alpine `pivot_root` + NS | 16 | 11.5 ms | 1,391/s | 189.2× |
| **Cask LinuxNS** | NS + cgroups v2 + seccomp | 16 | 20.8 ms | **768/s** | **104.5×** |
| `runc` 1.6.0 | OCI rootless Alpine | 16 | 71.5 ms | 224/s | 30.4× |
| `systemd-run` 262 | cgroups v2 D-Bus unit | 8 | 56.6 ms | 141/s | 19.2× |
| Docker Engine 29.10.1 | `dockerd` + `overlay2` | 8 | 1,088.6 ms | 7.3/s | 1.0× |

### Storage, Branching, Snapshots, Hashing & Data Plane vs CLI Baselines

| Workload | Cask | Baseline | Result |
| --- | --- | --- | --- |
| 256 MiB VM memory wake (`.casksnap` `mmap`) | **0.054 ms** (53.9 µs) | Sequential RAM load: 83.6 ms | **1,552× faster** |
| 1 GiB Database volume branch | **0.031 ms** (30.6 µs `FICLONE`) | `qemu-img qcow2 -b`: 21.67 ms | **708.5× faster** |
| 1 MiB Exec stdout wire roundtrip | **0.06 ms** (raw binary) | JSON RPC payload: 12.70 ms | **205.0× faster** |
| Rootfs clone (15 MiB / 120 files) | **2.82 ms** (`FICLONE`) | `rsync -a`: 65.66 ms | **23.3× faster** |
| Rootfs unpack (15 MiB / 120 files) | **2.82 ms** (`FICLONE`) | GNU `tar -xf`: 25.40 ms | **9.0× faster** |
| Rootfs copy (15 MiB / 120 files) | **2.82 ms** (`FICLONE`) | Plain FS byte copy: 6.64 ms | **2.4× faster** |
| Image layer hashing (64 MiB) | **2.57 ms** (24.34 GB/s BLAKE3) | GNU `sha256sum`: 38.36 ms | **14.9× faster** |
| Image layer hashing (64 MiB) | **2.57 ms** (24.34 GB/s BLAKE3) | Docker SHA-256: 32.10 ms | **12.5× faster** |
| Structured log pipeline (100k entries) | **4.7 ms** (21.40 M msgs/s) | Docker JSON logs: 65.4 ms | **14.0× faster** |
| New app version deploy (4 layers / 6 MiB) | **1.31 ms** (CoW layer chain) | Full 4-layer unpack: 9.82 ms | **7.5× faster** |
| 64 MiB RAM snapshot restore | **7.84 ms** (Rayon LZ4, 7.97 GB/s) | `gzip -1` CLI: 38.18 ms | **4.9× faster** |
| 64 MiB RAM snapshot restore | **7.84 ms** (Rayon LZ4, 7.97 GB/s) | `lz4` CLI: 29.02 ms | **3.7× faster** |
| 64 MiB RAM snapshot restore | **7.84 ms** (Rayon LZ4, 7.97 GB/s) | `zstd -1` CLI: 24.10 ms | **3.1× faster** |
| Frozen Box HTTP `GET` → `.casksnap` wake → `200 OK` | **0.79 ms** end-to-end | — | Sub-1ms scale-to-zero web wake |
| Sparse SIMD zero-elide `.casksnap` restore (256 MiB) | **15.6 ms** (**16.0 GB/s**, **831× ratio**) | Standard LZ4: 8.0 GB/s (204×) | **2.0× faster + 4.1× smaller** into anon `MmapMut` |
| L7 HTTP/1.1 Keep-Alive + Multi-Replica LB Pool | **64,708 req/s** (15.5 µs/req) | Single-shot: 30,216 req/s | **2.1× faster** + canary/rate-limit/failover + `/_cask/metrics` |
| Multi-stage `Containerfile` build (6 steps, LinuxNS `RUN`) | **75.3 ms** cold / **0.11 ms** cached | Cold vs BLAKE3 cache | **678.4× faster** cached rebuild |
| `cask.toml` 3-Box multi-wave stack (`db` → 2× `api`) | **14.2 ms** total (2 DAG waves) | — | Parallel boot + auto service discovery |
| `LinuxNS` live `setns(2)` exec (+ PTY `shell`) | **2.08 ms** (p50) | `runc exec`: 12.6 ms / `docker exec`: 57.6 ms | **6.1× / 27.7× faster** + live overlay & PTY |
| 64 MiB ext4 microVM rootfs image CoW branch | **107.2 µs** (8,697 branches/s) | — | Instant VM rootfs branching |
| Lock-free IPAM alloc+release (`/16`) | **5.6 ns/op** (**179.3 M ops/s**) | — | Zero mutex contention |
| `cask-init` binary wire Ping/Pong RTT | **16.7 µs** (55.7k probes/s) | — | 20-byte header over UDS/vsock |

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).

Attribution is required under Apache-2.0 Section 4: any redistribution or derivative work must preserve the copyright notices, [LICENSE](LICENSE), and [NOTICE](NOTICE) file, and clearly note any modifications made to the files.
