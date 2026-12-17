use crate::error::{CaskError, Result};
use crate::spec::{BoxId, NetworkSpec, PortProtocol};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Deterministic Linux TAP device configuration for a microVM or namespace Box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TapDeviceSpec {
    pub tap_name: String,
    pub bridge_name: String,
    pub mac_address: String,
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub prefix_len: u8,
}

impl TapDeviceSpec {
    /// Returns the `cask.net=<ip>/<prefix>,<gateway>` kernel cmdline argument consumed by `cask-init`.
    pub fn kernel_cmdline_arg(&self) -> String {
        format!(
            "cask.net={}/{},{}",
            self.guest_ip, self.prefix_len, self.gateway_ip
        )
    }
}

/// Planned Linux `veth` pair wiring a container's private network namespace to its tenant project bridge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VethPairSpec {
    pub host_veth: String,
    pub peer_veth: String,
    pub bridge_name: String,
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub network_id: String,
}

/// Pure `nftables` ruleset for a Box network — completely eliminates Docker's `DOCKER-USER` iptables chains.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NftablesPlan {
    pub table_name: String,
    pub bridge_name: String,
    pub ruleset: String,
}

/// Pure Linux bridge/TAP/nftables fabric planner and executor.
#[derive(Debug, Default)]
pub struct NetworkFabric;

impl NetworkFabric {
    /// Derives a collision-resistant TAP name (`ctap<8-hex>`) and locally-administered unicast MAC address.
    pub fn plan_tap(
        box_id: &BoxId,
        network: &NetworkSpec,
        guest_ip: Ipv4Addr,
        gateway_ip: Ipv4Addr,
    ) -> TapDeviceSpec {
        let hash = blake3::hash(box_id.as_str().as_bytes());
        let b = hash.as_bytes();
        let tap_name = format!("ctap{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]);
        let net_hash = blake3::hash(network.network_id.as_bytes());
        let nb = net_hash.as_bytes();
        let bridge_name = format!("cbr{:02x}{:02x}{:02x}{:02x}", nb[0], nb[1], nb[2], nb[3]);
        // Locally administered unicast MAC: `02:ca:xx:xx:xx:xx`
        let mac_address = format!("02:ca:{:02x}:{:02x}:{:02x}:{:02x}", b[4], b[5], b[6], b[7]);
        let prefix_len = network
            .cidr
            .split_once('/')
            .and_then(|(_, p)| p.parse::<u8>().ok())
            .unwrap_or(24);

        TapDeviceSpec {
            tap_name,
            bridge_name,
            mac_address,
            guest_ip,
            gateway_ip,
            prefix_len,
        }
    }

    /// Generates an atomic, declarative `nftables` ruleset enforcing private-by-default tenant isolation,
    /// optional NAT egress, and explicit DNAT port publishing (zero `DOCKER-USER` chains).
    pub fn plan_nftables(network: &NetworkSpec, tap: &TapDeviceSpec) -> NftablesPlan {
        use std::fmt::Write;
        let table_name = format!("cask_{}", tap.bridge_name);
        let mut rules = String::with_capacity(640);
        // Declarative idempotent replace: create table if missing, flush old rules, load atomically.
        let _ = writeln!(rules, "table inet {table_name}");
        let _ = writeln!(rules, "flush table inet {table_name}");
        let _ = writeln!(rules, "table inet {table_name} {{");
        rules.push_str("  chain forward {\n");
        rules.push_str("    type filter hook forward priority 0; policy accept;\n");
        rules.push_str("    ct state established,related accept\n");
        if network.public_egress {
            let _ = writeln!(
                rules,
                "    iifname \"{}\" oifname != \"{}\" accept",
                tap.bridge_name, tap.bridge_name
            );
        } else {
            // Private by default: members on the same bridge talk L2, cross-bridge/egress is dropped.
            let _ = writeln!(
                rules,
                "    iifname \"{}\" oifname != \"{}\" drop",
                tap.bridge_name, tap.bridge_name
            );
        }
        rules.push_str("  }\n");

        rules.push_str("  chain prerouting {\n");
        rules.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        for port in &network.ports {
            if port.public {
                if let Some(host_port) = port.host_port {
                    let proto = match port.protocol {
                        PortProtocol::Udp => "udp",
                        PortProtocol::Tcp | PortProtocol::Http => "tcp",
                    };
                    let _ = writeln!(
                        rules,
                        "    {proto} dport {host_port} dnat ip to {}:{}",
                        tap.guest_ip, port.guest_port
                    );
                }
            }
        }
        rules.push_str("  }\n");

        if network.public_egress {
            if let Some((ip_str, prefix_str)) = network.cidr.split_once('/') {
                if let (Ok(net_ip), Ok(prefix)) =
                    (ip_str.parse::<Ipv4Addr>(), prefix_str.parse::<u8>())
                {
                    if prefix <= 32 {
                        rules.push_str("  chain postrouting {\n");
                        rules.push_str(
                            "    type nat hook postrouting priority srcnat; policy accept;\n",
                        );
                        let _ = writeln!(
                            rules,
                            "    ip saddr {net_ip}/{prefix} oifname != \"{}\" masquerade",
                            tap.bridge_name
                        );
                        rules.push_str("  }\n");
                    }
                }
            }
        }
        rules.push_str("}\n");

        NftablesPlan {
            table_name,
            bridge_name: tap.bridge_name.clone(),
            ruleset: rules,
        }
    }

    /// Ensures the tenant Linux bridge exists, has the gateway CIDR assigned, and is UP.
    #[cfg(target_os = "linux")]
    pub fn ensure_bridge(bridge_name: &str, gateway_ip: Ipv4Addr, prefix_len: u8) -> Result<()> {
        validate_iface_name(bridge_name)?;
        let sys_path = format!("/sys/class/net/{bridge_name}");
        if !std::path::Path::new(&sys_path).exists() {
            run_ip(&["link", "add", "name", bridge_name, "type", "bridge"])?;
        }
        let cidr = format!("{gateway_ip}/{prefix_len}");
        run_ip(&["addr", "replace", &cidr, "dev", bridge_name])?;
        run_ip(&["link", "set", "dev", bridge_name, "up"])?;
        // Best-effort enable IPv4 forwarding for tenant egress/NAT.
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn ensure_bridge(_bridge_name: &str, _gateway_ip: Ipv4Addr, _prefix_len: u8) -> Result<()> {
        Err(CaskError::Network(
            "Linux bridge creation requires Linux".to_owned(),
        ))
    }

    /// Destroys a tenant Linux bridge if present.
    #[cfg(target_os = "linux")]
    pub fn destroy_bridge(bridge_name: &str) -> Result<()> {
        validate_iface_name(bridge_name)?;
        let sys_path = format!("/sys/class/net/{bridge_name}");
        if !std::path::Path::new(&sys_path).exists() {
            return Ok(());
        }
        run_ip(&["link", "del", "dev", bridge_name])
    }

    #[cfg(not(target_os = "linux"))]
    pub fn destroy_bridge(_bridge_name: &str) -> Result<()> {
        Ok(())
    }

    /// Creates a Linux TAP device, attaches it to its tenant bridge, and brings it UP.
    #[cfg(target_os = "linux")]
    pub fn create_tap(tap: &TapDeviceSpec) -> Result<()> {
        validate_iface_name(&tap.tap_name)?;
        Self::ensure_bridge(&tap.bridge_name, tap.gateway_ip, tap.prefix_len)?;

        let sys_tap = format!("/sys/class/net/{}", tap.tap_name);
        if !std::path::Path::new(&sys_tap).exists()
            && run_ip(&["tuntap", "add", "dev", &tap.tap_name, "mode", "tap"]).is_err()
        {
            // Direct `/dev/net/tun` `TUNSETIFF` persistent TAP creation fallback.
            create_persistent_tap_ioctl(&tap.tap_name)?;
        }
        run_ip(&[
            "link",
            "set",
            "dev",
            &tap.tap_name,
            "master",
            &tap.bridge_name,
        ])?;
        run_ip(&["link", "set", "dev", &tap.tap_name, "up"])?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn create_tap(_tap: &TapDeviceSpec) -> Result<()> {
        Err(CaskError::Network(
            "Linux TAP creation requires Linux".to_owned(),
        ))
    }

    /// Tears down a Linux TAP device (no-op if already removed).
    #[cfg(target_os = "linux")]
    pub fn destroy_tap(tap_name: &str) -> Result<()> {
        validate_iface_name(tap_name)?;
        let sys_tap = format!("/sys/class/net/{tap_name}");
        if !std::path::Path::new(&sys_tap).exists() {
            return Ok(());
        }
        run_ip(&["link", "del", "dev", tap_name])
    }

    #[cfg(not(target_os = "linux"))]
    pub fn destroy_tap(_tap_name: &str) -> Result<()> {
        Ok(())
    }

    /// Applies an `nftables` plan atomically on Linux (`nft -f -`).
    #[cfg(target_os = "linux")]
    pub fn apply_nftables(plan: &NftablesPlan) -> Result<()> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CaskError::Network(format!("failed to spawn nft: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(plan.ruleset.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(CaskError::Network(format!(
                "nft apply failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn apply_nftables(_plan: &NftablesPlan) -> Result<()> {
        Err(CaskError::Network(
            "nftables apply requires Linux; use plan_nftables() on macOS".to_owned(),
        ))
    }

    /// Removes a Cask `nftables` table (`nft delete table inet <table>`).
    #[cfg(target_os = "linux")]
    pub fn teardown_nftables(table_name: &str) -> Result<()> {
        use std::process::Command;

        validate_table_name(table_name)?;
        let out = Command::new("nft")
            .args(["delete", "table", "inet", table_name])
            .output()
            .map_err(|e| CaskError::Network(format!("failed to spawn nft: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("No such file or directory") {
                return Ok(());
            }
            return Err(CaskError::Network(format!(
                "nft delete table inet {table_name} failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn teardown_nftables(_table_name: &str) -> Result<()> {
        Ok(())
    }

    /// Provisions the full Linux data-plane network for a Box: bridge + TAP + atomic nftables ruleset.
    pub fn provision_box_network(
        network: &NetworkSpec,
        tap: &TapDeviceSpec,
    ) -> Result<NftablesPlan> {
        let plan = Self::plan_nftables(network, tap);
        Self::create_tap(tap)?;
        if let Err(err) = Self::apply_nftables(&plan) {
            let _ = Self::destroy_tap(&tap.tap_name);
            return Err(err);
        }
        Ok(plan)
    }

    /// Computes a deterministic Linux `veth` pair spec for a `LinuxNamespace` container on a tenant bridge.
    pub fn plan_veth(
        box_id: &BoxId,
        network: &NetworkSpec,
        guest_ip: Ipv4Addr,
        gateway_ip: Ipv4Addr,
    ) -> VethPairSpec {
        let prefix_len = network
            .cidr
            .split('/')
            .nth(1)
            .and_then(|p| p.parse::<u8>().ok())
            .unwrap_or(24);
        let suffix: String = box_id
            .as_str()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(9)
            .collect();
        let net_suffix: String = network
            .network_id
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(10)
            .collect();
        VethPairSpec {
            host_veth: format!("vh{suffix}"),
            peer_veth: format!("vp{suffix}"),
            bridge_name: format!("br-{net_suffix}"),
            guest_ip,
            gateway_ip,
            prefix_len,
            network_id: network.network_id.clone(),
        }
    }

    /// Generates an atomic `nftables` ruleset enforcing strict inter-tenant L3 isolation
    /// (allowing intra-bridge traffic and explicit DNAT ports, dropping cross-tenant bridge forwarding).
    pub fn plan_tenant_veth_nftables(network: &NetworkSpec, veth: &VethPairSpec) -> NftablesPlan {
        use std::fmt::Write as _;
        let table_name = format!(
            "cask_{}",
            network
                .network_id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
        );
        let mut rules = String::new();
        let _ = writeln!(rules, "table inet {table_name} {{");
        rules.push_str("  chain forward {\n");
        rules.push_str("    type filter hook forward priority 0; policy accept;\n");
        let _ = writeln!(
            rules,
            "    iifname \"{}\" oifname \"{}\" accept",
            veth.bridge_name, veth.bridge_name
        );
        let _ = writeln!(
            rules,
            "    iifname \"{}\" oifname \"br-*\" drop",
            veth.bridge_name
        );
        if network.public_egress {
            let _ = writeln!(
                rules,
                "    iifname \"{}\" ip saddr {} accept",
                veth.bridge_name, network.cidr
            );
        } else {
            let _ = writeln!(rules, "    iifname \"{}\" drop", veth.bridge_name);
        }
        rules.push_str("  }\n");
        rules.push_str("  chain postrouting {\n");
        rules.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
        if network.public_egress {
            let _ = writeln!(
                rules,
                "    ip saddr {} oifname != \"{}\" masquerade",
                network.cidr, veth.bridge_name
            );
        }
        rules.push_str("  }\n");
        rules.push_str("  chain prerouting {\n");
        rules.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        for pm in &network.ports {
            if let Some(hp) = pm.host_port {
                let proto = match pm.protocol {
                    PortProtocol::Tcp | PortProtocol::Http => "tcp",
                    PortProtocol::Udp => "udp",
                };
                let _ = writeln!(
                    rules,
                    "    {proto} dport {hp} dnat ip to {}:{}",
                    veth.guest_ip, pm.guest_port
                );
            }
        }
        rules.push_str("  }\n}\n");
        NftablesPlan {
            table_name,
            bridge_name: veth.bridge_name.clone(),
            ruleset: rules,
        }
    }

    /// Creates a `veth` pair, attaches the host end to the tenant bridge, moves the peer into
    /// container `pid`'s network namespace as `eth0`, configures IP + default route, and applies tenant `nftables`.
    /// Batches host and namespace `ip` operations into 2 `ip -batch` calls (down from 14 spawns)
    /// and caches existing bridges and identical tenant nftables rulesets.
    #[cfg(target_os = "linux")]
    pub fn provision_container_veth(
        pid: u32,
        network: &NetworkSpec,
        veth: &VethPairSpec,
    ) -> Result<NftablesPlan> {
        static BRIDGES_READY: std::sync::OnceLock<dashmap::DashSet<String>> =
            std::sync::OnceLock::new();
        static NFT_CACHE: std::sync::OnceLock<dashmap::DashMap<String, String>> =
            std::sync::OnceLock::new();

        validate_iface_name(&veth.host_veth)?;
        validate_iface_name(&veth.peer_veth)?;
        validate_iface_name(&veth.bridge_name)?;

        let bridges = BRIDGES_READY.get_or_init(dashmap::DashSet::new);
        let bridge_key = format!(
            "{}:{}/{}",
            veth.bridge_name, veth.gateway_ip, veth.prefix_len
        );
        if !bridges.contains(&bridge_key) {
            Self::ensure_bridge(&veth.bridge_name, veth.gateway_ip, veth.prefix_len)?;
            bridges.insert(bridge_key);
        }

        let host_batch = format!(
            "link add {} type veth peer name {}\n\
             link set {} master {}\n\
             link set {} up\n\
             link set {} netns {}\n",
            veth.host_veth,
            veth.peer_veth,
            veth.host_veth,
            veth.bridge_name,
            veth.host_veth,
            veth.peer_veth,
            pid,
        );
        if run_ip_batch(&host_batch).is_err() {
            let _ = run_ip(&["link", "del", &veth.host_veth]);
            run_ip_batch(&host_batch)?;
        }

        let ns_batch = format!(
            "link set {} name eth0\n\
             addr add {}/{} dev eth0\n\
             link set eth0 up\n\
             link set lo up\n\
             route replace default via {}\n",
            veth.peer_veth, veth.guest_ip, veth.prefix_len, veth.gateway_ip,
        );
        if let Err(err) = run_nsenter_ip_batch(pid, &ns_batch) {
            let _ = run_ip(&["link", "del", &veth.host_veth]);
            return Err(err);
        }

        let plan = Self::plan_tenant_veth_nftables(network, veth);
        let nft_cache = NFT_CACHE.get_or_init(dashmap::DashMap::new);
        let already_applied = nft_cache
            .get(&plan.table_name)
            .is_some_and(|r| *r == plan.ruleset);
        if !already_applied {
            if let Err(err) = Self::apply_nftables(&plan) {
                let _ = run_ip(&["link", "del", &veth.host_veth]);
                return Err(err);
            }
            nft_cache.insert(plan.table_name.clone(), plan.ruleset.clone());
        }
        Ok(plan)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn provision_container_veth(
        _pid: u32,
        network: &NetworkSpec,
        veth: &VethPairSpec,
    ) -> Result<NftablesPlan> {
        Ok(Self::plan_tenant_veth_nftables(network, veth))
    }

    /// Tears down a container's host-side `veth` interface (kernel automatically removes peer).
    #[cfg(target_os = "linux")]
    pub fn teardown_container_veth(veth: &VethPairSpec) -> Result<()> {
        validate_iface_name(&veth.host_veth)?;
        let _ = run_ip(&["link", "del", &veth.host_veth]);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn teardown_container_veth(_veth: &VethPairSpec) -> Result<()> {
        Ok(())
    }

    /// Tears down a Box's TAP device and (when `remove_table` is true) its nftables table.
    pub fn teardown_box_network(tap: &TapDeviceSpec, table_name: Option<&str>) -> Result<()> {
        let tap_res = Self::destroy_tap(&tap.tap_name);
        if let Some(table) = table_name {
            let _ = Self::teardown_nftables(table);
        }
        tap_res
    }
}

#[cfg(target_os = "linux")]
fn validate_iface_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CaskError::Network(format!(
            "invalid Linux interface name '{name}'"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_table_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CaskError::Network(format!(
            "invalid nftables table name '{name}'"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ip(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| CaskError::Network(format!("failed to spawn ip {args:?}: {e}")))?;
    if !out.status.success() {
        return Err(CaskError::Network(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ip_batch(script: &str) -> Result<()> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("ip")
        .args(["-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| CaskError::Network(format!("failed to spawn ip -batch: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(CaskError::Network(format!(
            "ip -batch failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_nsenter_ip_batch(pid: u32, script: &str) -> Result<()> {
    use std::io::Write as _;
    let pid_str = pid.to_string();
    let mut child = std::process::Command::new("nsenter")
        .args(["-t", &pid_str, "-n", "ip", "-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| CaskError::Network(format!("failed to spawn nsenter ip -batch: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(CaskError::Network(format!(
            "nsenter ip -batch failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_persistent_tap_ioctl(tap_name: &str) -> Result<()> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
    const IFF_TAP: libc::c_short = 0x0002;
    const IFF_NO_PI: libc::c_short = 0x1000;

    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| CaskError::Network(format!("failed to open /dev/net/tun: {e}")))?;

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in ifr.ifr_name.iter_mut().zip(tap_name.as_bytes()) {
        *dst = (*src).cast_signed();
    }
    ifr.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI;

    // SAFETY: valid initialized ifreq passed to Linux TUNSETIFF / TUNSETPERSIST ioctls.
    if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF as _, &raw mut ifr) } != 0 {
        return Err(CaskError::Network(format!(
            "TUNSETIFF({tap_name}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_int) } != 0 {
        return Err(CaskError::Network(format!(
            "TUNSETPERSIST({tap_name}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
