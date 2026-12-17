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
///
/// Bridge-level isolation/NAT lives in `table_name` (`cask_<bridge>`), while per-Box DNAT port
/// forwarding lives in an independent `dnat_table_name` (`cask_dnat_<iface>`) so provisioning or
/// tearing down one Box never flushes a sibling Box's published ports.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NftablesPlan {
    pub table_name: String,
    pub bridge_name: String,
    pub ruleset: String,
    #[serde(default)]
    pub dnat_table_name: Option<String>,
    #[serde(default)]
    pub dnat_ruleset: Option<String>,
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
    /// optional NAT egress, and per-Box DNAT port publishing (zero `DOCKER-USER` chains).
    ///
    /// Shared bridge isolation lives in `cask_<bridge>` while per-Box DNAT rules live in a dedicated
    /// `cask_dnat_<tap>` table so provisioning a second Box never flushes sibling DNAT rules.
    pub fn plan_nftables(network: &NetworkSpec, tap: &TapDeviceSpec) -> NftablesPlan {
        use std::fmt::Write;
        let table_name = format!("cask_{}", tap.bridge_name);
        let mut rules = String::with_capacity(512);
        // Declarative idempotent replace of shared bridge forward/postrouting rules only.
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

        let dnat_ports: Vec<_> = network
            .ports
            .iter()
            .filter(|p| p.public && p.host_port.is_some())
            .collect();
        let (dnat_table_name, dnat_ruleset) = if dnat_ports.is_empty() {
            (None, None)
        } else {
            let dnat_table = sanitize_nft_ident(&format!("cask_dnat_{}", tap.tap_name));
            let mut dnat = String::with_capacity(256);
            let _ = writeln!(dnat, "table inet {dnat_table}");
            let _ = writeln!(dnat, "flush table inet {dnat_table}");
            let _ = writeln!(dnat, "table inet {dnat_table} {{");
            dnat.push_str("  chain prerouting {\n");
            dnat.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
            for port in dnat_ports {
                if let Some(host_port) = port.host_port {
                    let proto = match port.protocol {
                        PortProtocol::Udp => "udp",
                        PortProtocol::Tcp | PortProtocol::Http => "tcp",
                    };
                    let _ = writeln!(
                        dnat,
                        "    {proto} dport {host_port} dnat ip to {}:{}",
                        tap.guest_ip, port.guest_port
                    );
                }
            }
            dnat.push_str("  }\n}\n");
            (Some(dnat_table), Some(dnat))
        };

        NftablesPlan {
            table_name,
            bridge_name: tap.bridge_name.clone(),
            ruleset: rules,
            dnat_table_name,
            dnat_ruleset,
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

    /// Applies an `nftables` plan atomically on Linux (`nft -f -`), including any per-Box DNAT table.
    #[cfg(target_os = "linux")]
    pub fn apply_nftables(plan: &NftablesPlan) -> Result<()> {
        let mut combined = plan.ruleset.clone();
        if let Some(ref dnat) = plan.dnat_ruleset {
            combined.push_str(dnat);
        }
        apply_nftables_script(&combined)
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
    /// (allowing intra-bridge traffic and per-Box DNAT ports, dropping cross-tenant bridge forwarding).
    pub fn plan_tenant_veth_nftables(network: &NetworkSpec, veth: &VethPairSpec) -> NftablesPlan {
        use std::fmt::Write as _;
        let table_name = sanitize_nft_ident(&format!("cask_{}", network.network_id));
        let mut rules = String::new();
        let _ = writeln!(rules, "table inet {table_name}");
        let _ = writeln!(rules, "flush table inet {table_name}");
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
        rules.push_str("  }\n}\n");

        let dnat_ports: Vec<_> = network
            .ports
            .iter()
            .filter(|pm| pm.host_port.is_some())
            .collect();
        let (dnat_table_name, dnat_ruleset) = if dnat_ports.is_empty() {
            (None, None)
        } else {
            let dnat_table = sanitize_nft_ident(&format!("cask_dnat_{}", veth.host_veth));
            let mut dnat = String::with_capacity(256);
            let _ = writeln!(dnat, "table inet {dnat_table}");
            let _ = writeln!(dnat, "flush table inet {dnat_table}");
            let _ = writeln!(dnat, "table inet {dnat_table} {{");
            dnat.push_str("  chain prerouting {\n");
            dnat.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
            for pm in dnat_ports {
                if let Some(hp) = pm.host_port {
                    let proto = match pm.protocol {
                        PortProtocol::Tcp | PortProtocol::Http => "tcp",
                        PortProtocol::Udp => "udp",
                    };
                    let _ = writeln!(
                        dnat,
                        "    {proto} dport {hp} dnat ip to {}:{}",
                        veth.guest_ip, pm.guest_port
                    );
                }
            }
            dnat.push_str("  }\n}\n");
            (Some(dnat_table), Some(dnat))
        };

        NftablesPlan {
            table_name,
            bridge_name: veth.bridge_name.clone(),
            ruleset: rules,
            dnat_table_name,
            dnat_ruleset,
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
        let bridge_applied = nft_cache
            .get(&plan.table_name)
            .is_some_and(|r| *r == plan.ruleset);
        let mut to_apply = String::new();
        if !bridge_applied {
            to_apply.push_str(&plan.ruleset);
        }
        if let Some(ref dnat) = plan.dnat_ruleset {
            to_apply.push_str(dnat);
        }
        if !to_apply.is_empty() {
            if let Err(err) = apply_nftables_script(&to_apply) {
                let _ = run_ip(&["link", "del", &veth.host_veth]);
                return Err(err);
            }
            if !bridge_applied {
                nft_cache.insert(plan.table_name.clone(), plan.ruleset.clone());
            }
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
fn apply_nftables_script(script: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CaskError::Network(format!("failed to spawn nft: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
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

fn sanitize_nft_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(64)
        .collect();
    if out.is_empty() {
        out.push_str("cask_tbl");
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::PortMapping;

    #[test]
    fn sibling_boxes_use_isolated_dnat_tables() {
        let mut net_a = NetworkSpec {
            network_id: "proj-1".to_owned(),
            cidr: "10.220.0.0/24".to_owned(),
            public_egress: true,
            assigned_ip: None,
            ports: vec![PortMapping {
                guest_port: 8080,
                host_port: Some(18080),
                protocol: PortProtocol::Http,
                public: true,
            }],
        };
        let mut net_b = net_a.clone();
        net_b.ports[0].host_port = Some(18081);

        let tap_a = NetworkFabric::plan_tap(
            &BoxId::new("box-a").unwrap(),
            &net_a,
            Ipv4Addr::new(10, 220, 0, 2),
            Ipv4Addr::new(10, 220, 0, 1),
        );
        let tap_b = NetworkFabric::plan_tap(
            &BoxId::new("box-b").unwrap(),
            &net_b,
            Ipv4Addr::new(10, 220, 0, 3),
            Ipv4Addr::new(10, 220, 0, 1),
        );

        let plan_a = NetworkFabric::plan_nftables(&net_a, &tap_a);
        let plan_b = NetworkFabric::plan_nftables(&net_b, &tap_b);

        // Shared bridge table is identical and contains no per-box DNAT rules.
        assert_eq!(plan_a.table_name, plan_b.table_name);
        assert_eq!(plan_a.ruleset, plan_b.ruleset);
        assert!(!plan_a.ruleset.contains("dnat ip to"));

        // Per-box DNAT tables are distinct so flushing one never clobbers the sibling.
        assert_ne!(plan_a.dnat_table_name, plan_b.dnat_table_name);
        assert!(plan_a
            .dnat_ruleset
            .as_deref()
            .unwrap()
            .contains("tcp dport 18080 dnat ip to 10.220.0.2:8080"));
        assert!(plan_b
            .dnat_ruleset
            .as_deref()
            .unwrap()
            .contains("tcp dport 18081 dnat ip to 10.220.0.3:8080"));

        // Same isolation holds for container veth plans.
        net_a.public_egress = false;
        let veth_a = NetworkFabric::plan_veth(
            &BoxId::new("box-a").unwrap(),
            &net_a,
            Ipv4Addr::new(10, 220, 0, 2),
            Ipv4Addr::new(10, 220, 0, 1),
        );
        let veth_b = NetworkFabric::plan_veth(
            &BoxId::new("box-b").unwrap(),
            &net_b,
            Ipv4Addr::new(10, 220, 0, 3),
            Ipv4Addr::new(10, 220, 0, 1),
        );
        let vp_a = NetworkFabric::plan_tenant_veth_nftables(&net_a, &veth_a);
        let vp_b = NetworkFabric::plan_tenant_veth_nftables(&net_b, &veth_b);
        assert_ne!(vp_a.dnat_table_name, vp_b.dnat_table_name);
        assert!(!vp_a.ruleset.contains("dnat ip to"));
    }
}
