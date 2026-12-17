use crate::error::{CaskError, Result};
use dashmap::DashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Lock-free atomic bitmap IPv4 allocator for a single CIDR subnet.
///
/// Allocates and releases addresses in single-digit nanoseconds with zero mutex contention.
///
/// # Example
/// ```
/// use cask_runtime::network::SubnetPool;
/// use std::net::Ipv4Addr;
///
/// let pool = SubnetPool::from_cidr("10.220.0.0/29").unwrap();
/// assert_eq!(pool.gateway(), Ipv4Addr::new(10, 220, 0, 1));
/// let ip = pool.allocate().unwrap();
/// assert_eq!(ip, Ipv4Addr::new(10, 220, 0, 2));
/// assert!(pool.release(ip));
/// ```
#[derive(Debug)]
pub struct SubnetPool {
    cidr: String,
    base_ip: u32,
    host_count: usize,
    words: Box<[AtomicU64]>,
    cursor: AtomicUsize,
}

impl SubnetPool {
    /// Parses an IPv4 CIDR (e.g. `10.220.0.0/24` or `10.220.0.0/16`) and creates an atomic bitmap pool.
    /// Reserves network address (`.0`), gateway (`.1`), and broadcast address automatically.
    pub fn from_cidr(cidr: &str) -> Result<Self> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| CaskError::Network(format!("invalid CIDR '{cidr}'")))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|e| CaskError::Network(format!("invalid IPv4 in CIDR '{cidr}': {e}")))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|e| CaskError::Network(format!("invalid prefix in CIDR '{cidr}': {e}")))?;
        if !(12..=30).contains(&prefix) {
            return Err(CaskError::Network(format!(
                "CIDR prefix /{prefix} must be between /12 and /30"
            )));
        }

        let mask = !0u32 << (32 - prefix);
        let base_ip = u32::from(ip) & mask;
        let total = 1usize << (32 - prefix);
        // Usable host offsets are 2 .. total - 1 (skipping network .0, gateway .1, broadcast)
        let host_count = total.saturating_sub(3);
        let num_words = host_count.div_ceil(64);
        let mut words = Vec::with_capacity(num_words);
        for _ in 0..num_words {
            words.push(AtomicU64::new(0));
        }
        // Mark trailing out-of-range bits in the final word as permanently occupied.
        let rem = host_count % 64;
        if rem != 0 {
            let tail_mask = !((1u64 << rem) - 1);
            words[num_words - 1] = AtomicU64::new(tail_mask);
        }

        Ok(Self {
            cidr: cidr.to_owned(),
            base_ip,
            host_count,
            words: words.into_boxed_slice(),
            cursor: AtomicUsize::new(0),
        })
    }

    pub fn cidr(&self) -> &str {
        &self.cidr
    }

    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base_ip + 1)
    }

    pub fn capacity(&self) -> usize {
        self.host_count
    }

    /// Lock-free allocation of the next available IPv4 address in this subnet.
    #[inline]
    pub fn allocate(&self) -> Result<Ipv4Addr> {
        let n = self.words.len();
        let start = self.cursor.load(Ordering::Relaxed) % n;
        for step in 0..n {
            let idx = (start + step) % n;
            let word = &self.words[idx];
            loop {
                let current = word.load(Ordering::Relaxed);
                if current == u64::MAX {
                    break;
                }
                let bit = current.trailing_ones() as usize;
                let mask = 1u64 << bit;
                if word
                    .compare_exchange_weak(
                        current,
                        current | mask,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    let host_offset = idx * 64 + bit;
                    if host_offset >= self.host_count {
                        break;
                    }
                    self.cursor.store(idx, Ordering::Relaxed);
                    return Ok(Ipv4Addr::from(self.base_ip + 2 + host_offset as u32));
                }
            }
        }
        Err(CaskError::IpamExhausted(self.cidr.clone()))
    }

    /// Explicitly reserves a specific IPv4 address (e.g., during crash-recovery reconciliation).
    #[inline]
    pub fn reserve(&self, ip: Ipv4Addr) -> bool {
        let raw = u32::from(ip);
        if raw < self.base_ip + 2 {
            return false;
        }
        let host_offset = (raw - (self.base_ip + 2)) as usize;
        if host_offset >= self.host_count {
            return false;
        }
        let idx = host_offset / 64;
        let bit = host_offset % 64;
        let mask = 1u64 << bit;
        let prev = self.words[idx].fetch_or(mask, Ordering::AcqRel);
        (prev & mask) == 0
    }

    /// Releases a previously allocated IPv4 address back into the lock-free pool.
    #[inline]
    pub fn release(&self, ip: Ipv4Addr) -> bool {
        let raw = u32::from(ip);
        if raw < self.base_ip + 2 {
            return false;
        }
        let host_offset = (raw - (self.base_ip + 2)) as usize;
        if host_offset >= self.host_count {
            return false;
        }
        let idx = host_offset / 64;
        let bit = host_offset % 64;
        let prev = self.words[idx].fetch_and(!(1u64 << bit), Ordering::AcqRel);
        (prev & (1u64 << bit)) != 0
    }
}

/// Manages multiple isolated per-network / per-tenant CIDR pools with zero cross-tenant collisions.
#[derive(Debug, Default)]
pub struct IpamManager {
    pools: DashMap<String, Arc<SubnetPool>>,
}

impl IpamManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ensure_pool(&self, network_id: &str, cidr: &str) -> Result<Arc<SubnetPool>> {
        if let Some(existing) = self.pools.get(network_id) {
            return Ok(Arc::clone(&existing));
        }
        let pool = Arc::new(SubnetPool::from_cidr(cidr)?);
        let entry = self
            .pools
            .entry(network_id.to_owned())
            .or_insert_with(|| Arc::clone(&pool));
        Ok(Arc::clone(&entry))
    }

    pub fn allocate(&self, network_id: &str, cidr: &str) -> Result<Ipv4Addr> {
        let pool = self.ensure_pool(network_id, cidr)?;
        pool.allocate()
    }

    pub fn reserve(&self, network_id: &str, cidr: &str, ip: Ipv4Addr) -> Result<bool> {
        let pool = self.ensure_pool(network_id, cidr)?;
        Ok(pool.reserve(ip))
    }

    pub fn release(&self, network_id: &str, ip: Ipv4Addr) -> bool {
        self.pools
            .get(network_id)
            .is_some_and(|pool| pool.release(ip))
    }
}
