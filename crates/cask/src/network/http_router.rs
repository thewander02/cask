use crate::error::Result;
use crate::spec::BoxId;
use bytes::{Buf, BytesMut};
use dashmap::DashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

type AsyncWakeFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<SocketAddr>> + Send>> + Send + Sync>;

/// Weighted upstream target for canary deployments and traffic splitting (e.g. 90% v1 / 10% v2).
#[derive(Clone, Copy, Debug)]
pub struct WeightedUpstream {
    pub addr: SocketAddr,
    pub weight: u32,
}

/// Lock-free nanosecond GCRA token-bucket rate limiter (returns `429 Too Many Requests` when depleted).
#[derive(Debug)]
#[allow(clippy::struct_field_names)]
struct TokenBucket {
    emission_interval_ns: u64,
    burst_tolerance_ns: u64,
    tat_ns: AtomicU64,
}

impl TokenBucket {
    fn new(rate_per_sec: u64, burst: u64) -> Self {
        let rate = rate_per_sec.max(1);
        let emission_interval_ns = (1_000_000_000u64 / rate).max(1);
        let burst_tolerance_ns = emission_interval_ns.saturating_mul(burst.max(1));
        Self {
            emission_interval_ns,
            burst_tolerance_ns,
            tat_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn try_acquire(&self) -> bool {
        let now = crate::now_ns();
        let mut tat = self.tat_ns.load(Ordering::Relaxed);
        loop {
            let new_tat = tat.max(now).saturating_add(self.emission_interval_ns);
            if new_tat.saturating_sub(now) > self.burst_tolerance_ns {
                return false;
            }
            match self.tat_ns.compare_exchange_weak(
                tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => tat = actual,
            }
        }
    }
}

/// Individual upstream endpoint with lock-free circuit-breaker cooldown timestamp (epoch ms).
#[derive(Debug)]
struct UpstreamSlot {
    addr: SocketAddr,
    unhealthy_until_ms: AtomicU64,
}

impl UpstreamSlot {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            unhealthy_until_ms: AtomicU64::new(0),
        }
    }

    fn is_healthy(&self, now_ms: u64) -> bool {
        self.unhealthy_until_ms.load(Ordering::Relaxed) <= now_ms
    }

    fn mark_unhealthy(&self, until_ms: u64) {
        self.unhealthy_until_ms.store(until_ms, Ordering::Relaxed);
    }
}

/// Routing table entry mapping a `Host` (+ optional path prefix) to one or more Box upstreams
/// with lock-free round-robin load balancing, failover, and optional scale-to-zero wake hook.
#[derive(Clone)]
pub struct HttpRoute {
    pub box_id: BoxId,
    pub path_prefix: String,
    pub upstream: SocketAddr,
    pool: Arc<Vec<UpstreamSlot>>,
    rr_cursor: Arc<AtomicUsize>,
    pub on_wake: Option<AsyncWakeFn>,
}

impl std::fmt::Debug for HttpRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRoute")
            .field("box_id", &self.box_id)
            .field("path_prefix", &self.path_prefix)
            .field("upstream", &self.upstream)
            .field("replicas", &self.pool.len())
            .field("has_wake", &self.on_wake.is_some())
            .finish_non_exhaustive()
    }
}

impl HttpRoute {
    /// Zero-allocation fast path: selects the primary healthy upstream using a per-connection
    /// local cursor (seeded once from `rr_cursor`), avoiding `Vec` allocation and `SystemTime::now()`
    /// unless a circuit-breaker cooldown is actually active.
    #[inline]
    fn pick_primary(&self, local_cursor: &mut usize) -> (usize, SocketAddr) {
        let n = self.pool.len();
        if n <= 1 {
            return (0, self.upstream);
        }
        let start = *local_cursor % n;
        *local_cursor = local_cursor.wrapping_add(1);
        let first = &self.pool[start];
        let until = first.unhealthy_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return (start, first.addr);
        }
        let now = crate::now_ns() / 1_000_000;
        if until <= now {
            first.unhealthy_until_ms.store(0, Ordering::Relaxed);
            return (start, first.addr);
        }
        for offset in 1..n {
            let idx = (start + offset) % n;
            let slot = &self.pool[idx];
            let s_until = slot.unhealthy_until_ms.load(Ordering::Relaxed);
            if s_until == 0 || s_until <= now {
                if s_until != 0 {
                    slot.unhealthy_until_ms.store(0, Ordering::Relaxed);
                }
                return (idx, slot.addr);
            }
        }
        (start, first.addr)
    }

    /// Cold failover path invoked only when connecting to the primary upstream fails.
    fn pick_failover_candidates(&self, failed_idx: usize) -> Vec<SocketAddr> {
        let n = self.pool.len();
        if n <= 1 {
            return Vec::new();
        }
        let now = crate::now_ns() / 1_000_000;
        let mut ordered = Vec::with_capacity(n - 1);
        for offset in 1..n {
            let slot = &self.pool[(failed_idx + offset) % n];
            if slot.is_healthy(now) {
                ordered.push(slot.addr);
            }
        }
        if ordered.is_empty() {
            for offset in 1..n {
                ordered.push(self.pool[(failed_idx + offset) % n].addr);
            }
        }
        ordered
    }

    fn mark_failed(&self, addr: SocketAddr) {
        let until = (crate::now_ns() / 1_000_000) + 5_000;
        for slot in self.pool.iter() {
            if slot.addr == addr {
                slot.mark_unhealthy(until);
            }
        }
    }
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct PaddedCounter(AtomicU64);

const METRIC_STRIPES: usize = 16;

#[derive(Debug, Default)]
struct RouterMetrics {
    requests_routed: [PaddedCounter; METRIC_STRIPES],
    keepalive_reused: [PaddedCounter; METRIC_STRIPES],
    wakes_triggered: PaddedCounter,
    failovers: PaddedCounter,
    rate_limited: PaddedCounter,
    upstream_errors: PaddedCounter,
    next_conn_id: PaddedCounter,
}

impl RouterMetrics {
    #[inline]
    fn sum_stripes(stripes: &[PaddedCounter; METRIC_STRIPES]) -> u64 {
        stripes.iter().map(|c| c.0.load(Ordering::Relaxed)).sum()
    }
}

type UpstreamIdlePool = Arc<DashMap<SocketAddr, parking_lot::Mutex<Vec<TcpStream>>>>;
type RouteMap = Arc<DashMap<String, Vec<Arc<HttpRoute>>>>;

#[derive(Debug)]
struct RouterShared {
    routes: RouteMap,
    route_gen: AtomicU64,
    rate_limits: DashMap<String, Arc<TokenBucket>>,
    has_rate_limits: AtomicBool,
    idle_pool: UpstreamIdlePool,
    metrics: RouterMetrics,
}

/// Zero-dependency, lock-free async HTTP/1.1 ingress router with:
/// - Zero-allocation byte-level header scanning
/// - Persistent HTTP/1.1 keep-alive + shared upstream connection pool
/// - Multi-replica & weighted canary round-robin load balancing + automatic failover
/// - Per-host token-bucket rate limiting (`429 Too Many Requests`) + zero-downtime `swap_route`
/// - Longest-prefix path routing + WebSocket/`Upgrade` bidirectional splice
/// - Transparent scale-to-zero waking + built-in `/_cask/metrics` (Prometheus) & `/_cask/health`
#[derive(Debug)]
pub struct HttpIngressRouter {
    local_addr: SocketAddr,
    shared: Arc<RouterShared>,
    shutdown: Arc<Notify>,
}

impl HttpIngressRouter {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let shared = Arc::new(RouterShared {
            routes: Arc::new(DashMap::new()),
            route_gen: AtomicU64::new(1),
            rate_limits: DashMap::new(),
            has_rate_limits: AtomicBool::new(false),
            idle_pool: Arc::new(DashMap::new()),
            metrics: RouterMetrics::default(),
        });
        let shutdown = Arc::new(Notify::new());

        let shared_ref = Arc::clone(&shared);
        let stop = Arc::clone(&shutdown);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.notified() => break,
                    accept_res = listener.accept() => {
                        let Ok((inbound, _)) = accept_res else {
                            continue;
                        };
                        let shared = Arc::clone(&shared_ref);
                        tokio::spawn(async move {
                            let _ = handle_http_conn(inbound, shared).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shared,
            shutdown,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Registers a direct host route (e.g. `app.cask.local` -> `127.0.0.1:8080`).
    pub fn register_route(&self, host: impl Into<String>, box_id: BoxId, upstream: SocketAddr) {
        self.register_pool(host, "/", box_id, vec![upstream]);
    }

    /// Registers a multi-replica load-balanced route with optional path-prefix matching.
    pub fn register_pool(
        &self,
        host: impl Into<String>,
        path_prefix: impl Into<String>,
        box_id: BoxId,
        upstreams: Vec<SocketAddr>,
    ) {
        let weighted: Vec<WeightedUpstream> = upstreams
            .into_iter()
            .map(|addr| WeightedUpstream { addr, weight: 1 })
            .collect();
        self.register_weighted_pool(host, path_prefix, box_id, weighted);
    }

    /// Registers a weighted canary / blue-green traffic split (e.g. 90% v1 / 10% v2) with lock-free RR.
    pub fn register_weighted_pool(
        &self,
        host: impl Into<String>,
        path_prefix: impl Into<String>,
        box_id: BoxId,
        targets: Vec<WeightedUpstream>,
    ) {
        let Some(first_addr) = targets.first().map(|t| t.addr) else {
            return;
        };
        let key = normalize_host(&host.into());
        let prefix = normalize_prefix(&path_prefix.into());
        let mut slots = Vec::new();
        for t in targets {
            let count = t.weight.clamp(1, 100) as usize;
            for _ in 0..count {
                slots.push(UpstreamSlot::new(t.addr));
            }
        }
        let entry = Arc::new(HttpRoute {
            box_id,
            path_prefix: prefix.clone(),
            upstream: first_addr,
            pool: Arc::new(slots),
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            on_wake: None,
        });
        {
            let mut list = self.shared.routes.entry(key).or_default();
            list.retain(|r| r.path_prefix != prefix);
            list.push(entry);
            // Longest prefix first for deterministic O(k) matching.
            list.sort_by(|a, b| b.path_prefix.len().cmp(&a.path_prefix.len()));
        }
        self.shared.route_gen.fetch_add(1, Ordering::Release);
    }

    /// Atomically swaps a route's backend pool for zero-downtime blue/green rolling deployments.
    pub fn swap_route(
        &self,
        host: impl Into<String>,
        path_prefix: impl Into<String>,
        new_box_id: BoxId,
        new_upstreams: Vec<SocketAddr>,
    ) {
        self.register_pool(host, path_prefix, new_box_id, new_upstreams);
    }

    /// Configures a per-host token-bucket rate limit (`requests_per_sec`, `burst` capacity).
    pub fn set_rate_limit(&self, host: impl Into<String>, requests_per_sec: u64, burst: u64) {
        let key = normalize_host(&host.into());
        self.shared
            .rate_limits
            .insert(key, Arc::new(TokenBucket::new(requests_per_sec, burst)));
        self.shared.has_rate_limits.store(true, Ordering::Release);
    }

    pub fn rate_limited(&self) -> u64 {
        self.shared.metrics.rate_limited.0.load(Ordering::Relaxed)
    }

    pub fn idle_connections(&self) -> usize {
        self.shared
            .idle_pool
            .iter()
            .map(|b| b.value().lock().len())
            .sum()
    }

    /// Registers a scale-to-zero route whose `on_wake` hook wakes frozen Boxes before forwarding.
    pub fn register_wake_route<F, Fut>(
        &self,
        host: impl Into<String>,
        box_id: BoxId,
        default_upstream: SocketAddr,
        on_wake: F,
    ) where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<SocketAddr>> + Send + 'static,
    {
        let key = normalize_host(&host.into());
        let cb: AsyncWakeFn = Arc::new(move || Box::pin(on_wake()));
        let entry = Arc::new(HttpRoute {
            box_id,
            path_prefix: "/".to_owned(),
            upstream: default_upstream,
            pool: Arc::new(vec![UpstreamSlot::new(default_upstream)]),
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            on_wake: Some(cb),
        });
        {
            let mut list = self.shared.routes.entry(key).or_default();
            list.retain(|r| r.path_prefix != "/");
            list.push(entry);
            list.sort_by(|a, b| b.path_prefix.len().cmp(&a.path_prefix.len()));
        }
        self.shared.route_gen.fetch_add(1, Ordering::Release);
    }

    pub fn remove_route(&self, host: &str) {
        self.shared.routes.remove(&normalize_host(host));
        self.shared.route_gen.fetch_add(1, Ordering::Release);
    }

    pub fn requests_routed(&self) -> u64 {
        RouterMetrics::sum_stripes(&self.shared.metrics.requests_routed)
    }

    pub fn keepalive_reused(&self) -> u64 {
        RouterMetrics::sum_stripes(&self.shared.metrics.keepalive_reused)
    }

    pub fn wakes_triggered(&self) -> u64 {
        self.shared
            .metrics
            .wakes_triggered
            .0
            .load(Ordering::Relaxed)
    }

    pub fn failovers(&self) -> u64 {
        self.shared.metrics.failovers.0.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for HttpIngressRouter {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ParsedHead<'a> {
    path: &'a [u8],
    host_raw: Option<&'a [u8]>,
    header_end: usize,
    content_length: usize,
    client_close: bool,
    is_upgrade: bool,
    is_chunked: bool,
}

struct LocalUpstreamCache {
    sockets: Vec<(SocketAddr, TcpStream)>,
    idle_pool: UpstreamIdlePool,
}

impl LocalUpstreamCache {
    fn new(idle_pool: UpstreamIdlePool) -> Self {
        Self {
            sockets: Vec::with_capacity(4),
            idle_pool,
        }
    }

    #[inline]
    fn take(&mut self, addr: SocketAddr) -> Option<TcpStream> {
        if let Some(pos) = self.sockets.iter().position(|(a, _)| *a == addr) {
            return Some(self.sockets.swap_remove(pos).1);
        }
        None
    }

    #[inline]
    fn put(&mut self, addr: SocketAddr, sock: TcpStream) {
        if self.sockets.len() < 8 {
            self.sockets.push((addr, sock));
        } else {
            return_to_idle_pool(&self.idle_pool, addr, sock);
        }
    }
}

impl Drop for LocalUpstreamCache {
    fn drop(&mut self) {
        for (addr, sock) in self.sockets.drain(..) {
            return_to_idle_pool(&self.idle_pool, addr, sock);
        }
    }
}

#[inline]
fn return_to_idle_pool(idle_pool: &UpstreamIdlePool, addr: SocketAddr, sock: TcpStream) {
    if let Some(bucket) = idle_pool.get(&addr) {
        let mut guard = bucket.lock();
        if guard.len() < 64 {
            guard.push(sock);
        }
        return;
    }
    let bucket = idle_pool
        .entry(addr)
        .or_insert_with(|| parking_lot::Mutex::new(Vec::with_capacity(16)));
    let mut guard = bucket.lock();
    if guard.len() < 64 {
        guard.push(sock);
    }
}

#[inline]
fn pop_from_idle_pool(idle_pool: &UpstreamIdlePool, addr: SocketAddr) -> Option<TcpStream> {
    idle_pool.get(&addr).and_then(|bucket| bucket.lock().pop())
}

struct CachedRouteLookup {
    route_gen: u64,
    host_len: usize,
    host_raw: [u8; 128],
    single_root_only: bool,
    path_len: usize,
    path_raw: [u8; 128],
    route: Arc<HttpRoute>,
    local_rr: usize,
}

#[allow(clippy::too_many_lines)]
async fn handle_http_conn(mut inbound: TcpStream, shared: Arc<RouterShared>) -> Result<()> {
    let _ = inbound.set_nodelay(true);
    let stripe = (shared
        .metrics
        .next_conn_id
        .0
        .fetch_add(1, Ordering::Relaxed) as usize)
        & (METRIC_STRIPES - 1);
    let mut head_buf = BytesMut::with_capacity(4096);
    let mut resp_buf = BytesMut::with_capacity(4096);
    let mut local_upstreams = LocalUpstreamCache::new(Arc::clone(&shared.idle_pool));
    let mut cached_route: Option<CachedRouteLookup> = None;
    let mut keepalive_count = 0u64;

    loop {
        let mut scan_from = 0usize;
        let header_end = loop {
            if let Some(rel) = find_header_end(&head_buf[scan_from..]) {
                break scan_from + rel + 4;
            }
            scan_from = head_buf.len().saturating_sub(3);
            if head_buf.len() >= 65536 {
                let _ = inbound
                    .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
            if head_buf.capacity() - head_buf.len() < 1024 {
                head_buf.reserve(4096);
            }
            let n = inbound.read_buf(&mut head_buf).await?;
            if n == 0 {
                return Ok(());
            }
        };

        let Some(meta) = parse_request_head(&head_buf[..header_end]) else {
            let _ = inbound
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                )
                .await;
            return Ok(());
        };

        let client_close = meta.client_close;
        let is_upgrade = meta.is_upgrade;
        let is_chunked = meta.is_chunked;
        let total_req_len = meta.header_end + meta.content_length;

        // Built-in Prometheus metrics & health endpoints (zero extra port needed).
        if meta.path == b"/_cask/health" {
            let body = format!(
                "{{\"status\":\"ok\",\"routes\":{},\"requests\":{}}}",
                shared.routes.len(),
                RouterMetrics::sum_stripes(&shared.metrics.requests_routed)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
                body.len(),
                if client_close { "close" } else { "keep-alive" },
                body
            );
            inbound.write_all(resp.as_bytes()).await?;
            head_buf.advance(total_req_len.min(head_buf.len()));
            if client_close {
                return Ok(());
            }
            continue;
        }
        if meta.path == b"/_cask/metrics" {
            let body = format!(
                "# TYPE cask_ingress_requests_total counter\n\
                 cask_ingress_requests_total {}\n\
                 # TYPE cask_ingress_keepalive_reused_total counter\n\
                 cask_ingress_keepalive_reused_total {}\n\
                 # TYPE cask_ingress_wakes_total counter\n\
                 cask_ingress_wakes_total {}\n\
                 # TYPE cask_ingress_failovers_total counter\n\
                 cask_ingress_failovers_total {}\n\
                 # TYPE cask_ingress_rate_limited_total counter\n\
                 cask_ingress_rate_limited_total {}\n\
                 # TYPE cask_ingress_upstream_errors_total counter\n\
                 cask_ingress_upstream_errors_total {}\n\
                 # TYPE cask_ingress_routes gauge\n\
                 cask_ingress_routes {}\n",
                RouterMetrics::sum_stripes(&shared.metrics.requests_routed),
                RouterMetrics::sum_stripes(&shared.metrics.keepalive_reused),
                shared.metrics.wakes_triggered.0.load(Ordering::Relaxed),
                shared.metrics.failovers.0.load(Ordering::Relaxed),
                shared.metrics.rate_limited.0.load(Ordering::Relaxed),
                shared.metrics.upstream_errors.0.load(Ordering::Relaxed),
                shared.routes.len(),
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
                body.len(),
                if client_close { "close" } else { "keep-alive" },
                body
            );
            inbound.write_all(resp.as_bytes()).await?;
            head_buf.advance(total_req_len.min(head_buf.len()));
            if client_close {
                return Ok(());
            }
            continue;
        }

        let Some(host_bytes) = meta.host_raw else {
            let _ = inbound
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nmissing host")
                .await;
            return Ok(());
        };

        let current_gen = shared.route_gen.load(Ordering::Acquire);
        let cache_hit = cached_route.as_ref().is_some_and(|c| {
            c.route_gen == current_gen
                && c.host_len == host_bytes.len()
                && &c.host_raw[..c.host_len] == host_bytes
                && (c.single_root_only
                    || (c.path_len == meta.path.len() && &c.path_raw[..c.path_len] == meta.path))
        });

        let mut host_stack = [0u8; 256];
        let mut host_norm_opt: Option<&str> = None;
        if shared.has_rate_limits.load(Ordering::Acquire) {
            host_norm_opt = normalize_host_into_stack(host_bytes, &mut host_stack);
            let limiter = if let Some(host_str) = host_norm_opt {
                shared
                    .rate_limits
                    .get(host_str)
                    .map(|r| Arc::clone(r.value()))
            } else {
                let owned = normalize_host_bytes(host_bytes);
                shared
                    .rate_limits
                    .get(&owned)
                    .map(|r| Arc::clone(r.value()))
            };
            if let Some(limiter) = limiter {
                if !limiter.try_acquire() {
                    shared
                        .metrics
                        .rate_limited
                        .0
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = inbound
                        .write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 12\r\nConnection: close\r\n\r\nrate limited")
                        .await;
                    return Ok(());
                }
            }
        }

        let mut fallback_route: Option<Arc<HttpRoute>> = None;
        let mut fallback_rr = 0usize;
        if !cache_hit {
            if host_norm_opt.is_none() {
                host_norm_opt = normalize_host_into_stack(host_bytes, &mut host_stack);
            }
            let path_str = std::str::from_utf8(meta.path).unwrap_or("/");
            let resolved = if let Some(host_str) = host_norm_opt {
                shared.routes.get(host_str).and_then(|list| {
                    let single_root = list.len() == 1 && list[0].path_prefix == "/";
                    list.iter()
                        .find(|r| r.path_prefix == "/" || path_str.starts_with(&r.path_prefix))
                        .map(|r| (Arc::clone(r), single_root))
                })
            } else {
                let owned = normalize_host_bytes(host_bytes);
                shared.routes.get(&owned).and_then(|list| {
                    let single_root = list.len() == 1 && list[0].path_prefix == "/";
                    list.iter()
                        .find(|r| r.path_prefix == "/" || path_str.starts_with(&r.path_prefix))
                        .map(|r| (Arc::clone(r), single_root))
                })
            };
            let Some((route, single_root_only)) = resolved else {
                let _ = inbound
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 13\r\nConnection: close\r\n\r\nbox not found")
                    .await;
                return Ok(());
            };
            let seeded_rr = route.rr_cursor.fetch_add(1, Ordering::Relaxed);
            if host_bytes.len() <= 128 && (single_root_only || meta.path.len() <= 128) {
                let mut host_raw = [0u8; 128];
                host_raw[..host_bytes.len()].copy_from_slice(host_bytes);
                let mut path_raw = [0u8; 128];
                let path_len = if single_root_only {
                    0
                } else {
                    path_raw[..meta.path.len()].copy_from_slice(meta.path);
                    meta.path.len()
                };
                cached_route = Some(CachedRouteLookup {
                    route_gen: current_gen,
                    host_len: host_bytes.len(),
                    host_raw,
                    single_root_only,
                    path_len,
                    path_raw,
                    route,
                    local_rr: seeded_rr,
                });
            } else {
                fallback_route = Some(route);
                fallback_rr = seeded_rr;
            }
        }
        let (route_ref, local_rr_mut): (&HttpRoute, &mut usize) =
            if let Some(ref mut c) = cached_route {
                (&c.route, &mut c.local_rr)
            } else {
                (fallback_route.as_deref().unwrap(), &mut fallback_rr)
            };

        // Ensure complete request body is buffered when small and Content-Length framed.
        let framed_request = !is_chunked && !is_upgrade && total_req_len <= 1_048_576;
        if framed_request && head_buf.len() < total_req_len {
            head_buf.reserve(total_req_len - head_buf.len());
            while head_buf.len() < total_req_len {
                let n = inbound.read_buf(&mut head_buf).await?;
                if n == 0 {
                    return Ok(());
                }
            }
        }

        // Resolve target upstream: zero-alloc primary fast path, failover only on connect failure.
        let mut outbound_pair: Option<(SocketAddr, TcpStream)> = None;
        if let Some(wake) = &route_ref.on_wake {
            shared
                .metrics
                .wakes_triggered
                .0
                .fetch_add(1, Ordering::Relaxed);
            let Ok(addr) = wake().await else {
                shared
                    .metrics
                    .upstream_errors
                    .0
                    .fetch_add(1, Ordering::Relaxed);
                let _ = inbound
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nwake failed")
                    .await;
                return Ok(());
            };
            if !is_upgrade {
                if let Some(sock) = local_upstreams
                    .take(addr)
                    .or_else(|| pop_from_idle_pool(&shared.idle_pool, addr))
                {
                    outbound_pair = Some((addr, sock));
                }
            }
            if outbound_pair.is_none() {
                if let Ok(sock) = TcpStream::connect(addr).await {
                    let _ = sock.set_nodelay(true);
                    outbound_pair = Some((addr, sock));
                }
            }
        } else {
            let (primary_idx, primary_addr) = route_ref.pick_primary(local_rr_mut);
            if !is_upgrade {
                if let Some(sock) = local_upstreams
                    .take(primary_addr)
                    .or_else(|| pop_from_idle_pool(&shared.idle_pool, primary_addr))
                {
                    outbound_pair = Some((primary_addr, sock));
                }
            }
            if outbound_pair.is_none() {
                if let Ok(sock) = TcpStream::connect(primary_addr).await {
                    let _ = sock.set_nodelay(true);
                    outbound_pair = Some((primary_addr, sock));
                } else {
                    route_ref.mark_failed(primary_addr);
                    for addr in route_ref.pick_failover_candidates(primary_idx) {
                        if !is_upgrade {
                            if let Some(sock) = local_upstreams
                                .take(addr)
                                .or_else(|| pop_from_idle_pool(&shared.idle_pool, addr))
                            {
                                shared.metrics.failovers.0.fetch_add(1, Ordering::Relaxed);
                                outbound_pair = Some((addr, sock));
                                break;
                            }
                        }
                        if let Ok(sock) = TcpStream::connect(addr).await {
                            let _ = sock.set_nodelay(true);
                            shared.metrics.failovers.0.fetch_add(1, Ordering::Relaxed);
                            outbound_pair = Some((addr, sock));
                            break;
                        }
                        route_ref.mark_failed(addr);
                    }
                }
            }
        }

        let Some((up_addr, mut outbound)) = outbound_pair else {
            shared
                .metrics
                .upstream_errors
                .0
                .fetch_add(1, Ordering::Relaxed);
            let _ = inbound
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 16\r\nConnection: close\r\n\r\nupstream offline")
                .await;
            return Ok(());
        };

        if keepalive_count > 0 {
            shared.metrics.keepalive_reused[stripe]
                .0
                .fetch_add(1, Ordering::Relaxed);
        }
        keepalive_count += 1;
        shared.metrics.requests_routed[stripe]
            .0
            .fetch_add(1, Ordering::Relaxed);

        // WebSocket Upgrade, chunked request body, or >1 MiB body: splice bidirectionally directly.
        if !framed_request {
            outbound.write_all(&head_buf).await?;
            head_buf.clear();
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
            return Ok(());
        }

        // Fast HTTP/1.1 framed path (works for both keep-alive AND Connection: close without copy_bidirectional!).
        if outbound
            .write_all(&head_buf[..total_req_len])
            .await
            .is_err()
        {
            // Stale pooled keep-alive socket — reconnect once cleanly.
            let Ok(mut fresh) = TcpStream::connect(up_addr).await else {
                shared
                    .metrics
                    .upstream_errors
                    .0
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            let _ = fresh.set_nodelay(true);
            fresh.write_all(&head_buf[..total_req_len]).await?;
            outbound = fresh;
        }
        head_buf.advance(total_req_len);

        resp_buf.clear();
        let mut r_scan_from = 0usize;
        let r_head_end = loop {
            if let Some(rel) = find_header_end(&resp_buf[r_scan_from..]) {
                break r_scan_from + rel + 4;
            }
            r_scan_from = resp_buf.len().saturating_sub(3);
            if resp_buf.capacity() - resp_buf.len() < 1024 {
                resp_buf.reserve(4096);
            }
            let n = outbound.read_buf(&mut resp_buf).await?;
            if n == 0 {
                if !resp_buf.is_empty() {
                    let _ = inbound.write_all(&resp_buf).await;
                }
                return Ok(());
            }
        };

        let (resp_cl, resp_close, resp_chunked) = parse_response_framing(&resp_buf[..r_head_end]);
        if let Some(cl) = resp_cl {
            let total_resp = r_head_end + cl;
            if total_resp <= 1_048_576 {
                if resp_buf.len() < total_resp {
                    resp_buf.reserve(total_resp - resp_buf.len());
                    while resp_buf.len() < total_resp {
                        let n = outbound.read_buf(&mut resp_buf).await?;
                        if n == 0 {
                            break;
                        }
                    }
                }
                let write_len = resp_buf.len().min(total_resp);
                inbound.write_all(&resp_buf[..write_len]).await?;
                if !resp_close && write_len == total_resp {
                    if client_close {
                        return_to_idle_pool(&shared.idle_pool, up_addr, outbound);
                        return Ok(());
                    }
                    local_upstreams.put(up_addr, outbound);
                } else if client_close {
                    return Ok(());
                }
                continue;
            }
        }

        // Fallback for large / chunked / close responses: flush what we read and splice remainder.
        inbound.write_all(&resp_buf).await?;
        if resp_chunked || resp_close || resp_cl.is_none() || client_close {
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
            return Ok(());
        }
    }
}

#[inline]
fn find_header_end(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 4 {
        return None;
    }
    let mut i = 0;
    let end = haystack.len() - 3;
    while i < end {
        if let Some(pos) = haystack[i..end].iter().position(|&b| b == b'\r') {
            let idx = i + pos;
            if haystack[idx + 1] == b'\n'
                && haystack[idx + 2] == b'\r'
                && haystack[idx + 3] == b'\n'
            {
                return Some(idx);
            }
            i = idx + 1;
        } else {
            return None;
        }
    }
    None
}

#[inline]
fn find_crlf(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 2 {
        return None;
    }
    let mut i = 0;
    let end = haystack.len() - 1;
    while i < end {
        if let Some(pos) = haystack[i..end].iter().position(|&b| b == b'\r') {
            let idx = i + pos;
            if haystack[idx + 1] == b'\n' {
                return Some(idx);
            }
            i = idx + 1;
        } else {
            return None;
        }
    }
    None
}

#[inline]
fn normalize_host_into_stack<'a>(raw: &[u8], buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let stripped = match raw.iter().position(|&b| b == b':') {
        Some(i) => &raw[..i],
        None => raw,
    };
    if stripped.len() > buf.len() || !stripped.is_ascii() {
        return None;
    }
    for (dst, &b) in buf[..stripped.len()].iter_mut().zip(stripped.iter()) {
        *dst = b.to_ascii_lowercase();
    }
    // SAFETY: we verified `stripped.is_ascii()`, and `to_ascii_lowercase` preserves ASCII/UTF-8.
    Some(unsafe { std::str::from_utf8_unchecked(&buf[..stripped.len()]) })
}

#[inline]
fn parse_request_head(head: &[u8]) -> Option<ParsedHead<'_>> {
    let first_crlf = find_crlf(head)?;
    let req_line = &head[..first_crlf];
    let sp1 = req_line.iter().position(|&b| b == b' ')?;
    let rest = &req_line[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ')?;
    let path_full = &rest[..sp2];
    let path = match path_full.iter().position(|&b| b == b'?') {
        Some(q) => &path_full[..q],
        None => path_full,
    };
    let version = &rest[sp2 + 1..];
    let mut client_close = version.starts_with(b"HTTP/1.0");
    let mut host_raw = None;
    let mut content_length = 0usize;
    let mut is_upgrade = false;
    let mut is_chunked = false;

    let mut pos = first_crlf + 2;
    while pos < head.len() {
        let Some(rel_end) = find_crlf(&head[pos..]) else {
            break;
        };
        let line = &head[pos..pos + rel_end];
        pos += rel_end + 2;
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let val = trim_ascii_bytes(&line[colon + 1..]);
            match name.len() {
                4 if name.eq_ignore_ascii_case(b"host") => {
                    host_raw = Some(val);
                }
                7 if name.eq_ignore_ascii_case(b"upgrade") => {
                    is_upgrade = true;
                }
                10 if name.eq_ignore_ascii_case(b"connection") => {
                    if contains_ascii_ci(val, b"close") {
                        client_close = true;
                    } else if contains_ascii_ci(val, b"keep-alive") {
                        client_close = false;
                    }
                    if contains_ascii_ci(val, b"upgrade") {
                        is_upgrade = true;
                    }
                }
                14 if name.eq_ignore_ascii_case(b"content-length") => {
                    if let Ok(s) = std::str::from_utf8(val) {
                        content_length = s.parse::<usize>().unwrap_or(0);
                    }
                }
                17 if name.eq_ignore_ascii_case(b"transfer-encoding")
                    && contains_ascii_ci(val, b"chunked") =>
                {
                    is_chunked = true;
                }
                _ => {}
            }
        }
    }

    Some(ParsedHead {
        path,
        host_raw,
        header_end: head.len(),
        content_length,
        client_close,
        is_upgrade,
        is_chunked,
    })
}

#[inline]
fn parse_response_framing(head: &[u8]) -> (Option<usize>, bool, bool) {
    let mut content_length = None;
    let mut close = false;
    let mut chunked = false;
    let mut pos = find_crlf(head).map_or(head.len(), |i| i + 2);
    while pos < head.len() {
        let Some(rel_end) = find_crlf(&head[pos..]) else {
            break;
        };
        let line = &head[pos..pos + rel_end];
        pos += rel_end + 2;
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let val = trim_ascii_bytes(&line[colon + 1..]);
            match name.len() {
                10 if name.eq_ignore_ascii_case(b"connection")
                    && contains_ascii_ci(val, b"close") =>
                {
                    close = true;
                }
                14 if name.eq_ignore_ascii_case(b"content-length") => {
                    if let Ok(s) = std::str::from_utf8(val) {
                        content_length = s.parse::<usize>().ok();
                    }
                }
                17 if name.eq_ignore_ascii_case(b"transfer-encoding")
                    && contains_ascii_ci(val, b"chunked") =>
                {
                    chunked = true;
                }
                _ => {}
            }
        }
    }
    (content_length, close, chunked)
}

#[inline]
fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[inline]
fn normalize_host_bytes(raw: &[u8]) -> String {
    let stripped = match raw.iter().position(|&b| b == b':') {
        Some(i) => &raw[..i],
        None => raw,
    };
    String::from_utf8_lossy(stripped).to_ascii_lowercase()
}

#[inline]
fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_port = trimmed.split(':').next().unwrap_or(trimmed);
    without_port.to_ascii_lowercase()
}

#[inline]
fn normalize_prefix(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "/" {
        "/".to_owned()
    } else if t.starts_with('/') {
        t.trim_end_matches('/').to_owned()
    } else {
        format!("/{}", t.trim_end_matches('/'))
    }
}

/// Zero-dependency Layer-4 TLS SNI passthrough router.
///
/// Inspects the TLS `ClientHello` Server Name Indication (RFC 6066) without terminating TLS,
/// then splices the raw encrypted TCP stream directly to the matching upstream Box or database
/// (ideal for end-to-end encrypted HTTPS and PostgreSQL/MySQL TLS passthrough).
#[derive(Debug)]
pub struct TlsSniRouter {
    routes: Arc<DashMap<String, SocketAddr>>,
    routed_connections: Arc<AtomicU64>,
}

impl Default for TlsSniRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsSniRouter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: Arc::new(DashMap::new()),
            routed_connections: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Registers an exact or wildcard (`*.example.com`) SNI hostname -> upstream `SocketAddr` route.
    pub fn upsert_route(&self, sni_host: impl AsRef<str>, upstream: SocketAddr) {
        self.routes
            .insert(normalize_host(sni_host.as_ref()), upstream);
    }

    pub fn remove_route(&self, sni_host: &str) {
        self.routes.remove(&normalize_host(sni_host));
    }

    #[must_use]
    pub fn routed_connections(&self) -> u64 {
        self.routed_connections.load(Ordering::Relaxed)
    }

    /// Starts accepting TLS connections on `bind_addr`, routing each by its `ClientHello` SNI extension.
    pub async fn start(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let routes = Arc::clone(&self.routes);
        let counter = Arc::clone(&self.routed_connections);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((inbound, _peer)) = listener.accept().await else {
                    break;
                };
                let _ = inbound.set_nodelay(true);
                let routes = Arc::clone(&routes);
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let _ = handle_tls_sni_conn(inbound, &routes, &counter).await;
                });
            }
        });

        Ok((local_addr, handle))
    }
}

async fn handle_tls_sni_conn(
    mut inbound: TcpStream,
    routes: &DashMap<String, SocketAddr>,
    counter: &AtomicU64,
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let n = inbound.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let Some(sni) = extract_tls_sni(&buf[..n]) else {
        return Ok(());
    };
    let upstream_addr = routes.get(&sni).map(|r| *r.value()).or_else(|| {
        let (_, rest) = sni.split_once('.')?;
        routes.get(&format!("*.{rest}")).map(|r| *r.value())
    });
    let Some(addr) = upstream_addr else {
        return Ok(());
    };
    let mut outbound = TcpStream::connect(addr).await?;
    let _ = outbound.set_nodelay(true);
    outbound.write_all(&buf[..n]).await?;
    counter.fetch_add(1, Ordering::Relaxed);
    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    Ok(())
}

/// Parses the RFC 6066 Server Name Indication (`host_name`) from a raw TLS `ClientHello` record.
#[must_use]
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: [content_type=0x16, ver_major=0x03, ver_minor, len_hi, len_lo]
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload_end = (5 + record_len).min(data.len());
    let hs = &data[5..payload_end];
    // Handshake header: [type=0x01 (ClientHello), len: 3 bytes]
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // handshake hdr (4) + client_version (2) + random (32)
                              // Session ID
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    // Cipher Suites
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    // Compression Methods
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    // Extensions
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut s_pos = pos + 2;
            let list_end = (s_pos + list_len).min(pos + ext_len);
            while s_pos + 3 <= list_end {
                let name_type = hs[s_pos];
                let name_len = u16::from_be_bytes([hs[s_pos + 1], hs[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    let host = std::str::from_utf8(&hs[s_pos..s_pos + name_len]).ok()?;
                    return Some(host.to_ascii_lowercase());
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}
