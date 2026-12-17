use crate::error::Result;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

/// Resolved upstream target returned by a wake hook when traffic hits a sleeping Box.
#[derive(Clone, Copy, Debug)]
pub struct WakeTarget {
    pub upstream: SocketAddr,
}

type WakeCallback =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<WakeTarget>> + Send>> + Send + Sync>;

/// Lightweight async L4 wake-on-request TCP proxy.
///
/// Sits in front of scale-to-zero Boxes (`Profile::Web`): when a connection arrives,
/// invokes the wake callback (which restores a `.casksnap` in sub-millisecond/low-ms time)
/// and forwards the TCP stream bidirectionally while tracking active connections.
#[derive(Debug)]
pub struct WakeProxy {
    local_addr: SocketAddr,
    active_connections: Arc<AtomicU64>,
    total_connections: Arc<AtomicU64>,
    shutdown: Arc<Notify>,
}

impl WakeProxy {
    pub async fn start<F, Fut>(bind_addr: SocketAddr, on_wake: F) -> Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WakeTarget>> + Send + 'static,
    {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let active_connections = Arc::new(AtomicU64::new(0));
        let total_connections = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(Notify::new());

        let cb: WakeCallback = Arc::new(move || Box::pin(on_wake()));
        let active = Arc::clone(&active_connections);
        let total = Arc::clone(&total_connections);
        let stop = Arc::clone(&shutdown);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.notified() => break,
                    accept_res = listener.accept() => {
                        let Ok((mut inbound, _)) = accept_res else {
                            continue;
                        };
                        let cb = Arc::clone(&cb);
                        let active = Arc::clone(&active);
                        let total = Arc::clone(&total);
                        tokio::spawn(async move {
                            let _ = inbound.set_nodelay(true);
                            active.fetch_add(1, Ordering::Relaxed);
                            total.fetch_add(1, Ordering::Relaxed);
                            if let Ok(target) = cb().await {
                                if let Ok(mut outbound) = TcpStream::connect(target.upstream).await
                                {
                                    let _ = outbound.set_nodelay(true);
                                    let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                                }
                            }
                            active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            active_connections,
            total_connections,
            shutdown,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub fn total_connections(&self) -> u64 {
        self.total_connections.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for WakeProxy {
    fn drop(&mut self) {
        self.stop();
    }
}
