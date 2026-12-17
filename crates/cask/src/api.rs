use crate::error::Result;
use crate::runtime::CaskRuntime;
use crate::spec::{BoxId, BoxSpec, ExecRequest};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

/// Embedded, zero-dependency HTTP/1.1 REST Control Plane API + Live Web Dashboard (`cask ui` / `cask daemon --http`).
#[derive(Debug)]
pub struct CaskApiServer {
    local_addr: SocketAddr,
    shutdown: Arc<Notify>,
}

impl CaskApiServer {
    /// Binds the REST Control Plane API and live dashboard.
    ///
    /// If the `CASK_API_TOKEN` environment variable is set and non-empty, all `/api/v1/*` and
    /// `/metrics` requests must present `Authorization: Bearer <token>`.
    pub async fn bind(addr: SocketAddr, runtime: Arc<CaskRuntime>) -> Result<Self> {
        let env_token = std::env::var("CASK_API_TOKEN")
            .ok()
            .filter(|t| !t.is_empty());
        Self::bind_with_auth(addr, runtime, env_token).await
    }

    /// Binds the REST Control Plane API with an explicit optional Bearer authentication token.
    pub async fn bind_with_auth(
        addr: SocketAddr,
        runtime: Arc<CaskRuntime>,
        auth_token: Option<String>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let shutdown = Arc::new(Notify::new());
        let stop = Arc::clone(&shutdown);
        let auth_token = auth_token.filter(|t| !t.is_empty()).map(Arc::new);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.notified() => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else {
                            continue;
                        };
                        let rt = Arc::clone(&runtime);
                        let tok = auth_token.clone();
                        tokio::spawn(async move {
                            let _ = handle_api_conn(stream, rt, tok).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }
}

impl Drop for CaskApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_api_conn(
    mut stream: TcpStream,
    rt: Arc<CaskRuntime>,
    auth_token: Option<Arc<String>>,
) -> Result<()> {
    const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let _ = stream.set_nodelay(true);
    let mut buf = vec![0u8; 16384];
    let mut filled = 0usize;

    let head_end = match tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            if filled == buf.len() {
                if buf.len() >= 1_048_576 {
                    return Ok::<Option<usize>, std::io::Error>(None);
                }
                buf.resize(buf.len() * 2, 0);
            }
            let n = stream.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Ok(Some(0));
            }
            filled += n;
            if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos + 4));
            }
        }
    })
    .await
    {
        Ok(Ok(Some(0))) => return Ok(()),
        Ok(Ok(Some(end))) => end,
        Ok(Ok(None)) => {
            send_json(&mut stream, 413, "{\"error\":\"payload too large\"}").await?;
            return Ok(());
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            let _ = send_err(&mut stream, 408, "request read timed out").await;
            return Ok(());
        }
    };

    let (method, path, content_length, provided_bearer) = {
        let head_str = String::from_utf8_lossy(&buf[..head_end]);
        let mut lines = head_str.lines();
        let Some(req_line) = lines.next() else {
            send_json(&mut stream, 400, "{\"error\":\"empty request\"}").await?;
            return Ok(());
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

        let mut content_length = 0usize;
        let mut provided_bearer: Option<String> = None;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("authorization") {
                    let trimmed = v.trim();
                    if let Some(tok) = trimmed
                        .strip_prefix("Bearer ")
                        .or_else(|| trimmed.strip_prefix("bearer "))
                    {
                        provided_bearer = Some(tok.trim().to_owned());
                    }
                }
            }
        }
        (method, path, content_length, provided_bearer)
    };
    let Some(total_needed) = head_end.checked_add(content_length) else {
        send_err(&mut stream, 413, "request payload too large").await?;
        return Ok(());
    };
    if total_needed > 1_048_576 {
        send_err(&mut stream, 413, "request payload exceeds 1 MiB limit").await?;
        return Ok(());
    }
    if buf.len() < total_needed {
        buf.resize(total_needed, 0);
    }
    if filled < total_needed {
        let body_read = tokio::time::timeout(READ_TIMEOUT, async {
            while filled < total_needed {
                let n = stream.read(&mut buf[filled..total_needed]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        match body_read {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                let _ = send_err(&mut stream, 408, "request body read timed out").await;
                return Ok(());
            }
        }
    }
    let body = &buf[head_end..filled.min(total_needed)];

    if let Some(ref expected) = auth_token {
        let requires_auth = path.starts_with("/api/") || path == "/metrics";
        if requires_auth {
            let authorized = provided_bearer
                .as_deref()
                .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()));
            if !authorized {
                send_err(&mut stream, 401, "missing or invalid bearer token").await?;
                return Ok(());
            }
        }
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                DASHBOARD_HTML.len(),
                DASHBOARD_HTML
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        ("GET", "/api/v1/doctor") => {
            let payload = serde_json::to_string(rt.capabilities())?;
            send_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/v1/boxes") => {
            let payload = serde_json::to_string(&rt.all_stats())?;
            send_json(&mut stream, 200, &payload).await?;
        }
        ("POST", "/api/v1/boxes") => match serde_json::from_slice::<BoxSpec>(body) {
            Ok(spec) => match rt.create_and_start(spec).await {
                Ok(status) => send_json(&mut stream, 201, &serde_json::to_string(&status)?).await?,
                Err(e) => send_err(&mut stream, 500, &e.to_string()).await?,
            },
            Err(e) => send_err(&mut stream, 400, &format!("invalid BoxSpec: {e}")).await?,
        },
        ("GET", "/api/v1/images") => {
            let imgs = rt.oci().list_images().unwrap_or_default();
            send_json(&mut stream, 200, &serde_json::to_string(&imgs)?).await?;
        }
        ("GET", "/api/v1/snapshots") => {
            let snaps = rt.snapshots().list_snapshots().unwrap_or_default();
            send_json(&mut stream, 200, &serde_json::to_string(&snaps)?).await?;
        }
        ("GET", "/metrics") => {
            let stats = rt.all_stats();
            let imgs = rt.oci().list_images().map_or(0, |v| v.len());
            let snaps = rt.snapshots().list_snapshots().map_or(0, |v| v.len());
            let mut out = format!(
                "# TYPE cask_boxes_total gauge\ncask_boxes_total {}\n\
                 # TYPE cask_oci_images_total gauge\ncask_oci_images_total {imgs}\n\
                 # TYPE cask_snapshots_total gauge\ncask_snapshots_total {snaps}\n",
                stats.len()
            );
            for s in &stats {
                use std::fmt::Write as _;
                let _ = writeln!(
                    out,
                    "cask_box_memory_bytes{{id=\"{}\",backend=\"{}\"}} {}",
                    s.id, s.backend, s.memory_bytes
                );
                let _ = writeln!(
                    out,
                    "cask_box_cpu_usage_us{{id=\"{}\",backend=\"{}\"}} {}",
                    s.id, s.backend, s.cpu_usage_us
                );
                let _ = writeln!(
                    out,
                    "cask_box_pids{{id=\"{}\",backend=\"{}\"}} {}",
                    s.id, s.backend, s.pids_current
                );
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                out.len(),
                out
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        _ if path.starts_with("/api/v1/boxes/") => {
            let rest = &path["/api/v1/boxes/".len()..];
            let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            match (method.as_str(), segs.as_slice()) {
                ("GET", [id_str]) => match BoxId::new(*id_str).and_then(|id| rt.box_stats(&id)) {
                    Ok(st) => send_json(&mut stream, 200, &serde_json::to_string(&st)?).await?,
                    Err(e) => send_err(&mut stream, 404, &e.to_string()).await?,
                },
                ("DELETE", [id_str]) => match BoxId::new(*id_str) {
                    Ok(id) => match rt.destroy(&id).await {
                        Ok(()) => send_json(&mut stream, 200, "{\"destroyed\":true}").await?,
                        Err(e) => send_err(&mut stream, 404, &e.to_string()).await?,
                    },
                    Err(e) => send_err(&mut stream, 400, &e.to_string()).await?,
                },
                ("POST", [id_str, "exec"]) => {
                    match (
                        BoxId::new(*id_str),
                        serde_json::from_slice::<ExecRequest>(body),
                    ) {
                        (Ok(id), Ok(req)) => match rt.exec(&id, req).await {
                            Ok(res) => {
                                send_json(&mut stream, 200, &serde_json::to_string(&res)?).await?;
                            }
                            Err(e) => send_err(&mut stream, 500, &e.to_string()).await?,
                        },
                        _ => send_err(&mut stream, 400, "invalid id or ExecRequest JSON").await?,
                    }
                }
                ("POST", [id_str, "secrets"]) => {
                    match (
                        BoxId::new(*id_str),
                        serde_json::from_slice::<BTreeMap<String, String>>(body),
                    ) {
                        (Ok(id), Ok(map)) => match rt.inject_secrets(&id, map).await {
                            Ok(()) => send_json(&mut stream, 200, "{\"injected\":true}").await?,
                            Err(e) => send_err(&mut stream, 500, &e.to_string()).await?,
                        },
                        _ => send_err(&mut stream, 400, "invalid id or secrets JSON map").await?,
                    }
                }
                ("POST", [id_str, "branch"]) => {
                    let new_id = serde_json::from_slice::<serde_json::Value>(body)
                        .ok()
                        .and_then(|v| v["new_id"].as_str().map(str::to_owned))
                        .map_or_else(|| Ok(BoxId::generate()), BoxId::new);
                    match (BoxId::new(*id_str), new_id) {
                        (Ok(src), Ok(dst)) => match rt.branch(&src, dst).await {
                            Ok((st, cow)) => {
                                let payload = serde_json::json!({
                                    "status": st,
                                    "cow_method": format!("{:?}", cow.method),
                                    "cow_us": cow.duration_us,
                                });
                                send_json(&mut stream, 201, &payload.to_string()).await?;
                            }
                            Err(e) => send_err(&mut stream, 500, &e.to_string()).await?,
                        },
                        _ => send_err(&mut stream, 400, "invalid source or new_id").await?,
                    }
                }
                _ => send_err(&mut stream, 404, "route not found").await?,
            }
        }
        _ => send_err(&mut stream, 404, "not found").await?,
    }

    Ok(())
}

async fn send_json(stream: &mut TcpStream, code: u16, json: &str) -> Result<()> {
    let reason = match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn send_err(stream: &mut TcpStream, code: u16, msg: &str) -> Result<()> {
    let body = serde_json::json!({ "error": msg }).to_string();
    send_json(stream, code, &body).await
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cask Live Control Plane</title>
<style>
  :root{--bg:#0b0e14;--card:#131822;--b:#232b3a;--fg:#e6edf3;--mut:#8b949e;--acc:#3b82f6;--ok:#22c55e}
  *{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}
  h1{margin:0 0 4px;font-size:20px}p.sub{margin:0 0 20px;color:var(--mut);font-size:12px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:20px}
  .card{background:var(--card);border:1px solid var(--b);border-radius:10px;padding:14px}
  .k{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
  .v{font:700 20px/1.3 ui-monospace,monospace;margin-top:4px}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--b)}
  th{color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase}
  .mono{font-family:ui-monospace,monospace}
  .pill{display:inline-block;padding:2px 7px;border-radius:99px;font-size:11px;background:#1b2838;color:#93c5fd}
  .ok{color:var(--ok)}
</style></head><body>
<h1>Cask Runtime Control Plane</h1>
<p class="sub" id="host">Loading host capabilities...</p>
<div class="grid" id="kpis"></div>
<div class="card" style="margin-bottom:16px">
  <div class="k" style="margin-bottom:10px">Active Boxes (Live cgroups v2 Telemetry)</div>
  <table><thead><tr><th>Box ID</th><th>Profile</th><th>Backend</th><th>State</th><th>IP</th><th>Memory</th><th>CPU (ms)</th><th>PIDs</th></tr></thead>
  <tbody id="boxes"></tbody></table>
</div>
<div class="card">
  <div class="k" style="margin-bottom:10px">Cached &amp; Built OCI Images</div>
  <table><thead><tr><th>Reference</th><th>Digest</th><th>Layers</th><th>Rootfs</th></tr></thead>
  <tbody id="images"></tbody></table>
</div>
<script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function refresh(){
  const [doc,boxes,imgs,snaps]=await Promise.all([
    fetch('/api/v1/doctor').then(r=>r.json()),
    fetch('/api/v1/boxes').then(r=>r.json()),
    fetch('/api/v1/images').then(r=>r.json()),
    fetch('/api/v1/snapshots').then(r=>r.json())
  ]);
  document.getElementById('host').textContent=`${doc.os}/${doc.arch} · ${doc.cpu_cores} cores · ${doc.total_memory_mb} MiB RAM · CoW: ${doc.cow_strategy} · Landlock ABI v${doc.landlock_abi||'n/a'} · cgroups v2: ${doc.cgroup_v2_available}`;
  document.getElementById('kpis').innerHTML=[
    ['Boxes',boxes.length],['OCI Images',imgs.length],['Snapshots',snaps.length],['Backend',doc.recommended_backend]
  ].map(([k,v])=>`<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
  document.getElementById('boxes').innerHTML=boxes.length?boxes.map(b=>`<tr>
    <td class="mono">${esc(b.id)}</td><td><span class="pill">${esc(b.profile)}</span></td><td class="mono">${esc(b.backend)}</td>
    <td class="ok">${esc(b.state)}</td><td class="mono">${esc(b.ip_address||'-')}</td>
    <td class="mono">${(Number(b.memory_bytes||0)/1048576).toFixed(2)} MB</td>
    <td class="mono">${(Number(b.cpu_usage_us||0)/1000).toFixed(2)}</td><td class="mono">${esc(b.pids_current)}</td></tr>`).join('')
    :'<tr><td colspan="8" style="color:var(--mut)">No active Boxes</td></tr>';
  document.getElementById('images').innerHTML=imgs.length?imgs.map(i=>`<tr>
    <td class="mono">${esc(i.reference)}</td><td class="mono">${esc((i.digest||'').slice(0,19))}</td>
    <td class="mono">${esc(i.layer_count)}</td><td class="mono">${esc(i.rootfs_path)}</td></tr>`).join('')
    :'<tr><td colspan="4" style="color:var(--mut)">No cached images</td></tr>';
}
refresh();setInterval(refresh,2000);
</script></body></html>"#;
