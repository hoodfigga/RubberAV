//! Step 8: Lightweight localhost-only (`127.0.0.1`) Web Dashboard & live EventHub.
//! Zero external HTTP framework crates; uses a per-session random CSRF token (`X-Rubber-Token`)
//! on all state-changing POST endpoints so external browser tabs cannot invoke local actions.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{AeadCore, OsRng};
use chacha20poly1305::ChaCha20Poly1305;

use crate::exclusions::ExclusionStore;
use crate::quarantine::QuarantineVault;
use crate::ransomware::BackupVault;
use crate::scanner::{ScanConfig, ScanEngine};
use crate::signatures::hex_encode;
use crate::verdict::{json_escape, Severity};

const MAX_RECENT_EVENTS: usize = 250;

#[derive(Debug, Clone)]
pub struct DashboardEvent {
    pub timestamp: u64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
}

impl DashboardEvent {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"timestamp\":{},\"kind\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\"}}",
            self.timestamp,
            json_escape(&self.kind),
            json_escape(&self.severity),
            json_escape(&self.title),
            json_escape(&self.detail),
        )
    }
}

#[derive(Default)]
pub struct EventHub {
    pub files_scanned: AtomicU64,
    pub threats_detected: AtomicU64,
    pub files_quarantined: AtomicU64,
    pub behavior_alerts: AtomicU64,
    pub ransomware_alerts: AtomicU64,
    pub files_restored: AtomicU64,
    events: Mutex<VecDeque<DashboardEvent>>,
}

impl EventHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_event(&self, kind: &str, severity: &str, title: String, detail: String) {
        let ev = DashboardEvent {
            timestamp: now_epoch_secs(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            title,
            detail,
        };
        let mut q = self.events.lock().unwrap();
        if q.len() >= MAX_RECENT_EVENTS {
            q.pop_front();
        }
        q.push_back(ev);
    }

    pub fn recent_events(&self) -> Vec<DashboardEvent> {
        self.events.lock().unwrap().iter().rev().cloned().collect()
    }
}

pub struct DashboardContext {
    pub engine: Arc<ScanEngine>,
    pub vault_dir: PathBuf,
    pub exclusions_path: PathBuf,
    pub backup_dir: PathBuf,
    /// Shared already-open stores avoid Windows `redb` exclusive-lock conflicts while `protect` runs.
    pub shared_vault: Option<Arc<QuarantineVault>>,
    pub shared_backup: Option<Arc<BackupVault>>,
    pub hub: Arc<EventHub>,
    pub csrf_token: String,
}

pub struct DashboardHandle {
    addr: SocketAddr,
    csrf_token: String,
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DashboardHandle {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DashboardHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn start_dashboard(
    port: u16,
    engine: Arc<ScanEngine>,
    vault_dir: PathBuf,
    exclusions_path: PathBuf,
    backup_dir: PathBuf,
    hub: Arc<EventHub>,
) -> Result<DashboardHandle, String> {
    start_dashboard_with_stores(
        port,
        engine,
        vault_dir,
        exclusions_path,
        backup_dir,
        None,
        None,
        hub,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_dashboard_with_stores(
    port: u16,
    engine: Arc<ScanEngine>,
    vault_dir: PathBuf,
    exclusions_path: PathBuf,
    backup_dir: PathBuf,
    shared_vault: Option<Arc<QuarantineVault>>,
    shared_backup: Option<Arc<BackupVault>>,
    hub: Arc<EventHub>,
) -> Result<DashboardHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("Failed to bind 127.0.0.1:{port}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set non-blocking listener: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let csrf_token = hex_encode(nonce.as_slice());

    let ctx = Arc::new(DashboardContext {
        engine,
        vault_dir,
        exclusions_path,
        backup_dir,
        shared_vault,
        shared_backup,
        hub,
        csrf_token: csrf_token.clone(),
    });
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);

    let thread = thread::Builder::new()
        .name("rubber-dashboard".to_string())
        .spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let ctx_c = Arc::clone(&ctx);
                        let _ = thread::spawn(move || handle_client(stream, &ctx_c));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("Failed to spawn dashboard thread: {e}"))?;

    Ok(DashboardHandle {
        addr,
        csrf_token,
        stop_flag,
        thread: Some(thread),
    })
}

fn handle_client(mut stream: TcpStream, ctx: &DashboardContext) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req_buf = vec![0u8; 32 * 1024];
    let n = match stream.read(&mut req_buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };
    let req_str = String::from_utf8_lossy(&req_buf[..n]);
    let mut lines = req_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");

    let mut token_hdr = String::new();
    for line in &mut lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("x-rubber-token") {
                token_hdr = v.trim().to_string();
            }
        }
    }
    let body = req_str
        .split_once("\r\n\r\n")
        .or_else(|| req_str.split_once("\n\n"))
        .map(|(_, b)| b.trim())
        .unwrap_or("");

    // Enforce per-session CSRF token on all state-changing POST endpoints.
    if method == "POST" && token_hdr != ctx.csrf_token {
        write_http(
            &mut stream,
            "403 Forbidden",
            "application/json",
            r#"{"error":"invalid or missing X-Rubber-Token"}"#,
        );
        return;
    }

    match (method, path) {
        ("GET", "/") => {
            let html = DASHBOARD_HTML.replace("__CSRF_TOKEN__", &ctx.csrf_token);
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
        }
        ("GET", "/api/status") => {
            let body = build_status_json(ctx);
            write_http(&mut stream, "200 OK", "application/json", &body);
        }
        ("GET", "/api/quarantine") => {
            let body = build_quarantine_json(ctx);
            write_http(&mut stream, "200 OK", "application/json", &body);
        }
        ("GET", "/api/exclusions") => {
            let body = build_exclusions_json(&ctx.exclusions_path);
            write_http(&mut stream, "200 OK", "application/json", &body);
        }
        ("POST", "/api/scan") => {
            let scan_path = PathBuf::from(body);
            if body.is_empty() || !scan_path.exists() {
                write_http(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"target path does not exist"}"#,
                );
                return;
            }
            let mut cfg = ScanConfig::default();
            if ctx.exclusions_path.exists() {
                if let Ok(snap) = ExclusionStore::open(&ctx.exclusions_path).and_then(|s| s.snapshot())
                {
                    cfg.exclusions = snap;
                }
            }
            let (verdicts, errors) = ctx.engine.scan_path(&scan_path, &cfg);
            let threats = verdicts
                .iter()
                .filter(|v| v.severity == Severity::Malicious)
                .count();
            ctx.hub
                .files_scanned
                .fetch_add(verdicts.len() as u64, Ordering::Relaxed);
            ctx.hub
                .threats_detected
                .fetch_add(threats as u64, Ordering::Relaxed);
            ctx.hub.push_event(
                "scan",
                if threats > 0 { "MALICIOUS" } else { "CLEAN" },
                format!("On-demand scan: {}", scan_path.display()),
                format!("{} files scanned, {} threats", verdicts.len(), threats),
            );

            let mut out = String::from("{\"verdicts\":[");
            let mut first = true;
            for v in verdicts.iter().take(100) {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&v.to_json());
            }
            out.push_str(&format!(
                "],\"total\":{},\"threats\":{},\"errors\":{}}}",
                verdicts.len(),
                threats,
                errors.len()
            ));
            write_http(&mut stream, "200 OK", "application/json", &out);
        }
        ("POST", "/api/quarantine/restore") => {
            let id = body.trim();
            let excl = ExclusionStore::open(&ctx.exclusions_path).ok();
            let res = if let Some(ref qv) = ctx.shared_vault {
                qv.restore(id, None, false, excl.as_ref(), true)
            } else {
                QuarantineVault::open(&ctx.vault_dir)
                    .and_then(|v| v.restore(id, None, false, excl.as_ref(), true))
            };
            match res {
                Ok((dest, _)) => {
                    ctx.hub.push_event(
                        "quarantine",
                        "INFO",
                        format!("Restored quarantine {id}"),
                        dest.display().to_string(),
                    );
                    let resp = format!(
                        "{{\"ok\":true,\"restored_to\":\"{}\"}}",
                        json_escape(&dest.to_string_lossy())
                    );
                    write_http(&mut stream, "200 OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "400 Bad Request", "application/json", &resp);
                }
            }
        }
        ("POST", "/api/quarantine/delete") => {
            let id = body.trim();
            let res = if let Some(ref qv) = ctx.shared_vault {
                qv.delete(id)
            } else {
                QuarantineVault::open(&ctx.vault_dir).and_then(|v| v.delete(id))
            };
            match res {
                Ok(true) => {
                    ctx.hub.push_event(
                        "quarantine",
                        "INFO",
                        format!("Deleted quarantine {id}"),
                        "Removed permanently from vault".to_string(),
                    );
                    write_http(&mut stream, "200 OK", "application/json", r#"{"ok":true}"#);
                }
                Ok(false) => {
                    write_http(
                        &mut stream,
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"id not found"}"#,
                    );
                }
                Err(e) => {
                    let resp = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "400 Bad Request", "application/json", &resp);
                }
            }
        }
        _ => {
            write_http(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"error":"not found"}"#,
            );
        }
    }
}

fn build_status_json(ctx: &DashboardContext) -> String {
    let q_count = if let Some(ref qv) = ctx.shared_vault {
        qv.list().map(|l| l.len()).unwrap_or(0)
    } else {
        QuarantineVault::open(&ctx.vault_dir)
            .and_then(|v| v.list())
            .map(|l| l.len())
            .unwrap_or(0)
    };
    let e_count = if ctx.exclusions_path.exists() {
        ExclusionStore::open(&ctx.exclusions_path)
            .and_then(|s| s.list())
            .map(|l| l.hashes.len() + l.paths.len())
            .unwrap_or(0)
    } else {
        0
    };
    let b_count = if let Some(ref bv) = ctx.shared_backup {
        bv.list().map(|l| l.len()).unwrap_or(0)
    } else if ctx.backup_dir.join("recovery.redb").exists() {
        BackupVault::open(&ctx.backup_dir)
            .and_then(|b| b.list())
            .map(|l| l.len())
            .unwrap_or(0)
    } else {
        0
    };

    let mut out = format!(
        "{{\"version\":\"1.4.0\",\"files_scanned\":{},\"threats_detected\":{},\"files_quarantined\":{},\"behavior_alerts\":{},\"ransomware_alerts\":{},\"files_restored\":{},\"quarantine_count\":{},\"exclusions_count\":{},\"backup_count\":{},\"events\":[",
        ctx.hub.files_scanned.load(Ordering::Relaxed),
        ctx.hub.threats_detected.load(Ordering::Relaxed),
        ctx.hub.files_quarantined.load(Ordering::Relaxed),
        ctx.hub.behavior_alerts.load(Ordering::Relaxed),
        ctx.hub.ransomware_alerts.load(Ordering::Relaxed),
        ctx.hub.files_restored.load(Ordering::Relaxed),
        q_count,
        e_count,
        b_count,
    );
    for (i, ev) in ctx.hub.recent_events().iter().take(50).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&ev.to_json());
    }
    out.push_str("]}");
    out
}

fn build_quarantine_json(ctx: &DashboardContext) -> String {
    let items = if let Some(ref qv) = ctx.shared_vault {
        qv.list().unwrap_or_default()
    } else {
        QuarantineVault::open(&ctx.vault_dir)
            .and_then(|v| v.list())
            .unwrap_or_default()
    };
    let mut out = String::from("{\"items\":[");
    for (i, rec) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"original_path\":\"{}\",\"sha256\":\"{}\",\"file_size\":{},\"quarantined_at\":{},\"score\":{},\"reason\":\"{}\"}}",
            json_escape(&rec.id),
            json_escape(&rec.original_path.to_string_lossy()),
            rec.sha256_hex(),
            rec.file_size,
            rec.quarantined_at,
            rec.score,
            json_escape(&rec.reason),
        ));
    }
    out.push_str("]}");
    out
}

fn build_exclusions_json(excl_path: &Path) -> String {
    if !excl_path.exists() {
        return "{\"hashes\":[],\"paths\":[]}".to_string();
    }
    let Ok(list) = ExclusionStore::open(excl_path).and_then(|s| s.list()) else {
        return "{\"hashes\":[],\"paths\":[]}".to_string();
    };
    let mut out = String::from("{\"hashes\":[");
    for (i, (h, n)) in list.hashes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"value\":\"{}\",\"note\":\"{}\"}}",
            json_escape(h),
            json_escape(n)
        ));
    }
    out.push_str("],\"paths\":[");
    for (i, (p, n)) in list.paths.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"value\":\"{}\",\"note\":\"{}\"}}",
            json_escape(p),
            json_escape(n)
        ));
    }
    out.push_str("]}");
    out
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Rubber AV Dashboard</title>
<style>
  :root { --bg:#121418; --card:#181b21; --border:#2b303a; --fg:#e6edf3; --muted:#8b949e; --ok:#3fb950; --warn:#f5c400; --bad:#f85149; --accent:#f5c400; }
  * { box-sizing:border-box; font-family: system-ui,-apple-system,Segoe UI,sans-serif; }
  body { margin:0; background:var(--bg); color:var(--fg); padding:24px; max-width:1180px; margin-inline:auto; }
  header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; }
  h1 { margin:0; font-size:22px; letter-spacing:.3px; }
  .pill { background:#1f2f23; color:var(--ok); border:1px solid #2ea043; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .stat-val { font-size:26px; font-weight:700; margin-top:4px; }
  .stat-lbl { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.5px; }
  .row { display:flex; gap:10px; margin-bottom:12px; }
  input { flex:1; background:#0d1117; border:1px solid var(--border); color:var(--fg); padding:9px 12px; border-radius:8px; }
  button { background:var(--accent); color:#0d1117; border:0; padding:9px 16px; border-radius:8px; font-weight:600; cursor:pointer; }
  button.sec { background:#21262d; color:var(--fg); border:1px solid var(--border); padding:5px 10px; font-size:12px; }
  button.danger { background:#3d1a1a; color:var(--bad); border:1px solid var(--bad); padding:5px 10px; font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:8px; border-bottom:1px solid var(--border); word-break:break-all; }
  th { color:var(--muted); font-weight:600; }
  .sev-CLEAN { color:var(--ok); font-weight:600; }
  .sev-SUSPICIOUS { color:var(--warn); font-weight:600; }
  .sev-MALICIOUS { color:var(--bad); font-weight:700; }
  h2 { font-size:15px; margin:0 0 12px 0; color:#c9d1d9; }
  .stack { display:grid; gap:16px; }
  pre { background:#0d1117; border:1px solid var(--border); border-radius:8px; padding:10px; overflow:auto; max-height:240px; font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>Rubber Antivirus <span style="color:var(--muted);font-weight:400;font-size:14px;">v1.4.0 &middot; Localhost Console</span></h1>
  <span class="pill" id="liveBadge">SHIELD ONLINE</span>
</header>

<div class="grid">
  <div class="card"><div class="stat-lbl">Files Scanned</div><div class="stat-val" id="sScanned">0</div></div>
  <div class="card"><div class="stat-lbl">Threats Found</div><div class="stat-val" id="sThreats" style="color:var(--bad)">0</div></div>
  <div class="card"><div class="stat-lbl">Quarantined</div><div class="stat-val" id="sQuar">0</div></div>
  <div class="card"><div class="stat-lbl">Behavior Alerts</div><div class="stat-val" id="sBeh" style="color:var(--warn)">0</div></div>
  <div class="card"><div class="stat-lbl">Ransomware Rollbacks</div><div class="stat-val" id="sRestored" style="color:var(--ok)">0</div></div>
  <div class="card"><div class="stat-lbl">Backed-Up Docs</div><div class="stat-val" id="sBackups">0</div></div>
</div>

<div class="stack">
  <div class="card">
    <h2>On-Demand Path Scanner</h2>
    <div class="row">
      <input id="scanPath" placeholder="Enter local file or folder path (e.g. C:\Users\You\Downloads)" />
      <button onclick="runScan()">Scan Now</button>
    </div>
    <div id="scanOut"></div>
  </div>

  <div class="card">
    <h2>Encrypted Quarantine Vault</h2>
    <table><thead><tr><th>ID</th><th>Original Path</th><th>Score</th><th>Reason</th><th>Actions</th></tr></thead><tbody id="quarBody"></tbody></table>
  </div>

  <div class="card">
    <h2>Live Event Feed</h2>
    <table><thead><tr><th>Type</th><th>Severity</th><th>Title</th><th>Detail</th></tr></thead><tbody id="evBody"></tbody></table>
  </div>
</div>

<script>
const TOKEN = "__CSRF_TOKEN__";
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

async function refresh() {
  try {
    const st = await (await fetch('/api/status')).json();
    document.getElementById('sScanned').textContent = st.files_scanned;
    document.getElementById('sThreats').textContent = st.threats_detected;
    document.getElementById('sQuar').textContent = st.quarantine_count;
    document.getElementById('sBeh').textContent = st.behavior_alerts;
    document.getElementById('sRestored').textContent = st.files_restored;
    document.getElementById('sBackups').textContent = st.backup_count;
    const evRows = (st.events || []).map(e =>
      `<tr><td>${esc(e.kind)}</td><td class="sev-${esc(e.severity)}">${esc(e.severity)}</td><td>${esc(e.title)}</td><td>${esc(e.detail)}</td></tr>`
    ).join('') || '<tr><td colspan="4" style="color:var(--muted)">No events recorded yet.</td></tr>';
    document.getElementById('evBody').innerHTML = evRows;

    const q = await (await fetch('/api/quarantine')).json();
    const qRows = (q.items || []).map(it =>
      `<tr><td><code>${esc(it.id)}</code></td><td>${esc(it.original_path)}</td><td>${it.score}/100</td><td>${esc(it.reason)}</td>
       <td><button class="sec" onclick="restoreItem('${esc(it.id)}')">Restore</button> <button class="danger" onclick="deleteItem('${esc(it.id)}')">Delete</button></td></tr>`
    ).join('') || '<tr><td colspan="5" style="color:var(--muted)">Vault is empty.</td></tr>';
    document.getElementById('quarBody').innerHTML = qRows;
  } catch (e) {
    document.getElementById('liveBadge').textContent = 'DISCONNECTED';
  }
}

async function runScan() {
  const p = document.getElementById('scanPath').value.trim();
  if (!p) return;
  document.getElementById('scanOut').innerHTML = '<div style="color:var(--muted)">Scanning...</div>';
  const r = await fetch('/api/scan', { method:'POST', headers:{'X-Rubber-Token':TOKEN}, body:p });
  const j = await r.json();
  if (j.error) { document.getElementById('scanOut').innerHTML = `<div style="color:var(--bad)">${esc(j.error)}</div>`; return; }
  const flagged = (j.verdicts || []).filter(v => v.severity !== 'CLEAN');
  let html = `<div style="margin-bottom:8px;">Scanned <b>${j.total}</b> file(s) &middot; Threats: <b style="color:var(--bad)">${j.threats}</b></div>`;
  if (flagged.length) {
    html += '<pre>' + esc(JSON.stringify(flagged, null, 2)) + '</pre>';
  }
  document.getElementById('scanOut').innerHTML = html;
  refresh();
}

async function restoreItem(id) {
  await fetch('/api/quarantine/restore', { method:'POST', headers:{'X-Rubber-Token':TOKEN}, body:id });
  refresh();
}

async function deleteItem(id) {
  await fetch('/api/quarantine/delete', { method:'POST', headers:{'X-Rubber-Token':TOKEN}, body:id });
  refresh();
}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"#;
