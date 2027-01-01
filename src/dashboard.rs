//! Step 8: Lightweight localhost-only (`127.0.0.1`) Web Dashboard & live EventHub.
//! Zero external HTTP framework crates; uses a per-session random CSRF token (`X-Rubber-Token`)
//! on all state-changing POST endpoints so external browser tabs cannot invoke local actions.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::exclusions::ExclusionStore;
use crate::quarantine::{validate_quarantine_id, QuarantineVault};
use crate::ransomware::BackupVault;
use crate::scanner::{ScanConfig, ScanEngine};
use crate::util::{ct_eq, is_unc_or_device_path, now_epoch_secs, random_hex};
use crate::verdict::{json_escape, Severity};

const MAX_RECENT_EVENTS: usize = 250;
const MAX_CONCURRENT_CLIENTS: usize = 16;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 48 * 1024;

/// Rejects DNS rebinding: only `127.0.0.1` / `localhost` (bare or with `:<port>`) are accepted.
pub fn is_allowed_dashboard_host(host: &str, expected_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h == "localhost"
        || h == format!("127.0.0.1:{expected_port}")
        || h == format!("localhost:{expected_port}")
}

/// Rejects cross-origin browser requests on localhost endpoints.
pub fn is_allowed_origin(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    expected_port: u16,
) -> bool {
    if let Some(sfs) = sec_fetch_site {
        let s = sfs.trim().to_ascii_lowercase();
        if s == "cross-site" {
            return false;
        }
    }
    if let Some(orig) = origin {
        let o = orig.trim().to_ascii_lowercase();
        if o != format!("http://127.0.0.1:{expected_port}")
            && o != format!("http://localhost:{expected_port}")
        {
            return false;
        }
    }
    true
}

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
        let mut q = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_RECENT_EVENTS {
            q.pop_front();
        }
        q.push_back(ev);
    }

    pub fn recent_events(&self) -> Vec<DashboardEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .cloned()
            .collect()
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
    pub bound_port: u16,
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

    // 256-bit cryptographically random session CSRF token.
    let csrf_token = random_hex(32);

    let ctx = Arc::new(DashboardContext {
        engine,
        vault_dir,
        exclusions_path,
        backup_dir,
        shared_vault,
        shared_backup,
        hub,
        csrf_token: csrf_token.clone(),
        bound_port: addr.port(),
    });
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let active_clients = Arc::new(AtomicUsize::new(0));

    let thread = thread::Builder::new()
        .name("rubber-dashboard".to_string())
        .spawn(move || {
            let _ = crate::hardening::harden_current_thread_dacl();
            struct SlotGuard(Arc<AtomicUsize>);
            impl Drop for SlotGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if active_clients
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                (cur < MAX_CONCURRENT_CLIENTS).then_some(cur + 1)
                            })
                            .is_err()
                        {
                            write_http(
                                &mut stream,
                                "503 Service Unavailable",
                                "application/json",
                                r#"{"error":"too many concurrent requests"}"#,
                            );
                            continue;
                        }
                        let guard = SlotGuard(Arc::clone(&active_clients));
                        let ctx_c = Arc::clone(&ctx);
                        let _ = thread::Builder::new().spawn(move || {
                            let _slot = guard;
                            handle_client(stream, &ctx_c);
                        });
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

fn read_http_request(stream: &mut TcpStream) -> Result<Option<(String, String)>, &'static str> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Ok(None),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Ok(None),
        }
    };

    let (hdr_len, sep_len) = header_end;
    let headers_str = String::from_utf8_lossy(&buf[..hdr_len]).into_owned();
    let content_len = headers_str
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err("413 Payload Too Large");
    }

    let body_start = hdr_len + sep_len;
    let total_needed = body_start + content_len;
    while buf.len() < total_needed {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(total_needed - buf.len());
                buf.extend_from_slice(&tmp[..take]);
            }
            Err(_) => break,
        }
    }
    let body_end = total_needed.min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end])
        .trim()
        .to_string();
    Ok(Some((headers_str, body)))
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    buf.windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| (pos, 2))
}

fn handle_client(mut stream: TcpStream, ctx: &DashboardContext) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let (headers_str, body) = match read_http_request(&mut stream) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(status) => {
            write_http(&mut stream, status, "application/json", r#"{"error":"request rejected"}"#);
            return;
        }
    };
    let mut lines = headers_str.lines();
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
    let mut host_hdr: Option<String> = None;
    let mut origin_hdr: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut duplicate_security_hdr = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("x-rubber-token") {
                token_hdr = val.to_string();
            } else if key.eq_ignore_ascii_case("host") {
                if host_hdr.replace(val.to_string()).is_some() {
                    duplicate_security_hdr = true;
                }
            } else if key.eq_ignore_ascii_case("origin") {
                if origin_hdr.replace(val.to_string()).is_some() {
                    duplicate_security_hdr = true;
                }
            } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(val.to_string());
            }
        }
    }

    // Defeat DNS rebinding, duplicate-Host/Origin header smuggling, and cross-origin requests.
    if duplicate_security_hdr
        || !host_hdr
            .as_deref()
            .is_some_and(|h| is_allowed_dashboard_host(h, ctx.bound_port))
    {
        write_http(
            &mut stream,
            "403 Forbidden",
            "application/json",
            r#"{"error":"disallowed Host header (DNS rebinding blocked)"}"#,
        );
        return;
    }
    if !is_allowed_origin(origin_hdr.as_deref(), sec_fetch_site.as_deref(), ctx.bound_port) {
        write_http(
            &mut stream,
            "403 Forbidden",
            "application/json",
            r#"{"error":"cross-origin request blocked"}"#,
        );
        return;
    }

    // Enforce constant-time per-session CSRF token on all state-changing POST endpoints.
    if method == "POST" && !ct_eq(token_hdr.as_bytes(), ctx.csrf_token.as_bytes()) {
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
            let scan_path = PathBuf::from(&body);
            if body.is_empty() || is_unc_or_device_path(&scan_path) {
                return write_json_err(&mut stream, "400 Bad Request", "refused empty, UNC, or device path");
            }
            if !scan_path.exists() {
                return write_json_err(&mut stream, "400 Bad Request", "target path does not exist");
            }
            let mut cfg = ScanConfig::default();
            if ctx.exclusions_path.exists()
                && let Ok(snap) = ExclusionStore::open(&ctx.exclusions_path).and_then(|s| s.snapshot())
            {
                cfg.exclusions = snap;
            }
            let (verdicts, errors) = ctx.engine.scan_path(&scan_path, &cfg);
            let threats = verdicts.iter().filter(|v| v.severity == Severity::Malicious).count();
            ctx.hub.files_scanned.fetch_add(verdicts.len() as u64, Ordering::Relaxed);
            ctx.hub.threats_detected.fetch_add(threats as u64, Ordering::Relaxed);
            ctx.hub.push_event(
                "scan",
                if threats > 0 { "MALICIOUS" } else { "CLEAN" },
                format!("On-demand scan: {}", scan_path.display()),
                format!("{} files scanned, {threats} threats", verdicts.len()),
            );
            let list = verdicts.iter().take(100).map(crate::verdict::Verdict::to_json).collect::<Vec<_>>().join(",");
            let out = format!("{{\"verdicts\":[{list}],\"total\":{},\"threats\":{threats},\"errors\":{}}}", verdicts.len(), errors.len());
            write_http(&mut stream, "200 OK", "application/json", &out);
        }
        ("POST", "/api/quarantine/restore") => {
            let id = body.trim();
            if let Err(e) = validate_quarantine_id(id) {
                return write_json_err(&mut stream, "400 Bad Request", &e);
            }
            let excl = ExclusionStore::open(&ctx.exclusions_path).ok();
            match with_vault(ctx, |v| v.restore(id, None, false, excl.as_ref(), true)) {
                Ok((dest, _)) => {
                    ctx.hub.push_event("quarantine", "INFO", format!("Restored quarantine {id}"), dest.display().to_string());
                    let resp = format!("{{\"ok\":true,\"restored_to\":\"{}\"}}", json_escape(&dest.to_string_lossy()));
                    write_http(&mut stream, "200 OK", "application/json", &resp);
                }
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        ("POST", "/api/quarantine/delete") => {
            let id = body.trim();
            if let Err(e) = validate_quarantine_id(id) {
                return write_json_err(&mut stream, "400 Bad Request", &e);
            }
            match with_vault(ctx, |v| v.delete(id)) {
                Ok(true) => {
                    ctx.hub.push_event("quarantine", "INFO", format!("Deleted quarantine {id}"), "Removed permanently from vault".into());
                    write_http(&mut stream, "200 OK", "application/json", r#"{"ok":true}"#);
                }
                Ok(false) => write_json_err(&mut stream, "404 Not Found", "id not found"),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        _ => write_json_err(&mut stream, "404 Not Found", "not found"),
    }
}

fn with_vault<T>(ctx: &DashboardContext, f: impl FnOnce(&QuarantineVault) -> Result<T, String>) -> Result<T, String> {
    if let Some(ref qv) = ctx.shared_vault {
        f(qv)
    } else {
        QuarantineVault::open(&ctx.vault_dir).and_then(|v| f(&v))
    }
}

fn write_json_err(stream: &mut TcpStream, status: &str, msg: &str) {
    let body = format!("{{\"error\":\"{}\"}}", json_escape(msg));
    write_http(stream, status, "application/json", &body);
}

fn build_status_json(ctx: &DashboardContext) -> String {
    let q_count = with_vault(ctx, QuarantineVault::list).map(|l| l.len()).unwrap_or(0);
    let e_count = ctx.exclusions_path.exists()
        .then(|| ExclusionStore::open(&ctx.exclusions_path).and_then(|s| s.list()).ok())
        .flatten()
        .map(|l| l.hashes.len() + l.paths.len())
        .unwrap_or(0);
    let b_count = if let Some(ref bv) = ctx.shared_backup {
        bv.list().map(|l| l.len()).unwrap_or(0)
    } else if ctx.backup_dir.join("recovery.redb").exists() {
        BackupVault::open(&ctx.backup_dir).and_then(|b| b.list()).map(|l| l.len()).unwrap_or(0)
    } else {
        0
    };
    let events = ctx.hub.recent_events().iter().take(50).map(DashboardEvent::to_json).collect::<Vec<_>>().join(",");
    format!(
        "{{\"version\":\"1.4.0\",\"files_scanned\":{},\"threats_detected\":{},\"files_quarantined\":{},\"behavior_alerts\":{},\"ransomware_alerts\":{},\"files_restored\":{},\"quarantine_count\":{q_count},\"exclusions_count\":{e_count},\"backup_count\":{b_count},\"events\":[{events}]}}",
        ctx.hub.files_scanned.load(Ordering::Relaxed),
        ctx.hub.threats_detected.load(Ordering::Relaxed),
        ctx.hub.files_quarantined.load(Ordering::Relaxed),
        ctx.hub.behavior_alerts.load(Ordering::Relaxed),
        ctx.hub.ransomware_alerts.load(Ordering::Relaxed),
        ctx.hub.files_restored.load(Ordering::Relaxed),
    )
}

fn build_quarantine_json(ctx: &DashboardContext) -> String {
    let items = with_vault(ctx, QuarantineVault::list).unwrap_or_default();
    let rows = items
        .iter()
        .map(|r| format!(
            "{{\"id\":\"{}\",\"original_path\":\"{}\",\"sha256\":\"{}\",\"file_size\":{},\"quarantined_at\":{},\"score\":{},\"reason\":\"{}\"}}",
            json_escape(&r.id), json_escape(&r.original_path.to_string_lossy()), r.sha256_hex(),
            r.file_size, r.quarantined_at, r.score, json_escape(&r.reason),
        ))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"items\":[{rows}]}}")
}

fn build_exclusions_json(excl_path: &Path) -> String {
    let Ok(list) = excl_path.exists().then(|| ExclusionStore::open(excl_path).and_then(|s| s.list())).transpose().ok().flatten().ok_or(()) else {
        return "{\"hashes\":[],\"paths\":[]}".to_string();
    };
    let pair_json = |items: &[(String, String)]| {
        items.iter().map(|(v, n)| format!("{{\"value\":\"{}\",\"note\":\"{}\"}}", json_escape(v), json_escape(n))).collect::<Vec<_>>().join(",")
    };
    format!("{{\"hashes\":[{}],\"paths\":[{}]}}", pair_json(&list.hashes), pair_json(&list.paths))
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>RubberAV Dashboard</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230C1117'/%3E%3Cpath d='M32 8L53 18V33C53 45 44 53 32 58C20 53 11 45 11 33V18Z' fill='%23FDCF00'/%3E%3Cpath d='M21 32L29 40L56 13' fill='none' stroke='%230C1117' stroke-width='6.5' stroke-linecap='butt' stroke-linejoin='miter'/%3E%3C/svg%3E" />
<style>
  :root { --bg:#0c1117; --card:#141a24; --border:#232c3b; --fg:#f2f5fa; --muted:#8e9aae; --ok:#38c172; --warn:#fdcf00; --bad:#f45852; --accent:#fdcf00; }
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
  <h1 style="display:flex;align-items:center;gap:10px;">
    <svg width="28" height="28" viewBox="0 0 64 64" aria-hidden="true">
      <path d="M32 6L55 17V33C55 46 45 54 32 60C19 54 9 46 9 33V17Z" fill="#FDCF00"/>
      <path d="M20 32L29 41L58 12" fill="none" stroke="#0C1117" stroke-width="7" stroke-linecap="butt" stroke-linejoin="miter"/>
    </svg>
    <span>Rubber<span style="color:var(--accent);">AV</span></span>
    <span style="color:var(--muted);font-weight:400;font-size:13px;">v1.4.0 &middot; Built in Rust</span>
  </h1>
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
       <td><button class="sec" data-act="restore" data-id="${esc(it.id)}">Restore</button> <button class="danger" data-act="delete" data-id="${esc(it.id)}">Delete</button></td></tr>`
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

document.getElementById('quarBody').addEventListener('click', ev => {
  const btn = ev.target.closest('button[data-act]');
  if (!btn) return;
  if (btn.dataset.act === 'restore') restoreItem(btn.dataset.id);
  else if (btn.dataset.act === 'delete') deleteItem(btn.dataset.id);
});

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"##;
