//! Native Windows Desktop Application Dialog (`rubber app`) built with `eframe`/`egui` (OpenGL glow).
//! Single standalone binary, zero WebView2/Electron overhead, yellow-on-obsidian design matching
//! RubberAV's branding, native Win32 folder/file pickers, and live background worker threads.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, FontId,
    Frame, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, Vec2,
};

use crate::behavior::{
    evaluate_persistence_entry, evaluate_process, read_hkcu_run_values, snapshot_processes,
    BehaviorAlert, BehaviorConfig, BehaviorMonitor, BehaviorMonitorHandle, PersistenceEntry,
    HKCU_RUN_KEYS,
};
use crate::cache::ScanCache;
use crate::dashboard::EventHub;
use crate::etw::{
    audit_scheduled_tasks, default_tasks_dir, detect_sysmon_status, generate_sysmon_config_xml,
    query_lsass_run_as_ppl, start_etw_sensor, EtwSensorHandle, SysmonStatus,
};
use crate::exclusions::{parse_sha256_hex, ExclusionList, ExclusionStore};
use crate::hardening::{
    enable_process_self_protection, harden_all_process_threads, harden_current_thread_dacl,
    harden_directory_acl, verify_or_seal_binary_integrity, IntegrityStatus, SelfProtectionStatus,
};
use crate::memscan::{scan_process_memory, MemoryScanReport};
use crate::network::{
    evaluate_connection, evaluate_domain, snapshot_dns_cache, snapshot_tcp_connections,
    DomainAlert, NetworkAlert, TcpConnection,
};
use crate::quarantine::{QuarantineRecord, QuarantineVault, DEFAULT_RETENTION_SECS};
use crate::ransomware::{
    default_protected_user_dirs, BackupEntry, BackupVault, RansomwareConfig, RansomwareGuard,
    RansomwareGuardHandle,
};
use crate::rules::{
    load_rules_dir, test_rules_dir, update_open_threat_feeds, FeedUpdateReport, HashFeedDb,
    LoadedRulePack, RuleTestReport,
};
use crate::scanner::{ScanConfig, ScanEngine};
use crate::service::{
    query_service_status, service_status_path, ServiceRuntimeStatus, ServiceStateInfo,
};
use crate::util::{is_unc_or_device_path, random_u64};
#[cfg(windows)]
use crate::util::{to_wide_str, wide_cstr_to_string};
use crate::verdict::{Finding, Severity, Verdict};
use crate::watcher::{default_watch_paths, RealtimeShield, ShieldEvent, ShieldHandle, WatchConfig};
use crate::wfp::{WfpBlocker, WfpRuleRecord};

const ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
#[cfg(windows)]
const ICON_ICO_BYTES: &[u8] = include_bytes!("../assets/rubber.ico");

// RubberAV Modern Yellow-on-Obsidian design tokens (matched to assets/banner.png & icon.png).
const BG_CANVAS: Color32 = Color32::from_rgb(12, 17, 23);
const BG_SIDEBAR: Color32 = Color32::from_rgb(15, 20, 27);
const BG_CARD: Color32 = Color32::from_rgb(20, 26, 36);
const BG_CARD_ALT: Color32 = Color32::from_rgb(26, 34, 46);
const BG_HOVER: Color32 = Color32::from_rgb(32, 41, 56);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(35, 44, 59);
const BORDER_BRIGHT: Color32 = Color32::from_rgb(56, 69, 92);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 245, 250);
const TEXT_MUTED: Color32 = Color32::from_rgb(142, 154, 174);
const TEXT_DIM: Color32 = Color32::from_rgb(94, 106, 126);
const YELLOW: Color32 = Color32::from_rgb(253, 207, 0);
const YELLOW_SOFT: Color32 = Color32::from_rgb(45, 38, 12);
const YELLOW_BORDER: Color32 = Color32::from_rgb(146, 118, 14);
const GREEN: Color32 = Color32::from_rgb(56, 193, 114);
const GREEN_SOFT: Color32 = Color32::from_rgb(16, 42, 30);
const RED: Color32 = Color32::from_rgb(244, 88, 82);
const RED_SOFT: Color32 = Color32::from_rgb(50, 20, 24);
const SKY: Color32 = Color32::from_rgb(86, 168, 255);
const SKY_SOFT: Color32 = Color32::from_rgb(19, 34, 54);

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub cache_path: PathBuf,
    pub vault_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub exclusions_path: PathBuf,
    pub rules_dir: PathBuf,
    pub feed_db_path: PathBuf,
    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Scanner,
    Memory,
    Network,
    Ransomware,
    Quarantine,
    System,
}

struct ActiveShields {
    fs: ShieldHandle,
    beh: BehaviorMonitorHandle,
    etw: Option<EtwSensorHandle>,
    rw: Option<RansomwareGuardHandle>,
    etw_note: String,
}

impl ActiveShields {
    fn stop(self) {
        if let Some(e) = self.etw { e.stop(); }
        if let Some(r) = self.rw { let _ = r.stop(); }
        let _ = self.beh.stop();
        let _ = self.fs.stop();
    }
}

struct ScanRunResult {
    target: PathBuf,
    verdicts: Vec<Verdict>,
    errors: usize,
    elapsed_ms: f64,
    total_bytes: u64,
    cache_hits: usize,
    quarantined: usize,
}

struct PsAuditResult {
    total_procs: usize,
    proc_alerts: Vec<BehaviorAlert>,
    run_entries: usize,
    run_alerts: Vec<BehaviorAlert>,
    elapsed_ms: f64,
}

struct NetAuditResult {
    conns: Vec<TcpConnection>,
    tcp_alerts: Vec<NetworkAlert>,
    dns_count: usize,
    dns_alerts: Vec<DomainAlert>,
    elapsed_ms: f64,
}

struct DoctorSnapshot {
    acl_note: String,
    integrity: String,
    service_status: String,
    lsass_ppl: bool,
    sysmon: SysmonStatus,
    rules_summary: String,
    cache_summary: String,
    tasks_summary: String,
}

#[allow(clippy::enum_variant_names)]
enum WorkerMsg {
    ScanDone(ScanRunResult),
    MemScanDone(Result<(MemoryScanReport, f64), String>),
    PsAuditDone(Result<PsAuditResult, String>),
    NetAuditDone(Result<NetAuditResult, String>),
    RulesTestDone(Result<RuleTestReport, String>),
    FeedUpdateDone(Result<FeedUpdateReport, String>),
    DoctorDone(DoctorSnapshot),
    RollbackDone(Result<Vec<PathBuf>, String>),
}

/// Launches the standalone RubberAV native desktop application.
/// By default (`start_visible = false`), RubberAV launches silently into the Windows system tray
/// with process self-protection enabled; clicking the tray icon (or launching a second instance)
/// reveals the window, and clicking the window close (`X`) button minimizes back to the tray.
pub fn launch_desktop_app(
    paths: AppPaths,
    auto_arm: bool,
    start_visible: bool,
) -> Result<(), String> {
    if wake_existing_tray_instance() {
        return Ok(());
    }
    let _ = harden_directory_acl(&paths.data_dir);
    let self_prot = enable_process_self_protection();
    let icon = egui::IconData { rgba: ICON_64_RGBA.to_vec(), width: 64, height: 64 };
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RubberAV v1.4.0")
        .with_inner_size([1240.0, 790.0])
        .with_min_inner_size([960.0, 640.0])
        .with_visible(start_visible)
        .with_icon(Arc::new(icon));
    if !start_visible {
        // Park off-screen until opened from the tray so eframe's frame-0 show never flashes.
        viewport = viewport.with_position([-32000.0, -32000.0]);
    }
    let options = eframe::NativeOptions {
        viewport,
        centered: start_visible,
        ..Default::default()
    };
    eframe::run_native(
        "RubberAV",
        options,
        Box::new(move |cc| Ok(Box::new(RubberApp::new(cc, paths, auto_arm, start_visible, self_prot)))),
    )
    .map_err(|e| format!("Failed launching desktop UI: {e}"))
}

struct RubberApp {
    paths: AppPaths,
    tab: Tab,
    engine: Arc<ScanEngine>,
    loaded_pack: LoadedRulePack,
    hub: Arc<EventHub>,
    shared_vault: Option<Arc<QuarantineVault>>,
    shared_backup: Option<Arc<BackupVault>>,
    shields: Option<ActiveShields>,
    wfp: Option<WfpBlocker>,
    wfp_status: String,
    started_at: Instant,
    opt_auto_quarantine: bool,
    opt_ransom_freeze: bool,
    opt_ransom_rollback: bool,
    opt_wfp_enforce: bool,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    busy_scan: bool,
    busy_mem: bool,
    busy_ps: bool,
    busy_net: bool,
    busy_rules: bool,
    busy_feeds: bool,
    feed_hash_count: u64,
    scan_target: String,
    scan_use_cache: bool,
    scan_verify_sigs: bool,
    scan_archives: bool,
    scan_auto_quarantine: bool,
    scan_show_clean: bool,
    last_scan: Option<ScanRunResult>,
    mem_include_jit: bool,
    last_mem: Option<(MemoryScanReport, f64)>,
    last_ps: Option<PsAuditResult>,
    net_filter: String,
    net_show_clean: bool,
    wfp_ip_input: String,
    wfp_app_input: String,
    last_net: Option<NetAuditResult>,
    quarantine_items: Vec<QuarantineRecord>,
    backup_items: Vec<BackupEntry>,
    exclusions: ExclusionList,
    excl_path_input: String,
    excl_hash_input: String,
    last_rules_test: Option<RuleTestReport>,
    doctor: Option<DoctorSnapshot>,
    show_sysmon_xml: bool,
    toast: Option<(String, bool, Instant)>,
    self_prot: SelfProtectionStatus,
    tray: Option<TrayHost>,
    tray_rx: Receiver<TrayCmd>,
    armed_flag: Arc<AtomicBool>,
    quit_flag: Arc<AtomicBool>,
    pending_initial_hide_frames: u8,
    service_running: bool,
    service_status: Option<ServiceRuntimeStatus>,
    last_service_poll: Instant,
}

impl RubberApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        paths: AppPaths,
        auto_arm: bool,
        start_visible: bool,
        self_prot: SelfProtectionStatus,
    ) -> Self {
        configure_rubber_theme(&cc.egui_ctx);
        let feed_db = paths
            .feed_db_path
            .exists()
            .then(|| HashFeedDb::open(&paths.feed_db_path).ok().map(Arc::new))
            .flatten();
        let (feed_hash_count, feed_gen) = feed_db.as_ref().map(|f| f.count_and_generation()).unwrap_or((0, 0));
        let loaded_pack = load_rules_dir(&paths.rules_dir, None, feed_gen).unwrap_or_default();
        let engine = Arc::new(ScanEngine::with_rules(loaded_pack.clone(), feed_db));
        let shared_vault = QuarantineVault::open(&paths.vault_dir).ok().map(Arc::new);
        let shared_backup = paths
            .backup_dir
            .join("recovery.redb")
            .exists()
            .then(|| BackupVault::open(&paths.backup_dir).ok().map(Arc::new))
            .flatten();

        let service_running = matches!(query_service_status(), Ok(ServiceStateInfo::Running));
        let service_status = service_running
            .then(|| ServiceRuntimeStatus::read_from(&service_status_path()))
            .flatten();
        let (tx, rx) = mpsc::channel();
        let (tray_tx, tray_rx) = mpsc::channel();
        let armed_flag = Arc::new(AtomicBool::new(auto_arm || service_running));
        let quit_flag = Arc::new(AtomicBool::new(false));
        let tray = TrayHost::start(
            cc.egui_ctx.clone(),
            tray_tx,
            Arc::clone(&armed_flag),
            Arc::clone(&quit_flag),
        );
        let scan_target = default_watch_paths()
            .into_iter()
            .next()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| r"C:\Users".to_string());

        let mut app = Self {
            paths,
            tab: Tab::Overview,
            engine,
            loaded_pack,
            hub: Arc::new(EventHub::new()),
            shared_vault,
            shared_backup,
            shields: None,
            wfp: None,
            wfp_status: "Standby (dynamic Ring-0 session activates on demand when elevated)".into(),
            started_at: Instant::now(),
            opt_auto_quarantine: true,
            opt_ransom_freeze: true,
            opt_ransom_rollback: true,
            opt_wfp_enforce: false,
            tx,
            rx,
            busy_scan: false,
            busy_mem: false,
            busy_ps: false,
            busy_net: false,
            busy_rules: false,
            busy_feeds: false,
            feed_hash_count,
            scan_target,
            scan_use_cache: true,
            scan_verify_sigs: true,
            scan_archives: true,
            scan_auto_quarantine: false,
            scan_show_clean: false,
            last_scan: None,
            mem_include_jit: false,
            last_mem: None,
            last_ps: None,
            net_filter: String::new(),
            net_show_clean: false,
            wfp_ip_input: String::new(),
            wfp_app_input: String::new(),
            last_net: None,
            quarantine_items: Vec::new(),
            backup_items: Vec::new(),
            exclusions: ExclusionList { hashes: Vec::new(), paths: Vec::new() },
            excl_path_input: String::new(),
            excl_hash_input: String::new(),
            last_rules_test: None,
            doctor: None,
            show_sysmon_xml: false,
            toast: None,
            self_prot,
            tray,
            tray_rx,
            armed_flag,
            quit_flag,
            pending_initial_hide_frames: if start_visible { 0 } else { 3 },
            service_running,
            service_status,
            last_service_poll: Instant::now(),
        };
        app.refresh_local_stores();
        app.spawn_doctor_refresh();
        if let Ok(exe) = std::env::current_exe()
            && let Ok(IntegrityStatus::Tampered { expected, actual }) =
                verify_or_seal_binary_integrity(&exe, &app.paths.manifest_path)
        {
            app.hub.push_event(
                "integrity",
                "MALICIOUS",
                "Binary Integrity Mismatch".into(),
                format!("Expected {}.. got {}..", short_hex(&expected, 12), short_hex(&actual, 12)),
            );
            app.set_toast(
                "WARNING: RubberAV binary hash differs from sealed DPAPI manifest (rebuilt or tampered).",
                true,
            );
        }
        // When the LOCAL SYSTEM Windows Service is already protecting the host, avoid spawning
        // duplicate user-mode watchers/canaries on top of it; otherwise honor `--arm` directly.
        if auto_arm && !service_running {
            app.arm_protection();
        }
        let _ = harden_all_process_threads();
        app
    }

    fn is_protected(&self) -> bool {
        self.shields.is_some() || self.service_running
    }

    fn poll_service_status(&mut self) {
        if self.last_service_poll.elapsed() < Duration::from_secs(3) {
            return;
        }
        self.last_service_poll = Instant::now();
        let running = matches!(query_service_status(), Ok(ServiceStateInfo::Running));
        self.service_status = running
            .then(|| ServiceRuntimeStatus::read_from(&service_status_path()))
            .flatten();
        if running != self.service_running {
            self.service_running = running;
            self.armed_flag.store(self.is_protected(), Ordering::Relaxed);
            if let Some(ref tray) = self.tray {
                tray.refresh_tooltip();
            }
        }
    }

    fn is_busy(&self) -> bool {
        self.busy_scan
            || self.busy_mem
            || self.busy_ps
            || self.busy_net
            || self.busy_rules
            || self.busy_feeds
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error, Instant::now()));
    }

    fn with_exclusions<T>(&self, f: impl FnOnce(&ExclusionStore) -> Result<T, String>) -> Result<T, String> {
        ExclusionStore::open(&self.paths.exclusions_path).and_then(|s| f(&s))
    }

    fn refresh_local_stores(&mut self) {
        if let Some(ref qv) = self.shared_vault {
            self.quarantine_items = qv.list().unwrap_or_default();
        }
        if let Some(ref bv) = self.shared_backup {
            self.backup_items = bv.list().unwrap_or_default();
        }
        if self.paths.exclusions_path.exists()
            && let Ok(list) = self.with_exclusions(ExclusionStore::list)
        {
            self.exclusions = list;
        }
    }

    fn arm_protection(&mut self) {
        if self.shields.is_some() {
            return;
        }
        let _ = harden_directory_acl(&self.paths.data_dir);
        let mut scan_cfg = ScanConfig::default();
        if self.paths.exclusions_path.exists()
            && let Ok(snap) = self.with_exclusions(ExclusionStore::snapshot)
        {
            scan_cfg.exclusions = snap;
        }
        let cache = ScanCache::open(&self.paths.cache_path).ok().map(Arc::new);
        let watch_cfg = WatchConfig {
            paths: default_watch_paths(),
            recursive: true,
            debounce: Duration::from_millis(150),
            auto_quarantine: self.opt_auto_quarantine,
            ignore_prefixes: vec![self.paths.data_dir.clone()],
        };

        let hub_fs = Arc::clone(&self.hub);
        let fs_handle = match RealtimeShield::start(
            Arc::clone(&self.engine),
            scan_cfg,
            watch_cfg,
            cache,
            self.shared_vault.clone(),
            move |ev| {
                if let ShieldEvent::Scanned { verdict, quarantined_id } = ev {
                    hub_fs.files_scanned.fetch_add(1, Ordering::Relaxed);
                    if verdict.severity == Severity::Malicious && !verdict.excluded {
                        hub_fs.threats_detected.fetch_add(1, Ordering::Relaxed);
                    }
                    if quarantined_id.is_some() {
                        hub_fs.files_quarantined.fetch_add(1, Ordering::Relaxed);
                    }
                    if verdict.severity != Severity::Clean {
                        let detail = verdict.findings.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>().join(", ");
                        hub_fs.push_event("file", verdict.severity.as_str(), verdict.path.display().to_string(), detail);
                    }
                }
            },
        ) {
            Ok(h) => h,
            Err(e) => return self.set_toast(format!("Failed starting File Shield: {e}"), true),
        };

        let hub_beh = Arc::clone(&self.hub);
        let beh_handle = match BehaviorMonitor::start(BehaviorConfig::default(), move |a| {
            hub_beh.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            hub_beh.push_event(a.source, a.severity.as_str(), a.subject, a.detail_line);
        }) {
            Ok(h) => h,
            Err(e) => {
                let _ = fs_handle.stop();
                return self.set_toast(format!("Failed starting Behavior Monitor: {e}"), true);
            }
        };

        let hub_etw = Arc::clone(&self.hub);
        let (etw_handle, etw_note) = match start_etw_sensor(move |a| {
            hub_etw.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            hub_etw.push_event(a.source, a.severity.as_str(), a.subject, a.detail_line);
        }) {
            Ok(h) => (Some(h), "Elevated real-time ETW active".into()),
            Err(_) => (None, "Non-admin mode (standard process/registry monitor active)".into()),
        };

        self.shared_backup = None;
        let hub_rw = Arc::clone(&self.hub);
        let mut rw_cfg = RansomwareConfig::with_defaults(self.paths.backup_dir.clone());
        rw_cfg.protected_dirs = default_protected_user_dirs();
        rw_cfg.auto_rollback = self.opt_ransom_rollback;
        rw_cfg.freeze_offenders = self.opt_ransom_freeze;
        let rw_handle = match RansomwareGuard::start(rw_cfg, move |a| {
            hub_rw.ransomware_alerts.fetch_add(1, Ordering::Relaxed);
            hub_rw.files_restored.fetch_add(a.restored_files.len() as u64, Ordering::Relaxed);
            hub_rw.push_event("ransomware", "MALICIOUS", a.rule_id, format!("{} (restored {})", a.detail, a.restored_files.len()));
        }) {
            Ok((h, bv)) => {
                self.shared_backup = Some(bv);
                Some(h)
            }
            Err(e) => {
                self.hub.push_event("ransomware", "INFO", "Ransomware Guard warning".into(), e);
                None
            }
        };

        if self.opt_wfp_enforce && self.wfp.is_none() {
            match WfpBlocker::open_dynamic() {
                Ok(mut b) => {
                    let n = self.loaded_pack.ip_rules.iter().filter(|r| b.block_remote_ipv4(r.ip, &r.rule_id).is_ok()).count();
                    self.wfp_status = format!("ACTIVE (dynamic session, {n} IP rules enforced)");
                    self.wfp = Some(b);
                }
                Err(e) => self.wfp_status = e,
            }
        }

        self.shields = Some(ActiveShields { fs: fs_handle, beh: beh_handle, etw: etw_handle, rw: rw_handle, etw_note });
        let _ = harden_all_process_threads();
        self.armed_flag.store(true, Ordering::Relaxed);
        if let Some(ref tray) = self.tray {
            tray.refresh_tooltip();
        }
        self.hub.push_event("shield", "INFO", "Real-Time Protection Armed".into(), "File Shield, Behavioral Monitor, and Ransomware Guard are online".into());
        self.refresh_local_stores();
        self.set_toast("Real-Time Protection is now ACTIVE.", false);
    }

    fn disarm_protection(&mut self) {
        if let Some(s) = self.shields.take() {
            s.stop();
        }
        self.wfp = None;
        self.armed_flag.store(false, Ordering::Relaxed);
        if let Some(ref tray) = self.tray {
            tray.refresh_tooltip();
        }
        self.wfp_status = "Standby (dynamic Ring-0 session released)".into();
        self.hub.push_event("shield", "INFO", "Real-Time Protection Paused".into(), "All background watchers and canaries cleanly stopped".into());
        self.set_toast("Real-Time Protection stopped.", false);
    }

    fn request_clean_quit(&mut self, ctx: &egui::Context) {
        self.quit_flag.store(true, Ordering::SeqCst);
        if let Some(s) = self.shields.take() {
            s.stop();
        }
        self.wfp = None;
        if let Some(tray) = self.tray.take() {
            tray.stop();
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn drain_tray_commands(&mut self, ctx: &egui::Context) {
        while let Ok(cmd) = self.tray_rx.try_recv() {
            match cmd {
                TrayCmd::Show => {
                    self.pending_initial_hide_frames = 0;
                    show_main_window();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
            }
        }
    }

    fn spawn_scan(&mut self, target: PathBuf) {
        if self.busy_scan {
            return;
        }
        self.busy_scan = true;
        self.tab = Tab::Scanner;
        let (engine, hub, tx) = (Arc::clone(&self.engine), Arc::clone(&self.hub), self.tx.clone());
        let (cache_path, excl_path, vault) = (self.paths.cache_path.clone(), self.paths.exclusions_path.clone(), self.shared_vault.clone());
        let (use_cache, auto_q) = (self.scan_use_cache, self.scan_auto_quarantine);
        let mut cfg = ScanConfig { verify_signatures: self.scan_verify_sigs, scan_archives: self.scan_archives, ..Default::default() };

        spawn_hardened_worker(move || {
            let started = Instant::now();
            if excl_path.exists()
                && let Ok(snap) = ExclusionStore::open(&excl_path).and_then(|s| s.snapshot())
            {
                cfg.exclusions = snap;
            }
            let cache = use_cache.then(|| ScanCache::open(&cache_path).ok()).flatten();
            let (verdicts, errors) = engine.scan_path_cached(&target, &cfg, cache.as_ref());
            let total_bytes: u64 = verdicts.iter().map(|v| v.file_size).sum();
            let cache_hits = verdicts.iter().filter(|v| v.from_cache).count();
            let (mut quarantined, mut threats) = (0usize, 0usize);

            for v in &verdicts {
                if v.severity == Severity::Malicious && !v.excluded {
                    threats += 1;
                    if auto_q
                        && let Some(ref qv) = vault
                        && qv.quarantine_file(&v.path, v).is_ok()
                    {
                        quarantined += 1;
                    }
                }
            }
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            hub.files_scanned.fetch_add(verdicts.len() as u64, Ordering::Relaxed);
            hub.threats_detected.fetch_add(threats as u64, Ordering::Relaxed);
            hub.files_quarantined.fetch_add(quarantined as u64, Ordering::Relaxed);
            hub.push_event(
                "scan",
                if threats > 0 { "MALICIOUS" } else { "CLEAN" },
                format!("Scan: {}", target.display()),
                format!("{} files, {threats} threats ({elapsed_ms:.1} ms)", verdicts.len()),
            );
            let _ = tx.send(WorkerMsg::ScanDone(ScanRunResult {
                target, verdicts, errors: errors.len(), elapsed_ms, total_bytes, cache_hits, quarantined,
            }));
        });
    }

    fn spawn_memscan(&mut self) {
        if self.busy_mem { return; }
        self.busy_mem = true;
        let (engine, include_jit, tx, hub) = (Arc::clone(&self.engine), self.mem_include_jit, self.tx.clone(), Arc::clone(&self.hub));
        spawn_hardened_worker(move || {
            let started = Instant::now();
            let res = scan_process_memory(None, include_jit, &engine.signatures).map(|rep| {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                let sev = if rep.alerts.iter().any(|a| a.severity == Severity::Malicious) {
                    "MALICIOUS"
                } else if !rep.alerts.is_empty() {
                    "SUSPICIOUS"
                } else {
                    "CLEAN"
                };
                hub.push_event(
                    "memory",
                    sev,
                    format!("Memory Scan ({} procs)", rep.processes_scanned),
                    format!("{} exec regions, {} alert(s) in {ms:.1} ms", rep.regions_inspected, rep.alerts.len()),
                );
                (rep, ms)
            });
            let _ = tx.send(WorkerMsg::MemScanDone(res));
        });
    }

    fn spawn_ps_audit(&mut self) {
        if self.busy_ps { return; }
        self.busy_ps = true;
        let tx = self.tx.clone();
        spawn_hardened_worker(move || {
            let started = Instant::now();
            let res = snapshot_processes().map(|procs| {
                let total_procs = procs.len();
                let proc_alerts = procs.iter().filter_map(evaluate_process).collect();
                let (mut run_entries, mut run_alerts) = (0usize, Vec::new());
                for &sub in HKCU_RUN_KEYS {
                    for (name, val) in read_hkcu_run_values(sub) {
                        run_entries += 1;
                        let a = evaluate_persistence_entry(&PersistenceEntry {
                            key_path: format!("HKCU\\{sub}"),
                            value_name: name,
                            value_data: val,
                        });
                        if a.severity == Severity::Malicious {
                            run_alerts.push(a);
                        }
                    }
                }
                PsAuditResult { total_procs, proc_alerts, run_entries, run_alerts, elapsed_ms: started.elapsed().as_secs_f64() * 1000.0 }
            });
            let _ = tx.send(WorkerMsg::PsAuditDone(res));
        });
    }

    fn spawn_net_audit(&mut self) {
        if self.busy_net { return; }
        self.busy_net = true;
        let (tx, ip_rules, domain_rules) = (self.tx.clone(), self.loaded_pack.ip_rules.clone(), self.loaded_pack.domain_rules.clone());
        spawn_hardened_worker(move || {
            let started = Instant::now();
            let res = snapshot_tcp_connections().map(|conns| {
                let tcp_alerts = conns.iter().filter_map(|c| evaluate_connection(c, &ip_rules)).collect();
                let mut seen = std::collections::HashSet::new();
                let mut dns_alerts = Vec::new();
                for d in snapshot_dns_cache() {
                    if seen.insert(d.domain.to_ascii_lowercase())
                        && let Some(a) = evaluate_domain(&d.domain, &domain_rules)
                    {
                        dns_alerts.push(a);
                    }
                }
                NetAuditResult { conns, tcp_alerts, dns_count: seen.len(), dns_alerts, elapsed_ms: started.elapsed().as_secs_f64() * 1000.0 }
            });
            let _ = tx.send(WorkerMsg::NetAuditDone(res));
        });
    }

    fn spawn_rules_test(&mut self) {
        if self.busy_rules { return; }
        self.busy_rules = true;
        let (tx, rules_dir) = (self.tx.clone(), self.paths.rules_dir.clone());
        spawn_hardened_worker(move || { let _ = tx.send(WorkerMsg::RulesTestDone(test_rules_dir(&rules_dir, None))); });
    }

    fn spawn_feed_update(&mut self) {
        if self.busy_feeds { return; }
        self.busy_feeds = true;
        let (tx, rdir, fdb) = (self.tx.clone(), self.paths.rules_dir.clone(), self.paths.feed_db_path.clone());
        let key = std::env::var("ABUSECH_AUTH_KEY").ok();
        spawn_hardened_worker(move || {
            let _ = tx.send(WorkerMsg::FeedUpdateDone(update_open_threat_feeds(&rdir, &fdb, key.as_deref())));
        });
    }

    fn reload_engine_rules(&mut self) {
        let feed_db = self
            .paths
            .feed_db_path
            .exists()
            .then(|| HashFeedDb::open(&self.paths.feed_db_path).ok().map(Arc::new))
            .flatten();
        let (hc, feed_gen) = feed_db.as_ref().map(|f| f.count_and_generation()).unwrap_or((0, 0));
        self.feed_hash_count = hc;
        self.loaded_pack = load_rules_dir(&self.paths.rules_dir, None, feed_gen).unwrap_or_default();
        self.engine = Arc::new(ScanEngine::with_rules(self.loaded_pack.clone(), feed_db));
    }

    fn spawn_doctor_refresh(&mut self) {
        let (tx, paths, engine, pack_files) = (self.tx.clone(), self.paths.clone(), Arc::clone(&self.engine), self.loaded_pack.files_loaded.len());
        spawn_hardened_worker(move || {
            let integrity = std::env::current_exe()
                .ok()
                .and_then(|exe| verify_or_seal_binary_integrity(&exe, &paths.manifest_path).ok())
                .map(|st| match st {
                    IntegrityStatus::Initialized { sha256 } => format!("Initialized ({}..)", short_hex(&sha256, 12)),
                    IntegrityStatus::Verified { sha256 } => format!("Verified ({}..)", short_hex(&sha256, 12)),
                    IntegrityStatus::Tampered { actual, .. } => format!("Changed after rebuild ({}..)", short_hex(&actual, 12)),
                })
                .unwrap_or_else(|| "Unavailable".into());
            let tasks = audit_scheduled_tasks(&default_tasks_dir());
            let _ = tx.send(WorkerMsg::DoctorDone(DoctorSnapshot {
                acl_note: paths.data_dir.display().to_string(),
                integrity,
                service_status: query_service_status().map(|s| s.as_str().into()).unwrap_or_else(|e| format!("error ({e})")),
                lsass_ppl: query_lsass_run_as_ppl(),
                sysmon: detect_sysmon_status(),
                rules_summary: format!("{pack_files} rule file(s), {} patterns, ver=0x{:08x}", engine.signatures.pattern_count(), engine.signatures.effective_rules_version()),
                cache_summary: ScanCache::open(&paths.cache_path)
                    .and_then(|c| c.stats())
                    .map(|(v, c)| format!("{v} cached verdicts, {c} verified cert hashes"))
                    .unwrap_or_else(|_| "Active / in use".into()),
                tasks_summary: format!("{} parsed, {} high-risk", tasks.total_tasks_parsed, tasks.alerts.len()),
            }));
        });
    }

    fn drain_worker_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::ScanDone(res) => {
                    self.busy_scan = false;
                    let threats = res.verdicts.iter().filter(|v| v.severity == Severity::Malicious && !v.excluded).count();
                    let note = format!("Scan finished: {} files in {:.1} ms ({threats} threats, {} quarantined).", res.verdicts.len(), res.elapsed_ms, res.quarantined);
                    self.last_scan = Some(res);
                    self.refresh_local_stores();
                    self.set_toast(note, threats > 0);
                }
                WorkerMsg::MemScanDone(res) => {
                    self.busy_mem = false;
                    match res {
                        Ok((rep, ms)) => {
                            let alerts = rep.alerts.len();
                            self.set_toast(format!("Memory scan complete: {} processes, {} exec regions, {alerts} alert(s) in {ms:.1} ms.", rep.processes_scanned, rep.regions_inspected), alerts > 0);
                            self.last_mem = Some((rep, ms));
                        }
                        Err(e) => self.set_toast(format!("Memory scan failed: {e}"), true),
                    }
                }
                WorkerMsg::PsAuditDone(res) => {
                    self.busy_ps = false;
                    match res {
                        Ok(r) => {
                            self.set_toast(format!("Process audit: {} processes ({} alerts), {} Run keys ({} high-risk).", r.total_procs, r.proc_alerts.len(), r.run_entries, r.run_alerts.len()), !r.proc_alerts.is_empty() || !r.run_alerts.is_empty());
                            self.last_ps = Some(r);
                        }
                        Err(e) => self.set_toast(format!("Process audit failed: {e}"), true),
                    }
                }
                WorkerMsg::NetAuditDone(res) => {
                    self.busy_net = false;
                    match res {
                        Ok(r) => {
                            self.set_toast(format!("Network audit: {} TCP rows ({} alerts), {} DNS domains ({} alerts) in {:.1} ms.", r.conns.len(), r.tcp_alerts.len(), r.dns_count, r.dns_alerts.len(), r.elapsed_ms), !r.tcp_alerts.is_empty() || !r.dns_alerts.is_empty());
                            self.last_net = Some(r);
                        }
                        Err(e) => self.set_toast(format!("Network audit failed: {e}"), true),
                    }
                }
                WorkerMsg::RulesTestDone(res) => {
                    self.busy_rules = false;
                    match res {
                        Ok(rep) => {
                            self.set_toast(format!("Rule staging test {}: {} files, {} rules, {} clean FPs.", if rep.passed { "PASSED" } else { "FAILED" }, rep.files_checked, rep.total_rules, rep.clean_corpus_fps), !rep.passed);
                            self.last_rules_test = Some(rep);
                        }
                        Err(e) => self.set_toast(format!("Rule test error: {e}"), true),
                    }
                }
                WorkerMsg::FeedUpdateDone(res) => {
                    self.busy_feeds = false;
                    match res {
                        Ok(rep) => {
                            self.reload_engine_rules();
                            self.spawn_doctor_refresh();
                            self.hub.push_event(
                                "feeds",
                                "INFO",
                                "Threat Feeds Updated".into(),
                                format!("{} hashes, {} IPs, {} domains", rep.hashes_imported, rep.ip_rules_written, rep.domain_rules_written),
                            );
                            self.set_toast(
                                format!("Threat feeds updated: {} SHA-256 hashes, {} C2 IPs, {} malware domains.", rep.hashes_imported, rep.ip_rules_written, rep.domain_rules_written),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(format!("Feed update failed: {e}"), true),
                    }
                }
                WorkerMsg::DoctorDone(snap) => self.doctor = Some(snap),
                WorkerMsg::RollbackDone(res) => match res {
                    Ok(files) => {
                        self.hub.files_restored.fetch_add(files.len() as u64, Ordering::Relaxed);
                        self.set_toast(format!("Ransomware rollback restored {} document(s).", files.len()), false);
                    }
                    Err(e) => self.set_toast(format!("Rollback failed: {e}"), true),
                },
            }
        }
    }

    fn ensure_wfp(&mut self) -> Result<&mut WfpBlocker, String> {
        if self.wfp.is_none() {
            match WfpBlocker::open_dynamic() {
                Ok(b) => {
                    self.wfp_status = "ACTIVE (dynamic Ring-0 session; auto-clears on exit)".into();
                    self.wfp = Some(b);
                }
                Err(e) => {
                    self.wfp_status = e.clone();
                    return Err(e);
                }
            }
        }
        self.wfp.as_mut().ok_or_else(|| "WFP session unavailable".into())
    }
}

impl Drop for RubberApp {
    fn drop(&mut self) {
        if let Some(s) = self.shields.take() { s.stop(); }
        self.wfp = None;
        if let Some(t) = self.tray.take() { t.stop(); }
    }
}

impl eframe::App for RubberApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_worker_messages();
        self.drain_tray_commands(ctx);
        self.poll_service_status();

        // `eframe` forces windows visible after frame 0; hide back to tray when launched tray-first.
        if self.pending_initial_hide_frames > 0 {
            self.pending_initial_hide_frames -= 1;
            hide_main_window();
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            ctx.request_repaint();
        }

        // Red Close (`X`) button minimizes cleanly to the system tray instead of killing protection;
        // only explicit `Quit RubberAV` (System tab) or Windows shutdown sets `quit_flag`.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quit_flag.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            hide_main_window();
        }
        if self.shields.is_some() || self.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if self.service_running {
            ctx.request_repaint_after(Duration::from_secs(3));
        }

        egui::SidePanel::left("rubber_sidebar")
            .resizable(false)
            .exact_width(244.0)
            .frame(Frame::new().fill(BG_SIDEBAR).inner_margin(Margin::symmetric(14, 18)).stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)))
            .show(ctx, |ui| self.render_sidebar(ui));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::symmetric(28, 22)))
            .show(ctx, |ui| {
                self.render_top_bar(ui);
                ui.add_space(14.0);
                if let Some((msg, is_err, at)) = self.toast.clone() {
                    if at.elapsed() < Duration::from_secs(8) {
                        let (fill, fg) = if is_err { (RED_SOFT, RED) } else { (GREEN_SOFT, GREEN) };
                        Frame::new()
                            .fill(fill)
                            .stroke(Stroke::new(1.0_f32, fg))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(14, 10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                    ui.painter().circle_filled(dot_r.center(), 4.0, fg);
                                    ui.label(RichText::new(&msg).size(12.5).color(fg).strong());
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("Dismiss").clicked() { self.toast = None; }
                                    });
                                });
                            });
                        ui.add_space(12.0);
                    } else {
                        self.toast = None;
                    }
                }
                ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                    Tab::Overview => self.render_overview(ui),
                    Tab::Scanner => self.render_scanner(ui),
                    Tab::Memory => self.render_memory(ui),
                    Tab::Network => self.render_network(ui),
                    Tab::Ransomware => self.render_ransomware(ui),
                    Tab::Quarantine => self.render_quarantine(ui),
                    Tab::System => self.render_system(ui),
                });
            });
    }
}

impl RubberApp {
    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        let page_title = match self.tab {
            Tab::Overview => "Security Overview",
            Tab::Scanner => "Threat Scanner",
            Tab::Memory => "Memory & Process Inspector",
            Tab::Network => "Network, DNS & WFP",
            Tab::Ransomware => "Ransomware Guard",
            Tab::Quarantine => "Quarantine Vault",
            Tab::System => "Doctor, Rules & Feeds",
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(page_title).size(15.0).strong().color(TEXT_PRIMARY));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if busy_button(ui, self.busy_feeds, "Update Feeds", "Updating...", false, 108.0).clicked() {
                    self.spawn_feed_update();
                }
                if self.is_busy() {
                    ui.spinner();
                }
                let feed_lbl = if self.feed_hash_count > 0 {
                    format!("{}k IOC Hashes", self.feed_hash_count / 1000)
                } else {
                    "Micro-ML + Rules".into()
                };
                badge(ui, &feed_lbl, SKY, SKY_SOFT);
                let (st_lbl, st_fg, st_bg) = if self.service_running {
                    ("SYSTEM PROTECTED", GREEN, GREEN_SOFT)
                } else if self.shields.is_some() {
                    ("PROTECTED", GREEN, GREEN_SOFT)
                } else {
                    ("STANDBY", YELLOW, YELLOW_SOFT)
                };
                badge(ui, st_lbl, st_fg, st_bg);
            });
        });
        ui.add_space(6.0);
        let (sep, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
        ui.painter().rect_filled(sep, 0.0, BORDER_SUBTLE);
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let pulse = (self.started_at.elapsed().as_secs_f32() * 2.2).sin() * 0.5 + 0.5;
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
            draw_rubber_shield(ui.painter(), rect, self.is_protected(), pulse * 0.5, BG_SIDEBAR);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(RichText::new("Rubber").size(19.0).strong().color(TEXT_PRIMARY));
                    ui.label(RichText::new("AV").size(19.0).strong().color(YELLOW));
                });
                ui.label(RichText::new("Built in Rust  •  v1.4.0").size(11.0).color(TEXT_MUTED));
            });
        });
        ui.add_space(14.0);

        let armed = self.is_protected();
        let (pill_bg, pill_fg, pill_txt) = if self.service_running {
            (GREEN_SOFT, GREEN, "SYSTEM SERVICE LIVE")
        } else if armed {
            (GREEN_SOFT, GREEN, "SHIELD ARMED")
        } else {
            (YELLOW_SOFT, YELLOW, "SHIELD STANDBY")
        };
        Frame::new()
            .fill(pill_bg)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(pill_fg.r(), pill_fg.g(), pill_fg.b(), 140)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    if armed {
                        let glow_a = (45.0 + pulse * 55.0) as u8;
                        ui.painter().circle_filled(dot_r.center(), 6.5, Color32::from_rgba_unmultiplied(GREEN.r(), GREEN.g(), GREEN.b(), glow_a));
                    }
                    ui.painter().circle_filled(dot_r.center(), 4.0, pill_fg);
                    ui.add_space(4.0);
                    ui.label(RichText::new(pill_txt).size(11.5).strong().color(pill_fg).extra_letter_spacing(0.6));
                });
            });

        ui.add_space(18.0);
        ui.label(RichText::new("PROTECTION").size(10.0).strong().color(TEXT_DIM).extra_letter_spacing(1.2));
        ui.add_space(6.0);

        for (tab, label) in [
            (Tab::Overview, "Overview"),
            (Tab::Scanner, "Threat Scanner"),
            (Tab::Memory, "Memory & Processes"),
            (Tab::Network, "Network & WFP"),
            (Tab::Ransomware, "Ransomware Guard"),
            (Tab::Quarantine, "Quarantine Vault"),
            (Tab::System, "Doctor, Rules & Feeds"),
        ] {
            let selected = self.tab == tab;
            let row_w = ui.available_width();
            let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 36.0), Sense::click());
            let hovered = resp.hovered();
            if hovered {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            let bg = if selected {
                YELLOW_SOFT
            } else if hovered {
                BG_HOVER
            } else {
                Color32::TRANSPARENT
            };
            let stroke = if selected {
                Stroke::new(1.0_f32, YELLOW_BORDER)
            } else {
                Stroke::NONE
            };
            ui.painter().rect(row_rect, CornerRadius::same(8), bg, stroke, StrokeKind::Inside);
            if selected {
                let bar = Rect::from_min_size(Pos2::new(row_rect.left() + 3.0, row_rect.top() + 7.0), Vec2::new(3.0, row_rect.height() - 14.0));
                ui.painter().rect_filled(bar, CornerRadius::same(2), YELLOW);
            }
            let icon_color = if selected { YELLOW } else if hovered { TEXT_PRIMARY } else { TEXT_MUTED };
            let icon_rect = Rect::from_center_size(Pos2::new(row_rect.left() + 24.0, row_rect.center().y), Vec2::splat(16.0));
            draw_nav_icon(ui.painter(), icon_rect, tab, icon_color);
            let txt_color = if selected { YELLOW } else if hovered { TEXT_PRIMARY } else { Color32::from_rgb(206, 214, 228) };
            ui.painter().text(
                Pos2::new(row_rect.left() + 42.0, row_rect.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                FontId::new(13.0, FontFamily::Proportional),
                txt_color,
            );
            if tab == Tab::Quarantine && !self.quarantine_items.is_empty() {
                let cnt = self.quarantine_items.len().to_string();
                let b_rect = Rect::from_center_size(Pos2::new(row_rect.right() - 18.0, row_rect.center().y), Vec2::new(22.0, 17.0));
                ui.painter().rect_filled(b_rect, CornerRadius::same(6), RED_SOFT);
                ui.painter().text(b_rect.center(), egui::Align2::CENTER_CENTER, cnt, FontId::new(10.5, FontFamily::Proportional), RED);
            }
            if resp.clicked() {
                self.tab = tab;
                if matches!(tab, Tab::Quarantine | Tab::Ransomware | Tab::System) {
                    self.refresh_local_stores();
                }
            }
            ui.add_space(3.0);
        }

        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("{} hashes  |  {} IP  |  {} dom", self.feed_hash_count, self.loaded_pack.ip_rules.len(), self.loaded_pack.domain_rules.len()))
                            .size(10.5)
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(2.0);
                    ui.label(RichText::new("Pure-Rust Micro-ML  |  AGPL-3.0").size(10.0).color(TEXT_DIM));
                });
        });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let local_armed = self.shields.is_some();
        let armed = self.is_protected();
        let pulse = (self.started_at.elapsed().as_secs_f32() * 2.2).sin() * 0.5 + 0.5;
        let hero_accent = if armed { GREEN } else { YELLOW };

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(hero_accent.r(), hero_accent.g(), hero_accent.b(), 110)))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(18, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (shield_rect, _) = ui.allocate_exact_size(Vec2::splat(78.0), Sense::hover());
                    draw_rubber_shield(ui.painter(), shield_rect, armed, pulse, BG_CARD);
                    ui.add_space(16.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if self.service_running {
                                    "LOCAL SYSTEM Protection Active"
                                } else if local_armed {
                                    "Real-Time Protection Active"
                                } else {
                                    "Protection in Standby"
                                })
                                .size(21.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            if armed {
                                badge(ui, if self.service_running { "SYSTEM LIVE" } else { "LIVE" }, GREEN, GREEN_SOFT);
                            } else {
                                badge(ui, "READY", YELLOW, YELLOW_SOFT);
                            }
                        });
                        ui.add_space(3.0);
                        let sub = if self.service_running {
                            match &self.service_status {
                                Some(st) => format!(
                                    "RubberAV Service (LOCAL SYSTEM, pid={}) protecting {} watch dir(s) + {} ransom dir(s)  |  ETW: {}  |  WFP: {} IP rule(s)  |  1s SCM auto-respawn",
                                    st.pid, st.watched_dirs, st.ransom_dirs, if st.etw_active { "ACTIVE" } else { "standby" }, st.wfp_rules
                                ),
                                None => "RubberAV Service (LOCAL SYSTEM) active in background with elevated ETW, auto-quarantine, ransomware rollback, and 1s SCM auto-respawn.".into(),
                            }
                        } else {
                            self.shields.as_ref().map_or_else(
                                || "Arm Protection to activate real-time file monitoring, 12-provider TDH ETW, Micro-ML, and ransomware rollback.".to_string(),
                                |s| format!("File Shield + Behavioral/ML Monitor + Ransomware Guard online  |  {}", s.etw_note),
                            )
                        };
                        ui.label(RichText::new(sub).size(12.5).color(TEXT_MUTED));
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            if self.service_running && !local_armed {
                                badge(ui, "AUTO-QUARANTINE ON", GREEN, GREEN_SOFT);
                                badge(ui, "RANSOMWARE ROLLBACK ON", GREEN, GREEN_SOFT);
                                badge(ui, "12-PROVIDER ETW", SKY, SKY_SOFT);
                                badge(ui, "SCM AUTO-RESPAWN", YELLOW, YELLOW_SOFT);
                            } else {
                                let (txt, bg, fg) = if local_armed {
                                    ("Disarm Protection", BG_CARD_ALT, TEXT_PRIMARY)
                                } else {
                                    ("Arm Protection", YELLOW, BG_CANVAS)
                                };
                                if primary_button(ui, txt, bg, fg).clicked() {
                                    if local_armed { self.disarm_protection(); } else { self.arm_protection(); }
                                }
                                ui.add_space(12.0);
                                ui.add_enabled_ui(!local_armed, |ui| {
                                    toggle_pill(ui, &mut self.opt_auto_quarantine, "Auto-Quarantine");
                                    toggle_pill(ui, &mut self.opt_ransom_freeze, "Freeze Ransomware");
                                    toggle_pill(ui, &mut self.opt_ransom_rollback, "Auto-Rollback");
                                    toggle_pill(ui, &mut self.opt_wfp_enforce, "WFP Ring-0");
                                });
                            }
                        });
                    });
                });
            });

        ui.add_space(12.0);
        let svc = self.service_status.as_ref();
        let scanned_tot = self.hub.files_scanned.load(Ordering::Relaxed) + svc.map_or(0, |s| s.files_scanned);
        let threats_tot = self.hub.threats_detected.load(Ordering::Relaxed) + svc.map_or(0, |s| s.threats_detected);
        let quar_tot = self.quarantine_items.len() as u64 + svc.map_or(0, |s| s.files_quarantined);
        let beh_tot = self.hub.behavior_alerts.load(Ordering::Relaxed) + svc.map_or(0, |s| s.behavior_alerts);
        let rest_tot = self.hub.files_restored.load(Ordering::Relaxed) + svc.map_or(0, |s| s.files_restored);
        let metrics = [
            ("FILES SCANNED", scanned_tot.to_string(), TEXT_PRIMARY, SKY),
            ("THREATS CAUGHT", threats_tot.to_string(), RED, RED),
            ("QUARANTINED", quar_tot.to_string(), YELLOW, YELLOW),
            ("BEHAVIOR ALERTS", beh_tot.to_string(), YELLOW, YELLOW),
            ("ROLLBACKS", rest_tot.to_string(), GREEN, GREEN),
            ("BACKED-UP DOCS", self.backup_items.len().to_string(), SKY, SKY),
        ];
        ui.columns(6, |cols| {
            for (i, (lbl, val, color, accent)) in metrics.iter().enumerate() {
                metric_card(&mut cols[i], lbl, val, *color, *accent);
            }
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Quick Actions").size(14.0).strong().color(TEXT_PRIMARY));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new("One-click scans & diagnostics").size(11.5).color(TEXT_DIM));
                });
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, "Quick Scan Downloads", YELLOW, BG_CANVAS).clicked()
                    && let Some(dl) = default_watch_paths().into_iter().next()
                {
                    self.scan_target = dl.display().to_string();
                    self.spawn_scan(dl);
                }
                if secondary_button(ui, "Scan Process Memory").clicked() { self.tab = Tab::Memory; self.spawn_memscan(); }
                if secondary_button(ui, "Audit Network & DNS").clicked() { self.tab = Tab::Network; self.spawn_net_audit(); }
                if secondary_button(ui, "Update Threat Feeds").clicked() { self.spawn_feed_update(); }
                if secondary_button(ui, "Stage-Test Rules").clicked() { self.tab = Tab::System; self.spawn_rules_test(); }
                if secondary_button(ui, "Refresh Doctor").clicked() { self.tab = Tab::System; self.spawn_doctor_refresh(); }
            });
        });

        ui.add_space(12.0);
        let layers = [
            ("Real-Time File & Micro-ML Shield", "NTFS MotW, ADS, PE Neural ML, LOLBin Autoencoder, LNK/PDF/ZIP cloaking", if armed { ("ACTIVE", GREEN, GREEN_SOFT) } else { ("STANDBY", YELLOW, YELLOW_SOFT) }, Tab::Scanner),
            ("Memory, Process & TDH ETW", "QueryWorkingSetEx patched-DLL, hollowing, 12-provider typed ETW", if armed { ("ACTIVE", GREEN, GREEN_SOFT) } else { ("ON-DEMAND", SKY, SKY_SOFT) }, Tab::Memory),
            ("Network, Feeds & WFP Ring-0", "Feodo/URLhaus C2 intel, DNS/DGA cache, dynamic Ring-0 containment", if self.wfp.is_some() { ("RING-0 ON", GREEN, GREEN_SOFT) } else { ("AUDIT READY", SKY, SKY_SOFT) }, Tab::Network),
            ("Ransomware Recovery Vault", "Canary decoys, ~95 extensions, Restart Manager freeze & auto-rollback", if armed { ("PROTECTING", GREEN, GREEN_SOFT) } else { ("SNAPSHOTS OK", YELLOW, YELLOW_SOFT) }, Tab::Ransomware),
        ];
        ui.columns(2, |cols| {
            for (i, (title, desc, (st_txt, st_fg, st_bg), dest)) in layers.iter().enumerate() {
                let col = &mut cols[i % 2];
                let card_id = col.id().with(("layer_card", i));
                let was_hovered = col.ctx().data(|d| d.get_temp::<bool>(card_id).unwrap_or(false));
                let resp = Frame::new()
                    .fill(if was_hovered { BG_HOVER } else { BG_CARD })
                    .stroke(Stroke::new(1.0_f32, if was_hovered { BORDER_BRIGHT } else { BORDER_SUBTLE }))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(14, 11))
                    .show(col, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            draw_nav_icon(ui.painter(), ir, *dest, if was_hovered { YELLOW } else { TEXT_MUTED });
                            ui.add_space(4.0);
                            ui.label(RichText::new(*title).size(13.5).strong().color(TEXT_PRIMARY));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                badge(ui, st_txt, *st_fg, *st_bg);
                            });
                        });
                        ui.add_space(5.0);
                        ui.label(RichText::new(*desc).size(11.5).color(TEXT_MUTED));
                    })
                    .response
                    .interact(Sense::click());
                col.ctx().data_mut(|d| d.insert_temp(card_id, resp.hovered()));
                if resp.hovered() {
                    col.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                if resp.clicked() { self.tab = *dest; }
                col.add_space(8.0);
            }
        });

        ui.add_space(6.0);
        card_frame(ui, |ui| {
            let events = self.hub.recent_events();
            ui.horizontal(|ui| {
                ui.label(RichText::new("Live Security Activity").size(14.0).strong().color(TEXT_PRIMARY));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    badge(ui, &format!("{} event(s)", events.len()), TEXT_MUTED, BG_SIDEBAR);
                });
            });
            ui.add_space(10.0);
            if events.is_empty() {
                empty_state(ui, "No security events yet", "Run an on-demand scan or arm Real-Time Protection to monitor live activity.");
            } else {
                for ev in events.iter().take(25) {
                    let (fg, bg) = severity_colors(&ev.severity);
                    item_card(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            badge(ui, &ev.severity, fg, bg);
                            badge(ui, &ev.kind.to_ascii_uppercase(), TEXT_MUTED, BG_SIDEBAR);
                            ui.label(RichText::new(&ev.title).strong().color(TEXT_PRIMARY));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(&ev.detail).size(11.5).color(TEXT_MUTED));
                            });
                        });
                    });
                }
            }
        });
    }

    fn render_scanner(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "On-Demand Threat Scanner", "Multi-threaded SHA-256, SIMD patterns, Pure-Rust PE & LOLBin Micro-ML, LNK/OOXML/PDF/HTML, MotW & hidden NTFS ADS scanner.");

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_target)
                        .desired_width((ui.available_width() - 335.0).max(200.0))
                        .hint_text(r"Select or type a local file or folder path (e.g. C:\Users\You\Downloads)"),
                );
                if secondary_button(ui, "Browse Folder...").clicked()
                    && let Some(p) = pick_folder_dialog("Select folder to scan with RubberAV")
                {
                    self.scan_target = p.display().to_string();
                }
                if secondary_button(ui, "Browse File...").clicked()
                    && let Some(p) = pick_file_dialog("Select file to scan with RubberAV")
                {
                    self.scan_target = p.display().to_string();
                }
                if busy_button(ui, self.busy_scan, "Scan Now", "Scanning...", true, 92.0).clicked() {
                    let p = PathBuf::from(self.scan_target.trim());
                    if is_unc_or_device_path(&p) {
                        self.set_toast("Refused UNC or Win32 device path for security (prevents NTLMv2 relay).", true);
                    } else if p.exists() {
                        self.spawn_scan(p);
                    } else {
                        self.set_toast(format!("Path does not exist: {}", p.display()), true);
                    }
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Presets:").size(12.0).color(TEXT_MUTED));
                if let Ok(profile) = std::env::var("USERPROFILE") {
                    let base = PathBuf::from(profile);
                    for name in ["Downloads", "Desktop", "Documents"] {
                        let p = base.join(name);
                        if p.is_dir() && ui.small_button(name).clicked() {
                            self.scan_target = p.display().to_string();
                        }
                    }
                }
                if ui.small_button("Temp").clicked() {
                    self.scan_target = std::env::temp_dir().display().to_string();
                }
                ui.separator();
                ui.checkbox(&mut self.scan_use_cache, "NTFS Cache");
                ui.checkbox(&mut self.scan_verify_sigs, "Authenticode");
                ui.checkbox(&mut self.scan_archives, "Archives");
                ui.checkbox(&mut self.scan_auto_quarantine, "Auto-Quarantine");
                ui.checkbox(&mut self.scan_show_clean, "Show Clean");
            });

            if self.busy_scan {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Scanning files across worker threads...").color(YELLOW));
                });
            }
        });

        ui.add_space(12.0);
        let (mut quarantine_req, mut exclude_req) = (None, None);

        if let Some(ref res) = self.last_scan {
            let mb = res.total_bytes as f64 / (1024.0 * 1024.0);
            let mbs = if res.elapsed_ms > 0.0 { mb / (res.elapsed_ms / 1000.0) } else { 0.0 };
            let mal = res.verdicts.iter().filter(|v| v.severity == Severity::Malicious && !v.excluded).count();
            let susp = res.verdicts.iter().filter(|v| v.severity == Severity::Suspicious && !v.excluded).count();

            card_frame(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Results for {}", res.target.display())).strong().color(TEXT_PRIMARY));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} files ({mb:.2} MiB) in {:.1} ms ({mbs:.1} MiB/s)  |  Cache: {}  |  Malicious: {mal}  |  Suspicious: {susp}  |  Errors: {}",
                                res.verdicts.len(), res.elapsed_ms, res.cache_hits, res.errors
                            ))
                            .size(11.5).color(TEXT_MUTED),
                        );
                    });
                });
                ui.add_space(8.0);
                let shown: Vec<&Verdict> = res.verdicts.iter().filter(|v| self.scan_show_clean || v.severity != Severity::Clean).take(150).collect();
                if shown.is_empty() {
                    empty_state(ui, "Scan Complete — All Clear", "No malicious or suspicious files were detected in this scan.");
                } else {
                    for v in shown {
                        let (fg, bg) = severity_colors(v.severity.as_str());
                        item_card(ui, true, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, v.severity.as_str(), fg, bg);
                                badge(ui, &format!("{}/100", v.score), fg, BG_SIDEBAR);
                                badge(ui, v.file_kind.as_str(), TEXT_MUTED, BG_SIDEBAR);
                                badge(ui, &format!("trust:{}", v.trust.as_str()), TEXT_MUTED, BG_SIDEBAR);
                                mono_label(ui, &v.path.display().to_string(), 12.0, TEXT_PRIMARY);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if v.severity != Severity::Clean && v.path.is_file() {
                                        if ui.small_button("Quarantine").clicked() { quarantine_req = Some(v.clone()); }
                                        if !v.sha256.is_empty() && ui.small_button("Exclude Hash").clicked() {
                                            exclude_req = Some((v.sha256.clone(), v.path.display().to_string()));
                                        }
                                    }
                                });
                            });
                            render_findings_list(ui, &v.findings);
                        });
                    }
                }
            });
        }

        if let Some(verdict) = quarantine_req
            && let Some(ref qv) = self.shared_vault
        {
            match qv.quarantine_file(&verdict.path, &verdict) {
                Ok(rec) => {
                    self.hub.files_quarantined.fetch_add(1, Ordering::Relaxed);
                    self.refresh_local_stores();
                    self.set_toast(format!("Quarantined '{}' (id={}).", verdict.path.display(), rec.id), false);
                }
                Err(e) => self.set_toast(format!("Quarantine failed: {e}"), true),
            }
        }
        if let Some((sha, note)) = exclude_req
            && let Ok(digest) = parse_sha256_hex(&sha)
        {
            match self.with_exclusions(|s| s.add_hash(digest, &note)) {
                Ok(_) => {
                    self.refresh_local_stores();
                    self.set_toast(format!("Excluded SHA-256 {}..", short_hex(&sha, 16)), false);
                }
                Err(e) => self.set_toast(format!("Exclusion failed: {e}"), true),
            }
        }
    }

    fn render_memory(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "Memory & Process Inspector", "Non-admin QueryWorkingSetEx patched-DLL check (AMSI/ETW bypasses), hollowing/herpaderping/ghosting, unbacked RWX PE, thread-start, and process lineage audit.");

        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if busy_button(ui, self.busy_mem, "Scan Process Memory", "Scanning Memory...", true, 155.0).clicked() {
                    self.spawn_memscan();
                }
                ui.checkbox(&mut self.mem_include_jit, "Include JIT Browsers/Runtimes");
                ui.separator();
                if busy_button(ui, self.busy_ps, "Audit Processes & HKCU Run Keys", "Auditing Processes...", false, 200.0).clicked() {
                    self.spawn_ps_audit();
                }
                if self.busy_mem || self.busy_ps { ui.spinner(); }
            });
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.label(RichText::new("User-Mode Process Memory Scan").size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(6.0);
            if let Some((ref rep, ms)) = self.last_mem {
                ui.label(
                    RichText::new(format!("Scanned {} processes (skipped {})  |  Private exec regions: {}  |  Alerts: {}  |  {ms:.1} ms", rep.processes_scanned, rep.processes_skipped, rep.regions_inspected, rep.alerts.len()))
                        .size(12.0).color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                if rep.alerts.is_empty() {
                    ui.label(RichText::new("All scanned processes are clean (zero unbacked PE, hollowing, or patched OS DLLs).").color(GREEN));
                } else {
                    for a in &rep.alerts {
                        let (fg, bg) = severity_colors(a.severity.as_str());
                        item_card(ui, true, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, a.severity.as_str(), fg, bg);
                                badge(ui, &format!("{}/100", a.score), fg, BG_SIDEBAR);
                                ui.label(RichText::new(format!("{}  (pid={}, exec_regions={})", a.exe_name, a.pid, a.regions_scanned)).strong().color(TEXT_PRIMARY));
                            });
                            render_findings_list(ui, &a.findings);
                        });
                    }
                }
            } else {
                empty_state(ui, "Ready for Memory Inspection", "Click 'Scan Process Memory' to check running processes for hollowing, unbacked RWX PEs, and patched AMSI/ntdll DLLs.");
            }
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.label(RichText::new("Process Command-Line & HKCU Persistence Audit").size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(6.0);
            if let Some(ref ps) = self.last_ps {
                ui.label(
                    RichText::new(format!("Live processes: {} (Alerts: {})  |  HKCU Run keys: {} (High-risk: {})  |  {:.1} ms", ps.total_procs, ps.proc_alerts.len(), ps.run_entries, ps.run_alerts.len(), ps.elapsed_ms))
                        .size(12.0).color(TEXT_MUTED),
                );
                ui.add_space(6.0);
                if ps.proc_alerts.is_empty() && ps.run_alerts.is_empty() {
                    ui.label(RichText::new("No suspicious processes or high-risk autorun keys detected.").color(GREEN));
                } else {
                    for a in ps.proc_alerts.iter().chain(ps.run_alerts.iter()) {
                        let (fg, bg) = severity_colors(a.severity.as_str());
                        item_card(ui, false, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, a.severity.as_str(), fg, bg);
                                ui.label(RichText::new(&a.subject).strong().color(TEXT_PRIMARY));
                            });
                            if !a.detail_line.is_empty() {
                                mono_label(ui, &a.detail_line, 11.0, TEXT_MUTED);
                            }
                        });
                    }
                }
            } else {
                empty_state(ui, "No Process Audit Run Yet", "Click 'Audit Processes & HKCU Run Keys' to evaluate live command lines, LOLBin lineages, and autorun entries.");
            }
        });
    }

    fn render_network(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "Network, DNS & Dynamic WFP Containment", "Live IPv4 TCP process attribution, Windows DNS cache DGA detection, and crash-safe FWPM_SESSION_FLAG_DYNAMIC Ring-0 blocking.");

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Dynamic Ring-0 WFP Containment (fwpuclnt.dll)").size(14.5).strong().color(YELLOW));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(&self.wfp_status).size(11.5).color(TEXT_MUTED));
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.wfp_ip_input).desired_width(170.0).hint_text("Remote IPv4 (e.g. 198.51.100.250)"));
                if secondary_button(ui, "Block IP (Ring-0)").clicked() {
                    match self.wfp_ip_input.trim().parse::<Ipv4Addr>() {
                        Ok(ip) => match self.ensure_wfp().and_then(|b| b.block_remote_ipv4(ip, "UI dynamic block")) {
                            Ok(id) => { self.wfp_ip_input.clear(); self.set_toast(format!("WFP Ring-0 blocked {ip} (filter id={id})."), false); }
                            Err(e) => self.set_toast(e, true),
                        },
                        Err(_) => self.set_toast("Enter a valid IPv4 address.", true),
                    }
                }
                ui.separator();
                ui.add(egui::TextEdit::singleline(&mut self.wfp_app_input).desired_width(240.0).hint_text("Executable path to network-isolate"));
                if secondary_button(ui, "Browse...").clicked()
                    && let Some(p) = pick_file_dialog("Select executable to isolate via WFP")
                {
                    self.wfp_app_input = p.display().to_string();
                }
                if secondary_button(ui, "Isolate App").clicked() {
                    let p = PathBuf::from(self.wfp_app_input.trim());
                    match self.ensure_wfp().and_then(|b| b.isolate_app(&p, "UI dynamic isolation")) {
                        Ok(id) => { self.wfp_app_input.clear(); self.set_toast(format!("WFP Ring-0 isolated '{}' (id={id}).", p.display()), false); }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            });

            let active_rules: Vec<WfpRuleRecord> = self.wfp.as_ref().map(|b| b.active_rules()).unwrap_or_default();
            if !active_rules.is_empty() {
                ui.add_space(8.0);
                let mut unblock_id = None;
                for r in active_rules {
                    ui.horizontal(|ui| {
                        badge(ui, &r.kind.to_ascii_uppercase(), RED, RED_SOFT);
                        mono_label(ui, &format!("{}  (id={})", r.target, r.filter_id), 12.0, TEXT_PRIMARY);
                        if ui.small_button("Release").clicked() { unblock_id = Some(r.filter_id); }
                    });
                }
                if let Some(id) = unblock_id
                    && let Some(ref mut b) = self.wfp
                {
                    let _ = b.unblock(id);
                    self.set_toast(format!("Released WFP filter id={id}."), false);
                }
            }
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if busy_button(ui, self.busy_net, "Audit TCP & DNS Cache", "Auditing...", true, 165.0).clicked() {
                    self.spawn_net_audit();
                }
                ui.add(egui::TextEdit::singleline(&mut self.net_filter).desired_width(220.0).hint_text("Filter by process or IP..."));
                ui.checkbox(&mut self.net_show_clean, "Show Clean TCP Rows");
                if self.busy_net { ui.spinner(); }
            });

            ui.add_space(8.0);
            let mut isolate_req: Option<PathBuf> = None;
            if let Some(ref net) = self.last_net {
                ui.label(
                    RichText::new(format!("Active IPv4 TCP rows: {} (Alerts: {})  |  Cached DNS domains: {} (Alerts: {})  |  {:.1} ms", net.conns.len(), net.tcp_alerts.len(), net.dns_count, net.dns_alerts.len(), net.elapsed_ms))
                        .size(12.0).color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                for a in &net.tcp_alerts {
                    let (fg, bg) = severity_colors(a.severity.as_str());
                    item_card(ui, false, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, a.severity.as_str(), fg, bg);
                            ui.label(RichText::new(format!("{} (pid={}) -> {}:{} ({})", a.connection.exe_name, a.connection.pid, a.connection.remote_ip, a.connection.remote_port, a.connection.state)).strong());
                            if let Some(ref img) = a.connection.image_path
                                && ui.small_button("WFP Isolate").clicked()
                            {
                                isolate_req = Some(PathBuf::from(img));
                            }
                        });
                    });
                }
                for d in &net.dns_alerts {
                    let (fg, bg) = severity_colors(d.severity.as_str());
                    item_card(ui, false, |ui| {
                        ui.horizontal(|ui| {
                            badge(ui, "DNS", fg, bg);
                            ui.label(RichText::new(&d.domain).strong());
                        });
                    });
                }

                if self.net_show_clean {
                    let q = self.net_filter.to_ascii_lowercase();
                    for c in net.conns.iter().filter(|c| !c.remote_ip.is_unspecified() && (q.is_empty() || c.exe_name.to_ascii_lowercase().contains(&q) || c.remote_ip.to_string().contains(&q))).take(100) {
                        mono_label(ui, &format!("{:<22} pid={:<6} {}:{} -> {}:{}  [{}]", c.exe_name, c.pid, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.state), 11.5, TEXT_MUTED);
                    }
                } else if net.tcp_alerts.is_empty() && net.dns_alerts.is_empty() {
                    ui.label(RichText::new("Zero suspicious TCP connections or DGA domains found. Toggle 'Show Clean TCP Rows' to inspect all sockets.").color(GREEN));
                }
            } else {
                empty_state(ui, "Network & DNS Standby", "Click 'Audit TCP & DNS Cache' to inspect live sockets, C2/URLhaus feed matches, and DGA domains.");
            }

            if let Some(exe) = isolate_req {
                match self.ensure_wfp().and_then(|b| b.isolate_app(&exe, "UI socket isolation")) {
                    Ok(id) => self.set_toast(format!("WFP isolated '{}' (id={id}).", exe.display()), false),
                    Err(e) => self.set_toast(e, true),
                }
            }
        });
    }

    fn render_ransomware(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "Ransomware Guard & Document Recovery", "Hidden canary tripwires, ~95 monitored user extensions, compressed redb snapshots, Restart Manager + Kernel-File ETW freeze, and automatic rollback.");

        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let dirs = default_protected_user_dirs();
                ui.label(RichText::new(format!("Protected Folders ({}):", dirs.len())).strong().color(TEXT_PRIMARY));
                for d in &dirs { badge(ui, &d.display().to_string(), YELLOW, YELLOW_SOFT); }
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, "Rollback Damaged / Deleted Files", YELLOW, BG_CANVAS).clicked() {
                    let tx = self.tx.clone();
                    if let Some(bv) = self.shared_backup.clone() {
                        thread::spawn(move || { let _ = tx.send(WorkerMsg::RollbackDone(bv.rollback_all(None))); });
                    } else if self.paths.backup_dir.join("recovery.redb").exists() {
                        let bdir = self.paths.backup_dir.clone();
                        thread::spawn(move || { let _ = tx.send(WorkerMsg::RollbackDone(BackupVault::open(&bdir).and_then(|b| b.rollback_all(None)))); });
                    } else {
                        self.set_toast("No recovery snapshots exist yet. Arm Protection first.", true);
                    }
                }
                if secondary_button(ui, "Refresh Snapshot List").clicked() { self.refresh_local_stores(); }
            });
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.label(RichText::new(format!("Backed-Up User Documents ({})", self.backup_items.len())).size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(8.0);
            if self.backup_items.is_empty() {
                empty_state(ui, "No Document Snapshots Yet", "Arm Real-Time Protection on Overview to create compressed recovery baselines across ~95 user file types.");
            } else {
                for b in self.backup_items.iter().take(100) {
                    ui.horizontal(|ui| {
                        mono_label(ui, &b.original_path.display().to_string(), 11.5, TEXT_PRIMARY);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{:.1} KiB  |  entropy {:.2}", b.file_size as f64 / 1024.0, b.baseline_entropy)).size(11.5).color(TEXT_MUTED));
                        });
                    });
                }
                if self.backup_items.len() > 100 {
                    ui.label(RichText::new(format!("... and {} more backed-up files.", self.backup_items.len() - 100)).color(TEXT_MUTED));
                }
            }
        });
    }

    fn render_quarantine(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "Encrypted Quarantine Vault", "Isolated threats encrypted at rest with ChaCha20-Poly1305 AEAD and a DPAPI-sealed master key.");

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                if secondary_button(ui, "Refresh Vault").clicked() { self.refresh_local_stores(); }
                if secondary_button(ui, "Purge Older Than 30 Days").clicked()
                    && let Some(ref qv) = self.shared_vault
                {
                    match qv.purge_expired(DEFAULT_RETENTION_SECS) {
                        Ok(n) => { self.refresh_local_stores(); self.set_toast(format!("Purged {n} expired quarantine item(s)."), false); }
                        Err(e) => self.set_toast(format!("Purge failed: {e}"), true),
                    }
                }
            });
            ui.add_space(10.0);

            if self.quarantine_items.is_empty() {
                empty_state(ui, "Quarantine Vault is Empty", "Isolated threats encrypted with ChaCha20-Poly1305 AEAD appear here with restore and delete controls.");
            } else {
                let (mut restore_id, mut delete_id) = (None, None);
                for rec in &self.quarantine_items {
                    item_card(ui, true, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &format!("{}/100", rec.score), RED, RED_SOFT);
                            mono_label(ui, &rec.original_path.display().to_string(), 12.0, TEXT_PRIMARY);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Delete").clicked() { delete_id = Some(rec.id.clone()); }
                                if ui.small_button("Restore + Exclude").clicked() { restore_id = Some(rec.id.clone()); }
                            });
                        });
                        ui.label(RichText::new(format!("ID: {}  |  Reason: {}  |  SHA-256: {}..", rec.id, rec.reason, short_hex(&rec.sha256_hex(), 20))).size(11.0).color(TEXT_MUTED));
                    });
                }

                if let Some(id) = restore_id
                    && let Some(ref qv) = self.shared_vault
                {
                    let excl = ExclusionStore::open(&self.paths.exclusions_path).ok();
                    match qv.restore(&id, None, false, excl.as_ref(), true) {
                        Ok((dest, _)) => { self.refresh_local_stores(); self.set_toast(format!("Restored to '{}' and added SHA-256 exclusion.", dest.display()), false); }
                        Err(e) => self.set_toast(format!("Restore failed: {e}"), true),
                    }
                }
                if let Some(id) = delete_id
                    && let Some(ref qv) = self.shared_vault
                {
                    match qv.delete(&id) {
                        Ok(_) => { self.refresh_local_stores(); self.set_toast(format!("Permanently deleted quarantine {id}."), false); }
                        Err(e) => self.set_toast(format!("Delete failed: {e}"), true),
                    }
                }
            }
        });
    }

    fn render_system(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "System Doctor, Rules Staging & Sysmon Co-Pilot", "Security posture checks, NTFS ACL hardening, pre-activation rule testing, exclusions, and Sysmon Event 27 PE-block XML.");

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Health & Hardening Posture").size(14.5).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, "Harden NTFS ACL").clicked() {
                        match harden_directory_acl(&self.paths.data_dir) {
                            Ok(sddl) => self.set_toast(format!("Applied strict NTFS DACL: {sddl}"), false),
                            Err(e) => self.set_toast(format!("ACL hardening failed: {e}"), true),
                        }
                    }
                    if secondary_button(ui, "Refresh Doctor").clicked() { self.spawn_doctor_refresh(); }
                });
            });
            ui.add_space(8.0);
            if let Some(ref doc) = self.doctor {
                egui::Grid::new("doctor_posture_grid")
                    .num_columns(2)
                    .spacing([24.0, 8.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for (k, v, col) in [
                            ("Data Directory", doc.acl_note.as_str(), TEXT_PRIMARY),
                            ("Self-Protection", self.self_prot.note.as_str(), if self.self_prot.process_dacl_hardened { GREEN } else { YELLOW }),
                            ("Binary Integrity", doc.integrity.as_str(), SKY),
                            ("Windows Service", doc.service_status.as_str(), TEXT_PRIMARY),
                            ("LSASS PPL (RunAsPPL)", if doc.lsass_ppl { "ENABLED (RunAsPPL=1)" } else { "Disabled (enable RunAsPPL=1 recommended)" }, if doc.lsass_ppl { GREEN } else { YELLOW }),
                            ("Sysmon Co-Pilot", doc.sysmon.as_str(), if doc.sysmon == SysmonStatus::Running { GREEN } else { YELLOW }),
                            ("Active Rules", doc.rules_summary.as_str(), TEXT_PRIMARY),
                            ("Verdict Cache", doc.cache_summary.as_str(), TEXT_MUTED),
                            ("Scheduled Tasks", doc.tasks_summary.as_str(), TEXT_MUTED),
                        ] {
                            ui.label(RichText::new(k).size(12.5).strong().color(TEXT_MUTED));
                            ui.label(RichText::new(v).size(12.5).color(col));
                            ui.end_row();
                        }
                    });
            } else {
                ui.spinner();
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, if self.show_sysmon_xml { "Hide Sysmon Event 27 XML" } else { "Show Sysmon Event 27 PE-Block XML" }).clicked() {
                    self.show_sysmon_xml = !self.show_sysmon_xml;
                }
                if secondary_button(ui, "Copy Sysmon XML").clicked() {
                    ui.ctx().copy_text(generate_sysmon_config_xml().to_string());
                    self.set_toast("Copied Sysmon Event 27 XML config to clipboard.", false);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, "Quit RubberAV").clicked() {
                        self.request_clean_quit(ui.ctx());
                    }
                });
            });
            if self.show_sysmon_xml {
                ui.add_space(6.0);
                let mut xml = generate_sysmon_config_xml().to_string();
                egui::ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut xml).font(FontId::new(11.0, FontFamily::Monospace)).desired_width(f32::INFINITY).interactive(false));
                });
            }
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Live Threat-Intel Feeds & Rule Staging").size(14.5).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if busy_button(ui, self.busy_rules, "Run `rules test`", "Testing...", false, 120.0).clicked() {
                        self.spawn_rules_test();
                    }
                    if busy_button(ui, self.busy_feeds, "Update Open Threat Feeds", "Updating...", true, 175.0).clicked() {
                        self.spawn_feed_update();
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Loaded: {} SHA-256 feed hashes  |  {} C2 IPs  |  {} malware domains  |  Pure-Rust LOLBin & PE Micro-ML active",
                    self.feed_hash_count, self.loaded_pack.ip_rules.len(), self.loaded_pack.domain_rules.len()
                ))
                .size(11.5)
                .color(TEXT_MUTED),
            );
            if let Some(ref rep) = self.last_rules_test {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if rep.passed { badge(ui, "PASS", GREEN, GREEN_SOFT); } else { badge(ui, "FAIL", RED, RED_SOFT); }
                    ui.label(format!("Files: {}  |  Rules: {}  |  Clean FPs: {}  |  Synthetic Detected: {}", rep.files_checked, rep.total_rules, rep.clean_corpus_fps, rep.synthetic_detected));
                });
                for w in &rep.warnings { ui.label(RichText::new(format!("Warning: {w}")).color(RED)); }
            }
        });

        ui.add_space(12.0);
        card_frame(ui, |ui| {
            ui.label(RichText::new("Exclusions Manager").size(14.5).strong());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.excl_path_input).desired_width(280.0).hint_text("Trusted directory path (drive roots rejected)"));
                if secondary_button(ui, "Add Path").clicked() {
                    let p = PathBuf::from(self.excl_path_input.trim());
                    match self.with_exclusions(|s| s.add_path(&p, "Added via UI")) {
                        Ok(_) => { self.excl_path_input.clear(); self.refresh_local_stores(); self.set_toast("Path exclusion added.", false); }
                        Err(e) => self.set_toast(e, true),
                    }
                }
                ui.separator();
                ui.add(egui::TextEdit::singleline(&mut self.excl_hash_input).desired_width(220.0).hint_text("64-char SHA-256 hash"));
                if secondary_button(ui, "Add Hash").clicked() {
                    match parse_sha256_hex(self.excl_hash_input.trim()).and_then(|d| self.with_exclusions(|s| s.add_hash(d, "Added via UI"))) {
                        Ok(_) => { self.excl_hash_input.clear(); self.refresh_local_stores(); self.set_toast("SHA-256 hash exclusion added.", false); }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            });

            ui.add_space(8.0);
            let (mut remove_path, mut remove_hash) = (None, None);
            for (p, note) in &self.exclusions.paths {
                ui.horizontal(|ui| {
                    badge(ui, "PATH", YELLOW, YELLOW_SOFT);
                    mono_label(ui, &format!("{p}  ({note})"), 11.5, TEXT_PRIMARY);
                    if ui.small_button("Remove").clicked() { remove_path = Some(p.clone()); }
                });
            }
            for (h, note) in &self.exclusions.hashes {
                ui.horizontal(|ui| {
                    badge(ui, "SHA256", SKY, SKY_SOFT);
                    mono_label(ui, &format!("{}..  ({note})", short_hex(h, 20)), 11.5, TEXT_PRIMARY);
                    if ui.small_button("Remove").clicked() { remove_hash = Some(h.clone()); }
                });
            }
            if let Some(p) = remove_path {
                match self.with_exclusions(|s| s.remove_path(Path::new(&p))) {
                    Ok(_) => { self.refresh_local_stores(); self.set_toast("Path exclusion removed.", false); }
                    Err(e) => self.set_toast(format!("Remove failed: {e}"), true),
                }
            }
            if let Some(h) = remove_hash
                && let Ok(d) = parse_sha256_hex(&h)
            {
                match self.with_exclusions(|s| s.remove_hash(&d)) {
                    Ok(_) => { self.refresh_local_stores(); self.set_toast("Hash exclusion removed.", false); }
                    Err(e) => self.set_toast(format!("Remove failed: {e}"), true),
                }
            }
        });
    }
}

fn configure_rubber_theme(ctx: &egui::Context) {
    // Load native Windows Segoe UI + Consolas fonts when available for crisp Fluent typography.
    #[cfg(windows)]
    {
        let mut fonts = FontDefinitions::default();
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts.font_data.insert("segoe_ui".into(), Arc::new(FontData::from_owned(bytes)));
            fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe_ui".into());
        }
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
            fonts.font_data.insert("consolas".into(), Arc::new(FontData::from_owned(bytes)));
            fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "consolas".into());
        }
        ctx.set_fonts(fonts);
    }

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(13, 17, 25);
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.window_corner_radius = CornerRadius::same(12);
    for w in [&mut visuals.widgets.noninteractive, &mut visuals.widgets.inactive] {
        w.bg_fill = BG_CARD_ALT;
        w.weak_bg_fill = BG_CARD_ALT;
        w.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        w.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        w.corner_radius = CornerRadius::same(8);
    }
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_BRIGHT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = YELLOW_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, YELLOW);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    visuals.selection.bg_fill = YELLOW_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, YELLOW);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 7.0);
    style.spacing.button_padding = Vec2::new(13.0, 7.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    ctx.set_style(style);
}

fn card_frame(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(18, 16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str, val_color: Color32, accent: Color32) {
    let resp = Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(14, 13))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add_space(4.0);
            ui.label(RichText::new(label).size(10.0).strong().color(TEXT_MUTED).extra_letter_spacing(0.7));
            ui.add_space(4.0);
            ui.label(RichText::new(value).size(24.0).strong().color(val_color));
        })
        .response;
    let bar = Rect::from_min_size(
        Pos2::new(resp.rect.left() + 14.0, resp.rect.top() + 1.0),
        Vec2::new((resp.rect.width() - 28.0).max(16.0), 2.5),
    );
    ui.painter().rect_filled(bar, CornerRadius::same(2), Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 190));
}

fn toggle_pill(ui: &mut egui::Ui, on: &mut bool, label: &str) {
    ui.horizontal(|ui| {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 19.0), Sense::click());
        if resp.hovered() && ui.is_enabled() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.clicked() {
            *on = !*on;
        }
        let bg = if *on { YELLOW } else { BG_CARD_ALT };
        let stroke = if *on { Stroke::NONE } else { Stroke::new(1.0_f32, BORDER_BRIGHT) };
        ui.painter().rect(rect, CornerRadius::same(10), bg, stroke, StrokeKind::Inside);
        let knob_x = if *on { rect.right() - 9.5 } else { rect.left() + 9.5 };
        let knob_col = if *on { BG_CANVAS } else { TEXT_MUTED };
        ui.painter().circle_filled(Pos2::new(knob_x, rect.center().y), 6.5, knob_col);
        ui.label(RichText::new(label).size(12.0).color(if *on { TEXT_PRIMARY } else { TEXT_MUTED }));
        ui.add_space(4.0);
    });
}

fn empty_state(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    Frame::new()
        .fill(Color32::from_rgb(15, 19, 28))
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(18, 20))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(title).size(13.5).strong().color(TEXT_PRIMARY));
                ui.add_space(3.0);
                ui.label(RichText::new(subtitle).size(12.0).color(TEXT_MUTED));
            });
        });
}

fn draw_nav_icon(painter: &egui::Painter, r: Rect, tab: Tab, color: Color32) {
    let c = r.center();
    let s = r.width().min(r.height()) * 0.45;
    let st = Stroke::new(1.6_f32, color);
    match tab {
        Tab::Overview => {
            let pts = vec![
                Pos2::new(c.x, c.y - s),
                Pos2::new(c.x + s * 0.82, c.y - s * 0.55),
                Pos2::new(c.x + s * 0.72, c.y + s * 0.25),
                Pos2::new(c.x, c.y + s),
                Pos2::new(c.x - s * 0.72, c.y + s * 0.25),
                Pos2::new(c.x - s * 0.82, c.y - s * 0.55),
            ];
            painter.add(egui::Shape::closed_line(pts, st));
            painter.line_segment([Pos2::new(c.x - s * 0.32, c.y + s * 0.02), Pos2::new(c.x - s * 0.05, c.y + s * 0.30)], st);
            painter.line_segment([Pos2::new(c.x - s * 0.05, c.y + s * 0.30), Pos2::new(c.x + s * 0.62, c.y - s * 0.36)], st);
        }
        Tab::Scanner => {
            let ctr = Pos2::new(c.x - s * 0.15, c.y - s * 0.15);
            painter.circle_stroke(ctr, s * 0.62, st);
            painter.line_segment([Pos2::new(ctr.x + s * 0.42, ctr.y + s * 0.42), Pos2::new(c.x + s * 0.9, c.y + s * 0.9)], st);
        }
        Tab::Memory => {
            let chip = Rect::from_center_size(c, Vec2::splat(s * 1.15));
            painter.rect_stroke(chip, CornerRadius::same(2), st, StrokeKind::Middle);
            for d in [-0.35, 0.35] {
                painter.line_segment([Pos2::new(c.x + s * d, chip.top() - 2.5), Pos2::new(c.x + s * d, chip.top())], st);
                painter.line_segment([Pos2::new(c.x + s * d, chip.bottom()), Pos2::new(c.x + s * d, chip.bottom() + 2.5)], st);
                painter.line_segment([Pos2::new(chip.left() - 2.5, c.y + s * d), Pos2::new(chip.left(), c.y + s * d)], st);
                painter.line_segment([Pos2::new(chip.right(), c.y + s * d), Pos2::new(chip.right() + 2.5, c.y + s * d)], st);
            }
        }
        Tab::Network => {
            painter.circle_stroke(c, s * 0.85, st);
            painter.line_segment([Pos2::new(c.x - s * 0.85, c.y), Pos2::new(c.x + s * 0.85, c.y)], st);
            painter.line_segment([Pos2::new(c.x, c.y - s * 0.85), Pos2::new(c.x, c.y + s * 0.85)], st);
        }
        Tab::Ransomware => {
            let body = Rect::from_min_max(Pos2::new(c.x - s * 0.72, c.y - s * 0.05), Pos2::new(c.x + s * 0.72, c.y + s * 0.88));
            painter.rect_stroke(body, CornerRadius::same(2), st, StrokeKind::Middle);
            painter.line_segment([Pos2::new(c.x - s * 0.42, body.top()), Pos2::new(c.x - s * 0.42, c.y - s * 0.62)], st);
            painter.line_segment([Pos2::new(c.x + s * 0.42, body.top()), Pos2::new(c.x + s * 0.42, c.y - s * 0.62)], st);
            painter.line_segment([Pos2::new(c.x - s * 0.42, c.y - s * 0.62), Pos2::new(c.x + s * 0.42, c.y - s * 0.62)], st);
        }
        Tab::Quarantine => {
            let box_r = Rect::from_center_size(c, Vec2::new(s * 1.55, s * 1.25));
            painter.rect_stroke(box_r, CornerRadius::same(2), st, StrokeKind::Middle);
            painter.line_segment([Pos2::new(box_r.left(), c.y - s * 0.15), Pos2::new(box_r.right(), c.y - s * 0.15)], st);
            painter.line_segment([Pos2::new(c.x - s * 0.25, c.y + s * 0.22), Pos2::new(c.x + s * 0.25, c.y + s * 0.22)], st);
        }
        Tab::System => {
            painter.circle_stroke(c, s * 0.42, st);
            for k in 0..6 {
                let a = (k as f32) * std::f32::consts::TAU / 6.0;
                let p0 = Pos2::new(c.x + a.cos() * s * 0.55, c.y + a.sin() * s * 0.55);
                let p1 = Pos2::new(c.x + a.cos() * s * 0.92, c.y + a.sin() * s * 0.92);
                painter.line_segment([p0, p1], st);
            }
        }
    }
}

fn item_card(ui: &mut egui::Ui, bordered: bool, add_contents: impl FnOnce(&mut egui::Ui)) {
    let mut f = Frame::new().fill(BG_CARD_ALT).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(12, 8));
    if bordered {
        f = f.stroke(Stroke::new(1.0_f32, BORDER_SUBTLE));
    }
    f.show(ui, add_contents);
    ui.add_space(5.0);
}

fn render_findings_list(ui: &mut egui::Ui, findings: &[Finding]) {
    for f in findings {
        ui.horizontal_wrapped(|ui| {
            ui.add_space(12.0);
            ui.label(RichText::new(format!("+{} [{}]", f.score, f.rule_id)).size(11.5).strong().color(YELLOW));
            if let Some(ref m) = f.mitre {
                badge(ui, m, SKY, SKY_SOFT);
            }
            ui.label(RichText::new(&f.detail).size(11.5).color(TEXT_MUTED));
        });
    }
}

fn mono_label(ui: &mut egui::Ui, text: &str, size: f32, color: Color32) {
    ui.label(RichText::new(text).font(FontId::new(size, FontFamily::Monospace)).color(color));
}

fn section_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(21.0).strong().color(TEXT_PRIMARY));
    ui.add_space(2.0);
    ui.label(RichText::new(subtitle).size(12.5).color(TEXT_MUTED));
    ui.add_space(14.0);
}

fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 70)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(fg));
        });
}

fn short_hex(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

fn styled_button(
    ui: &mut egui::Ui,
    text: &str,
    enabled: bool,
    bg: Color32,
    fg: Color32,
    primary: bool,
    min_size: Vec2,
) -> egui::Response {
    let rt = if primary {
        RichText::new(text).size(13.0).strong().color(fg)
    } else {
        RichText::new(text).size(12.5).color(fg)
    };
    let mut btn = egui::Button::new(rt).fill(bg).corner_radius(CornerRadius::same(8)).min_size(min_size);
    if !primary {
        btn = btn.stroke(Stroke::new(1.0_f32, BORDER_SUBTLE));
    }
    let resp = ui.add_enabled(enabled, btn);
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

fn primary_button(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) -> egui::Response {
    styled_button(ui, text, true, bg, fg, true, Vec2::new(124.0, 34.0))
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    styled_button(ui, text, true, BG_CARD_ALT, TEXT_PRIMARY, false, Vec2::new(0.0, 32.0))
}

fn busy_button(ui: &mut egui::Ui, busy: bool, label: &str, busy_label: &str, primary: bool, min_w: f32) -> egui::Response {
    let (bg, fg) = if primary { (YELLOW, BG_CANVAS) } else { (BG_CARD_ALT, TEXT_PRIMARY) };
    styled_button(ui, if busy { busy_label } else { label }, !busy, bg, fg, primary, Vec2::new(min_w, 32.0))
}

fn severity_colors(sev: &str) -> (Color32, Color32) {
    match sev {
        "MALICIOUS" => (RED, RED_SOFT),
        "SUSPICIOUS" => (YELLOW, YELLOW_SOFT),
        "CLEAN" => (GREEN, GREEN_SOFT),
        _ => (SKY, SKY_SOFT),
    }
}

/// Draws RubberAV's solid `#FDCF00` checkmark-shield emblem matching `assets/icon.png` at any DPI.
fn draw_rubber_shield(painter: &egui::Painter, rect: Rect, armed: bool, pulse: f32, cut_bg: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.44;
    if armed {
        let ring_a = (55.0 + pulse * 65.0) as u8;
        painter.circle_stroke(
            c,
            r * (1.12 + pulse * 0.05),
            Stroke::new(1.6_f32, Color32::from_rgba_unmultiplied(GREEN.r(), GREEN.g(), GREEN.b(), ring_a)),
        );
    }
    // Smooth tapered shield silhouette matching `assets/icon.png`.
    let shield_pts = vec![
        Pos2::new(c.x, c.y - r * 0.98),
        Pos2::new(c.x + r * 0.78, c.y - r * 0.62),
        Pos2::new(c.x + r * 0.78, c.y - r * 0.04),
        Pos2::new(c.x + r * 0.68, c.y + r * 0.34),
        Pos2::new(c.x + r * 0.42, c.y + r * 0.70),
        Pos2::new(c.x, c.y + r * 0.98),
        Pos2::new(c.x - r * 0.42, c.y + r * 0.70),
        Pos2::new(c.x - r * 0.68, c.y + r * 0.34),
        Pos2::new(c.x - r * 0.78, c.y - r * 0.04),
        Pos2::new(c.x - r * 0.78, c.y - r * 0.62),
    ];
    painter.add(egui::Shape::convex_polygon(shield_pts, YELLOW, Stroke::NONE));

    // Bold negative-space checkmark slicing cleanly out through the upper-right shield edge.
    let w = (r * 0.23).max(2.2);
    let p_left = Pos2::new(c.x - r * 0.36, c.y - r * 0.02);
    let p_mid = Pos2::new(c.x - r * 0.08, c.y + r * 0.26);
    let p_out = Pos2::new(c.x + r * 0.80, c.y - r * 0.62);
    let cut = Stroke::new(w, cut_bg);
    painter.line_segment([p_left, p_mid], cut);
    painter.line_segment([p_mid, p_out], cut);
    painter.circle_filled(p_mid, w * 0.50, cut_bg);
}

/// Opens a native Windows Explorer folder picker dialog (`SHBrowseForFolderW`).
#[cfg(windows)]
pub fn pick_folder_dialog(title: &str) -> Option<PathBuf> {
    use std::mem::zeroed;
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows_sys::Win32::UI::Shell::{SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW};

    let wide_title = to_wide_str(title);
    let mut display_buf = [0u16; 260];
    let mut bi: BROWSEINFOW = unsafe { zeroed() };
    bi.pszDisplayName = display_buf.as_mut_ptr();
    bi.lpszTitle = wide_title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) };
    let pidl = unsafe { SHBrowseForFolderW(&bi) };
    let mut out = None;
    if !pidl.is_null() {
        let mut path_buf = [0u16; 1024];
        if unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) } != 0 {
            out = Some(PathBuf::from(wide_cstr_to_string(&path_buf)));
        }
        unsafe { CoTaskMemFree(pidl as *const _) };
    }
    if hr >= 0 {
        unsafe { CoUninitialize() };
    }
    out
}

#[cfg(not(windows))]
pub fn pick_folder_dialog(_title: &str) -> Option<PathBuf> { None }

/// Opens a native Windows File Open dialog (`GetOpenFileNameW`).
#[cfg(windows)]
pub fn pick_file_dialog(title: &str) -> Option<PathBuf> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW};

    let wide_title = to_wide_str(title);
    let filter: Vec<u16> = "All Files (*.*)\0*.*\0\0".encode_utf16().collect();
    let mut file_buf = [0u16; 1024];
    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = wide_title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    (unsafe { GetOpenFileNameW(&mut ofn) } != 0).then(|| PathBuf::from(wide_cstr_to_string(&file_buf)))
}

#[cfg(not(windows))]
pub fn pick_file_dialog(_title: &str) -> Option<PathBuf> { None }

// ============================================================================
// Native Windows Notification Area / System Tray Icon (Zero External Crates)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum TrayCmd {
    Show,
}

#[cfg(windows)]
const TRAY_CLASS_NAME: &str = "RubberAV_TrayHost_v1";
#[cfg(windows)]
const WM_TRAY_CALLBACK: u32 = 0x8001; // WM_APP + 1
#[cfg(windows)]
const WM_TRAY_UPDATE_TIP: u32 = 0x8002;
#[cfg(windows)]
const WM_TRAY_STOP: u32 = 0x8003;
#[cfg(windows)]
const WM_TRAY_WAKE_EXISTING: u32 = 0x8004;

#[cfg(windows)]
struct TraySharedState {
    ctx: egui::Context,
    tx: Sender<TrayCmd>,
    armed: Arc<AtomicBool>,
    quit: Arc<AtomicBool>,
    taskbar_created_msg: u32,
    hicon: usize,
    secret: usize,
}

#[cfg(windows)]
static TRAY_STATE: OnceLock<TraySharedState> = OnceLock::new();

/// Spawns a background worker thread with its Win32 thread DACL hardened immediately.
fn spawn_hardened_worker(f: impl FnOnce() + Send + 'static) {
    let _ = thread::Builder::new().spawn(move || {
        let _ = harden_current_thread_dacl();
        f();
    });
}

/// Locates RubberAV's own top-level desktop HWND, verifying PID ownership to defeat window-title spoofing.
#[cfg(windows)]
fn find_rubber_main_hwnd() -> windows_sys::Win32::Foundation::HWND {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowExW, GetWindowThreadProcessId};
    let title_w = to_wide_str("RubberAV v1.4.0");
    let my_pid = unsafe { GetCurrentProcessId() };
    let mut cur = null_mut();
    loop {
        cur = unsafe { FindWindowExW(null_mut(), cur, null(), title_w.as_ptr()) };
        if cur.is_null() {
            return null_mut();
        }
        let mut win_pid = 0u32;
        unsafe { GetWindowThreadProcessId(cur, &mut win_pid) };
        if win_pid == my_pid {
            return cur;
        }
    }
}

#[cfg(windows)]
fn hide_main_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
    let h = find_rubber_main_hwnd();
    if !h.is_null() {
        unsafe { ShowWindow(h, SW_HIDE) };
    }
}

#[cfg(windows)]
fn show_main_window() {
    use std::mem::zeroed;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, GetWindowRect, SetForegroundWindow, SetWindowPos, ShowWindow,
        SM_CXSCREEN, SM_CYSCREEN, SWP_NOSIZE, SWP_NOZORDER, SW_RESTORE, SW_SHOW,
    };
    let h = find_rubber_main_hwnd();
    if !h.is_null() {
        unsafe {
            let mut r: RECT = zeroed();
            if GetWindowRect(h, &mut r) != 0 && (r.left < -10000 || r.top < -10000) {
                let w = (r.right - r.left).max(960);
                let ht = (r.bottom - r.top).max(640);
                let cx = ((GetSystemMetrics(SM_CXSCREEN) - w) / 2).max(40);
                let cy = ((GetSystemMetrics(SM_CYSCREEN) - ht) / 2).max(40);
                SetWindowPos(h, null_mut(), cx, cy, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
            }
            ShowWindow(h, SW_SHOW);
            ShowWindow(h, SW_RESTORE);
            SetForegroundWindow(h);
        }
    }
}

#[cfg(not(windows))]
fn hide_main_window() {}
#[cfg(not(windows))]
fn show_main_window() {}
#[cfg(not(windows))]
fn wake_existing_tray_instance() -> bool { false }

#[cfg(windows)]
fn wake_existing_tray_instance() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW};
    let cls = to_wide_str(TRAY_CLASS_NAME);
    let existing = unsafe { FindWindowW(cls.as_ptr(), std::ptr::null()) };
    if !existing.is_null() {
        unsafe { PostMessageW(existing, WM_TRAY_WAKE_EXISTING, 0, 0) };
        true
    } else {
        false
    }
}

struct TrayHost {
    #[cfg(windows)]
    hwnd: usize,
    #[cfg(windows)]
    secret: usize,
    #[cfg(windows)]
    thread: Option<thread::JoinHandle<()>>,
}

impl TrayHost {
    #[cfg(windows)]
    fn start(
        ctx: egui::Context,
        tx: Sender<TrayCmd>,
        armed: Arc<AtomicBool>,
        quit: Arc<AtomicBool>,
    ) -> Option<Self> {
        let secret = random_u64() as usize;
        let (ready_tx, ready_rx) = mpsc::channel::<Option<usize>>();
        let handle = thread::Builder::new()
            .name("rubber-tray-host".into())
            .spawn(move || {
                let _ = harden_current_thread_dacl();
                run_win32_tray_loop(ctx, tx, armed, quit, secret, ready_tx);
            })
            .ok()?;
        let hwnd = ready_rx.recv_timeout(Duration::from_secs(3)).ok().flatten()?;
        Some(Self { hwnd, secret, thread: Some(handle) })
    }

    #[cfg(not(windows))]
    fn start(_: egui::Context, _: Sender<TrayCmd>, _: Arc<AtomicBool>, _: Arc<AtomicBool>) -> Option<Self> {
        None
    }

    #[cfg(windows)]
    fn post_auth_msg(&self, msg: u32) {
        if self.hwnd != 0 {
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(self.hwnd as _, msg, self.secret, 0);
            }
        }
    }

    fn refresh_tooltip(&self) {
        #[cfg(windows)]
        self.post_auth_msg(WM_TRAY_UPDATE_TIP);
    }

    fn stop(mut self) {
        #[cfg(windows)]
        {
            self.post_auth_msg(WM_TRAY_STOP);
            self.hwnd = 0;
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(windows)]
fn load_embedded_tray_hicon() -> usize {
    use windows_sys::Win32::UI::WindowsAndMessaging::CreateIconFromResourceEx;
    if ICON_ICO_BYTES.len() < 22 {
        return 0;
    }
    let count = u16::from_le_bytes([ICON_ICO_BYTES[4], ICON_ICO_BYTES[5]]) as usize;
    // Prefer the 32x32 frame (index 1 in our 16/32/48/256 ICO) for sharp DPI tray rendering.
    let mut chosen = None;
    for i in 0..count {
        let off = 6 + i * 16;
        if off + 16 > ICON_ICO_BYTES.len() {
            break;
        }
        let w = ICON_ICO_BYTES[off];
        let Some(sz) = crate::util::read_u32_le(ICON_ICO_BYTES, off + 8).map(|v| v as usize) else {
            break;
        };
        let Some(ptr_off) = crate::util::read_u32_le(ICON_ICO_BYTES, off + 12).map(|v| v as usize) else {
            break;
        };
        if ptr_off + sz <= ICON_ICO_BYTES.len() {
            if w == 32 {
                chosen = Some(&ICON_ICO_BYTES[ptr_off..ptr_off + sz]);
                break;
            }
            if chosen.is_none() {
                chosen = Some(&ICON_ICO_BYTES[ptr_off..ptr_off + sz]);
            }
        }
    }
    let Some(frame) = chosen else { return 0 };
    let h = unsafe { CreateIconFromResourceEx(frame.as_ptr(), frame.len() as u32, 1, 0x0003_0000, 32, 32, 0) };
    h as usize
}

#[cfg(windows)]
fn copy_wide_trunc(dst: &mut [u16], text: &str) {
    dst.fill(0);
    let cap = dst.len().saturating_sub(1);
    for (slot, ch) in dst.iter_mut().zip(text.encode_utf16()).take(cap) {
        *slot = ch;
    }
}

#[cfg(windows)]
fn build_nid(
    hwnd: windows_sys::Win32::Foundation::HWND,
    hicon: usize,
    armed: bool,
) -> windows_sys::Win32::UI::Shell::NOTIFYICONDATAW {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::UI::Shell::{NIF_ICON, NIF_MESSAGE, NIF_TIP, NOTIFYICONDATAW};
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.hIcon = hicon as _;
    let tip = if armed {
        "RubberAV v1.4.0 - Shield Armed"
    } else {
        "RubberAV v1.4.0 - Protection Standby"
    };
    copy_wide_trunc(&mut nid.szTip, tip);
    nid
}

#[cfg(windows)]
fn run_win32_tray_loop(
    ctx: egui::Context,
    tx: Sender<TrayCmd>,
    armed: Arc<AtomicBool>,
    quit: Arc<AtomicBool>,
    secret: usize,
    ready_tx: Sender<Option<usize>>,
) {
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIM_ADD};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DispatchMessageW, GetMessageW, RegisterClassW, RegisterWindowMessageW,
        TranslateMessage, MSG, WNDCLASSW,
    };

    let hinst = unsafe { GetModuleHandleW(null()) };
    let cls_w = to_wide_str(TRAY_CLASS_NAME);
    let title_w = to_wide_str("RubberAV Tray");
    let tb_w = to_wide_str("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(tb_w.as_ptr()) };
    let hicon = load_embedded_tray_hicon();

    let _ = TRAY_STATE.set(TraySharedState {
        ctx,
        tx,
        armed: Arc::clone(&armed),
        quit,
        taskbar_created_msg,
        hicon,
        secret,
    });

    let mut wc: WNDCLASSW = unsafe { zeroed() };
    wc.lpfnWndProc = Some(tray_wnd_proc);
    wc.hInstance = hinst;
    wc.lpszClassName = cls_w.as_ptr();
    unsafe { RegisterClassW(&wc) };

    let hwnd = unsafe {
        CreateWindowExW(0, cls_w.as_ptr(), title_w.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), hinst, null())
    };
    if hwnd.is_null() {
        let _ = ready_tx.send(None);
        return;
    }

    let nid = build_nid(hwnd, hicon, armed.load(Ordering::Relaxed));
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    let _ = ready_tx.send(Some(hwnd as usize));

    let mut msg: MSG = unsafe { zeroed() };
    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(windows)]
fn reveal_ui(state: &TraySharedState) {
    let _ = state.tx.send(TrayCmd::Show);
    show_main_window();
    state.ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    state.ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    state.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    state.ctx.request_repaint();
}

#[cfg(windows)]
unsafe extern "system" fn tray_wnd_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIM_ADD, NIM_DELETE, NIM_MODIFY};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow,
        GetCursorPos, GetSystemMetrics, PostMessageW, PostQuitMessage, SetForegroundWindow,
        TrackPopupMenu, MF_STRING, SM_SHUTTINGDOWN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
        WM_CLOSE, WM_CONTEXTMENU, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL,
        WM_QUERYENDSESSION, WM_RBUTTONUP,
    };

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<isize> {
        let state = TRAY_STATE.get()?;
        if msg == WM_TRAY_CALLBACK {
            let ev = (lparam as u32) & 0xFFFF;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                reveal_ui(state);
                return Some(0);
            }
            if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                let menu = unsafe { CreatePopupMenu() };
                if !menu.is_null() {
                    let open_w = to_wide_str("Open RubberAV");
                    unsafe {
                        AppendMenuW(menu, MF_STRING, 1001, open_w.as_ptr());
                        SetForegroundWindow(hwnd);
                        let mut pt: POINT = zeroed();
                        GetCursorPos(&mut pt);
                        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, null());
                        PostMessageW(hwnd, WM_NULL, 0, 0);
                        DestroyMenu(menu);
                        if cmd == 1001 {
                            reveal_ui(state);
                        }
                    }
                }
                return Some(0);
            }
        } else if msg == WM_TRAY_WAKE_EXISTING {
            reveal_ui(state);
            return Some(0);
        } else if msg == WM_TRAY_UPDATE_TIP && wparam == state.secret {
            let nid = build_nid(hwnd, state.hicon, state.armed.load(Ordering::Relaxed));
            unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
            return Some(0);
        } else if msg == WM_TRAY_STOP && wparam == state.secret {
            let nid = build_nid(hwnd, state.hicon, false);
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
                if state.hicon != 0 {
                    DestroyIcon(state.hicon as _);
                }
                DestroyWindow(hwnd);
                PostQuitMessage(0);
            }
            return Some(0);
        } else if msg == WM_CLOSE {
            // Swallow external WM_CLOSE against the hidden tray window so malware cannot kill the tray icon.
            return Some(0);
        } else if msg == WM_QUERYENDSESSION {
            // Acknowledge OS query without arming quit_flag (defeats forged WM_QUERYENDSESSION + WM_CLOSE).
            return Some(1);
        } else if msg == WM_ENDSESSION {
            // Only honor genuine OS shutdown/restart; ignore spoofed same-user PostMessage(WM_ENDSESSION).
            if wparam != 0 && unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) } != 0 {
                state.quit.store(true, Ordering::SeqCst);
                let nid = build_nid(hwnd, state.hicon, false);
                unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
                state.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                thread::spawn(|| {
                    thread::sleep(Duration::from_millis(400));
                    std::process::exit(0);
                });
            }
            return Some(0);
        } else if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
            let nid = build_nid(hwnd, state.hicon, state.armed.load(Ordering::Relaxed));
            unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
            return Some(0);
        }
        None
    }));

    match res {
        Ok(Some(v)) => v,
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(all(test, windows))]
mod tray_self_prot_tests {
    use super::*;

    #[test]
    fn tray_rejects_spoofed_stop_close_and_endsession_messages() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IsWindow, PostMessageW, SendMessageW, WM_CLOSE, WM_ENDSESSION, WM_QUERYENDSESSION,
        };

        let ctx = egui::Context::default();
        let (tx, _rx) = mpsc::channel();
        let armed = Arc::new(AtomicBool::new(true));
        let quit = Arc::new(AtomicBool::new(false));
        let tray = TrayHost::start(ctx, tx, armed, Arc::clone(&quit))
            .expect("TrayHost::start should create hidden tray window");
        let hwnd = tray.hwnd as windows_sys::Win32::Foundation::HWND;

        // 1. Spoofed WM_TRAY_STOP with wrong secret must be ignored.
        unsafe { PostMessageW(hwnd, WM_TRAY_STOP, tray.secret.wrapping_add(1), 0) };
        // 2. Spoofed WM_CLOSE must be swallowed.
        unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
        // 3. Spoofed WM_QUERYENDSESSION must NOT arm quit_flag.
        let _ = unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, 0, 0) };
        // 4. Spoofed WM_ENDSESSION outside genuine OS shutdown (SM_SHUTTINGDOWN == 0) must be ignored.
        let _ = unsafe { SendMessageW(hwnd, WM_ENDSESSION, 1, 0) };
        thread::sleep(Duration::from_millis(80));

        assert!(!quit.load(Ordering::SeqCst), "Spoofed shutdown messages must not arm quit_flag");
        assert_ne!(unsafe { IsWindow(hwnd) }, 0, "Spoofed stop/close must not destroy tray HWND");

        // Genuine in-process stop with CSPRNG secret cleans up cleanly.
        tray.stop();
    }
}
