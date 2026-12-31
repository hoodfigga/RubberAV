//! Native Windows Desktop Application Dialog (`rubber app`) built with `eframe`/`egui` (OpenGL glow).
//! Single standalone binary, zero WebView2/Electron overhead, yellow-on-obsidian design matching
//! Rubber's branding, native Win32 folder/file pickers, and live background worker threads.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Pos2, Rect,
    RichText, ScrollArea, Sense, Stroke, Vec2,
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
    harden_directory_acl, verify_or_seal_binary_integrity, IntegrityStatus,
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
use crate::rules::{load_rules_dir, test_rules_dir, HashFeedDb, LoadedRulePack, RuleTestReport};
use crate::scanner::{ScanConfig, ScanEngine};
use crate::service::query_service_status;
use crate::verdict::{Severity, Verdict};
use crate::watcher::{default_watch_paths, RealtimeShield, ShieldEvent, ShieldHandle, WatchConfig};
use crate::wfp::{WfpBlocker, WfpRuleRecord};

// Embedded 64x64 RGBA window & taskbar icon derived from assets/icon.png.
const ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");

// Rubber Yellow-on-Obsidian design tokens.
const BG_CANVAS: Color32 = Color32::from_rgb(12, 15, 20);
const BG_SIDEBAR: Color32 = Color32::from_rgb(16, 20, 28);
const BG_CARD: Color32 = Color32::from_rgb(22, 27, 37);
const BG_CARD_ALT: Color32 = Color32::from_rgb(28, 34, 47);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(39, 47, 63);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(235, 240, 248);
const TEXT_MUTED: Color32 = Color32::from_rgb(142, 154, 175);
const YELLOW: Color32 = Color32::from_rgb(245, 196, 0);
const YELLOW_SOFT: Color32 = Color32::from_rgb(46, 39, 15);
const GREEN: Color32 = Color32::from_rgb(63, 185, 80);
const GREEN_SOFT: Color32 = Color32::from_rgb(18, 43, 27);
const RED: Color32 = Color32::from_rgb(248, 81, 73);
const RED_SOFT: Color32 = Color32::from_rgb(52, 21, 24);
const SKY: Color32 = Color32::from_rgb(88, 166, 255);
const SKY_SOFT: Color32 = Color32::from_rgb(21, 35, 54);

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
        if let Some(e) = self.etw {
            e.stop();
        }
        if let Some(r) = self.rw {
            let _ = r.stop();
        }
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

enum WorkerMsg {
    ScanDone(ScanRunResult),
    MemScanDone(Result<(MemoryScanReport, f64), String>),
    PsAuditDone(Result<PsAuditResult, String>),
    NetAuditDone(Result<NetAuditResult, String>),
    RulesTestDone(Result<RuleTestReport, String>),
    DoctorDone(DoctorSnapshot),
    RollbackDone(Result<Vec<PathBuf>, String>),
}

/// Launches the standalone Rubber Antivirus native desktop application dialog.
pub fn launch_desktop_app(paths: AppPaths, auto_arm: bool) -> Result<(), String> {
    let icon = egui::IconData {
        rgba: ICON_64_RGBA.to_vec(),
        width: 64,
        height: 64,
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Rubber Antivirus  v1.4.0")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([920.0, 620.0])
            .with_icon(Arc::new(icon)),
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "Rubber Antivirus",
        options,
        Box::new(move |cc| Ok(Box::new(RubberApp::new(cc, paths, auto_arm)))),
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

    // Protection switches
    opt_auto_quarantine: bool,
    opt_ransom_freeze: bool,
    opt_ransom_rollback: bool,
    opt_wfp_enforce: bool,

    // Worker channels & busy indicators
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    busy_scan: bool,
    busy_mem: bool,
    busy_ps: bool,
    busy_net: bool,
    busy_rules: bool,

    // Scanner tab state
    scan_target: String,
    scan_use_cache: bool,
    scan_verify_sigs: bool,
    scan_archives: bool,
    scan_auto_quarantine: bool,
    scan_show_clean: bool,
    last_scan: Option<ScanRunResult>,

    // Memory & Process tab state
    mem_include_jit: bool,
    last_mem: Option<(MemoryScanReport, f64)>,
    last_ps: Option<PsAuditResult>,

    // Network & WFP tab state
    net_filter: String,
    net_show_clean: bool,
    wfp_ip_input: String,
    wfp_app_input: String,
    last_net: Option<NetAuditResult>,

    // Quarantine, Backup, Exclusions & System snapshots
    quarantine_items: Vec<QuarantineRecord>,
    backup_items: Vec<BackupEntry>,
    exclusions: ExclusionList,
    excl_path_input: String,
    excl_hash_input: String,
    last_rules_test: Option<RuleTestReport>,
    doctor: Option<DoctorSnapshot>,
    show_sysmon_xml: bool,

    // Toast notification banner
    toast: Option<(String, bool, Instant)>,
}

impl RubberApp {
    fn new(cc: &eframe::CreationContext<'_>, paths: AppPaths, auto_arm: bool) -> Self {
        configure_rubber_theme(&cc.egui_ctx);

        let feed_db = if paths.feed_db_path.exists() {
            HashFeedDb::open(&paths.feed_db_path).ok().map(Arc::new)
        } else {
            None
        };
        let feed_gen = feed_db
            .as_ref()
            .map(|f| f.count_and_generation().1)
            .unwrap_or(0);
        let loaded_pack = load_rules_dir(&paths.rules_dir, None, feed_gen).unwrap_or_default();
        let engine = Arc::new(ScanEngine::with_rules(loaded_pack.clone(), feed_db));

        let shared_vault = QuarantineVault::open(&paths.vault_dir).ok().map(Arc::new);
        let shared_backup = if paths.backup_dir.join("recovery.redb").exists() {
            BackupVault::open(&paths.backup_dir).ok().map(Arc::new)
        } else {
            None
        };

        let (tx, rx) = mpsc::channel();
        let default_target = default_watch_paths()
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
            wfp_status: "Standby (dynamic Ring-0 session activates on demand when elevated)".to_string(),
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

            scan_target: default_target,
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
            exclusions: ExclusionList {
                hashes: Vec::new(),
                paths: Vec::new(),
            },
            excl_path_input: String::new(),
            excl_hash_input: String::new(),
            last_rules_test: None,
            doctor: None,
            show_sysmon_xml: false,
            toast: None,
        };

        app.refresh_local_stores();
        app.spawn_doctor_refresh();
        if auto_arm {
            app.arm_protection();
        }
        app
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error, Instant::now()));
    }

    fn refresh_local_stores(&mut self) {
        if let Some(ref qv) = self.shared_vault {
            self.quarantine_items = qv.list().unwrap_or_default();
        }
        if let Some(ref bv) = self.shared_backup {
            self.backup_items = bv.list().unwrap_or_default();
        }
        if self.paths.exclusions_path.exists() {
            if let Ok(list) = ExclusionStore::open(&self.paths.exclusions_path).and_then(|s| s.list())
            {
                self.exclusions = list;
            }
        }
    }

    fn arm_protection(&mut self) {
        if self.shields.is_some() {
            return;
        }
        let _ = harden_directory_acl(&self.paths.data_dir);
        let watch_paths = default_watch_paths();
        let ransom_dirs = default_protected_user_dirs();

        let mut scan_cfg = ScanConfig::default();
        if self.paths.exclusions_path.exists() {
            if let Ok(snap) =
                ExclusionStore::open(&self.paths.exclusions_path).and_then(|s| s.snapshot())
            {
                scan_cfg.exclusions = snap;
            }
        }
        let cache = ScanCache::open(&self.paths.cache_path).ok().map(Arc::new);
        let watch_cfg = WatchConfig {
            paths: watch_paths,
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
                if let ShieldEvent::Scanned {
                    verdict,
                    quarantined_id,
                } = ev
                {
                    hub_fs.files_scanned.fetch_add(1, Ordering::Relaxed);
                    if verdict.severity == Severity::Malicious && !verdict.excluded {
                        hub_fs.threats_detected.fetch_add(1, Ordering::Relaxed);
                    }
                    if quarantined_id.is_some() {
                        hub_fs.files_quarantined.fetch_add(1, Ordering::Relaxed);
                    }
                    if verdict.severity != Severity::Clean {
                        let detail = verdict
                            .findings
                            .iter()
                            .map(|f| f.rule_id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        hub_fs.push_event(
                            "file",
                            verdict.severity.as_str(),
                            verdict.path.display().to_string(),
                            detail,
                        );
                    }
                }
            },
        ) {
            Ok(h) => h,
            Err(e) => {
                self.set_toast(format!("Failed starting File Shield: {e}"), true);
                return;
            }
        };

        let hub_beh = Arc::clone(&self.hub);
        let beh_handle = match BehaviorMonitor::start(
            BehaviorConfig {
                poll_interval: Duration::from_millis(200),
                watch_registry: true,
                auto_terminate: false,
                audit_existing: false,
            },
            move |alert| {
                hub_beh.behavior_alerts.fetch_add(1, Ordering::Relaxed);
                hub_beh.push_event(
                    alert.source,
                    alert.severity.as_str(),
                    alert.subject,
                    alert.detail_line,
                );
            },
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = fs_handle.stop();
                self.set_toast(format!("Failed starting Behavior Monitor: {e}"), true);
                return;
            }
        };

        let hub_etw = Arc::clone(&self.hub);
        let (etw_handle, etw_note) = match start_etw_sensor(move |alert| {
            hub_etw.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            hub_etw.push_event(
                alert.source,
                alert.severity.as_str(),
                alert.subject,
                alert.detail_line,
            );
        }) {
            Ok(h) => (Some(h), "Elevated real-time ETW active".to_string()),
            Err(_) => (
                None,
                "Non-admin mode (standard process/registry monitor active)".to_string(),
            ),
        };

        // Release standalone backup handle first so RansomwareGuard can own the single redb handle and share it back.
        self.shared_backup = None;
        let hub_rw = Arc::clone(&self.hub);
        let mut rw_cfg = RansomwareConfig::with_defaults(self.paths.backup_dir.clone());
        rw_cfg.protected_dirs = ransom_dirs;
        rw_cfg.auto_rollback = self.opt_ransom_rollback;
        rw_cfg.freeze_offenders = self.opt_ransom_freeze;
        let rw_handle = match RansomwareGuard::start(rw_cfg, move |alert| {
            hub_rw.ransomware_alerts.fetch_add(1, Ordering::Relaxed);
            hub_rw
                .files_restored
                .fetch_add(alert.restored_files.len() as u64, Ordering::Relaxed);
            hub_rw.push_event(
                "ransomware",
                "MALICIOUS",
                alert.rule_id,
                format!("{} (restored {})", alert.detail, alert.restored_files.len()),
            );
        }) {
            Ok((h, bv)) => {
                self.shared_backup = Some(bv);
                Some(h)
            }
            Err(e) => {
                self.hub
                    .push_event("ransomware", "INFO", "Ransomware Guard warning".to_string(), e);
                None
            }
        };

        if self.opt_wfp_enforce && self.wfp.is_none() {
            match WfpBlocker::open_dynamic() {
                Ok(mut blocker) => {
                    let mut n = 0usize;
                    for rule in &self.loaded_pack.ip_rules {
                        if blocker.block_remote_ipv4(rule.ip, &rule.rule_id).is_ok() {
                            n += 1;
                        }
                    }
                    self.wfp_status = format!("ACTIVE (dynamic session, {n} IP rules enforced)");
                    self.wfp = Some(blocker);
                }
                Err(e) => {
                    self.wfp_status = e;
                }
            }
        }

        self.shields = Some(ActiveShields {
            fs: fs_handle,
            beh: beh_handle,
            etw: etw_handle,
            rw: rw_handle,
            etw_note,
        });
        self.hub.push_event(
            "shield",
            "INFO",
            "Real-Time Protection Armed".to_string(),
            "File Shield, Behavioral Monitor, and Ransomware Guard are online".to_string(),
        );
        self.refresh_local_stores();
        self.set_toast("Real-Time Protection is now ACTIVE.", false);
    }

    fn disarm_protection(&mut self) {
        if let Some(s) = self.shields.take() {
            s.stop();
        }
        self.wfp = None;
        self.wfp_status = "Standby (dynamic Ring-0 session released)".to_string();
        self.hub.push_event(
            "shield",
            "INFO",
            "Real-Time Protection Paused".to_string(),
            "All background watchers and canaries cleanly stopped".to_string(),
        );
        self.set_toast("Real-Time Protection stopped.", false);
    }

    fn spawn_scan(&mut self, target: PathBuf) {
        if self.busy_scan {
            return;
        }
        self.busy_scan = true;
        self.tab = Tab::Scanner;
        let engine = Arc::clone(&self.engine);
        let hub = Arc::clone(&self.hub);
        let tx = self.tx.clone();
        let cache_path = self.paths.cache_path.clone();
        let excl_path = self.paths.exclusions_path.clone();
        let vault = self.shared_vault.clone();
        let use_cache = self.scan_use_cache;
        let auto_q = self.scan_auto_quarantine;
        let mut cfg = ScanConfig::default();
        cfg.verify_signatures = self.scan_verify_sigs;
        cfg.scan_archives = self.scan_archives;

        thread::spawn(move || {
            let started = Instant::now();
            if excl_path.exists() {
                if let Ok(snap) = ExclusionStore::open(&excl_path).and_then(|s| s.snapshot()) {
                    cfg.exclusions = snap;
                }
            }
            let cache = if use_cache {
                ScanCache::open(&cache_path).ok()
            } else {
                None
            };
            let (verdicts, errors) = engine.scan_path_cached(&target, &cfg, cache.as_ref());
            let total_bytes: u64 = verdicts.iter().map(|v| v.file_size).sum();
            let cache_hits = verdicts.iter().filter(|v| v.from_cache).count();
            let mut quarantined = 0usize;
            let mut threats = 0usize;

            for v in &verdicts {
                if v.severity == Severity::Malicious && !v.excluded {
                    threats += 1;
                    if auto_q {
                        if let Some(ref qv) = vault {
                            if qv.quarantine_file(&v.path, v).is_ok() {
                                quarantined += 1;
                            }
                        }
                    }
                }
            }

            hub.files_scanned
                .fetch_add(verdicts.len() as u64, Ordering::Relaxed);
            hub.threats_detected
                .fetch_add(threats as u64, Ordering::Relaxed);
            hub.files_quarantined
                .fetch_add(quarantined as u64, Ordering::Relaxed);
            hub.push_event(
                "scan",
                if threats > 0 { "MALICIOUS" } else { "CLEAN" },
                format!("Scan: {}", target.display()),
                format!(
                    "{} files, {} threats ({:.1} ms)",
                    verdicts.len(),
                    threats,
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );

            let _ = tx.send(WorkerMsg::ScanDone(ScanRunResult {
                target,
                verdicts,
                errors: errors.len(),
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                total_bytes,
                cache_hits,
                quarantined,
            }));
        });
    }

    fn spawn_memscan(&mut self) {
        if self.busy_mem {
            return;
        }
        self.busy_mem = true;
        let engine = Arc::clone(&self.engine);
        let include_jit = self.mem_include_jit;
        let tx = self.tx.clone();
        let hub = Arc::clone(&self.hub);

        thread::spawn(move || {
            let started = Instant::now();
            let res = scan_process_memory(None, include_jit, &engine.signatures).map(|rep| {
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                hub.push_event(
                    "memory",
                    if rep.alerts.iter().any(|a| a.severity == Severity::Malicious) {
                        "MALICIOUS"
                    } else if !rep.alerts.is_empty() {
                        "SUSPICIOUS"
                    } else {
                        "CLEAN"
                    },
                    format!("Memory Scan ({} procs)", rep.processes_scanned),
                    format!(
                        "{} exec regions, {} alert(s) in {:.1} ms",
                        rep.regions_inspected,
                        rep.alerts.len(),
                        ms
                    ),
                );
                (rep, ms)
            });
            let _ = tx.send(WorkerMsg::MemScanDone(res));
        });
    }

    fn spawn_ps_audit(&mut self) {
        if self.busy_ps {
            return;
        }
        self.busy_ps = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let started = Instant::now();
            let res = snapshot_processes().map(|procs| {
                let total_procs = procs.len();
                let proc_alerts: Vec<BehaviorAlert> =
                    procs.iter().filter_map(evaluate_process).collect();
                let mut run_entries = 0usize;
                let mut run_alerts = Vec::new();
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
                PsAuditResult {
                    total_procs,
                    proc_alerts,
                    run_entries,
                    run_alerts,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                }
            });
            let _ = tx.send(WorkerMsg::PsAuditDone(res));
        });
    }

    fn spawn_net_audit(&mut self) {
        if self.busy_net {
            return;
        }
        self.busy_net = true;
        let tx = self.tx.clone();
        let ip_rules = self.loaded_pack.ip_rules.clone();
        let domain_rules = self.loaded_pack.domain_rules.clone();

        thread::spawn(move || {
            let started = Instant::now();
            let res = snapshot_tcp_connections().map(|conns| {
                let tcp_alerts: Vec<NetworkAlert> = conns
                    .iter()
                    .filter_map(|c| evaluate_connection(c, &ip_rules))
                    .collect();
                let dns_raw = snapshot_dns_cache();
                let mut seen = std::collections::HashSet::new();
                let mut dns_alerts = Vec::new();
                for d in dns_raw {
                    if seen.insert(d.domain.to_ascii_lowercase()) {
                        if let Some(a) = evaluate_domain(&d.domain, &domain_rules) {
                            dns_alerts.push(a);
                        }
                    }
                }
                NetAuditResult {
                    conns,
                    tcp_alerts,
                    dns_count: seen.len(),
                    dns_alerts,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                }
            });
            let _ = tx.send(WorkerMsg::NetAuditDone(res));
        });
    }

    fn spawn_rules_test(&mut self) {
        if self.busy_rules {
            return;
        }
        self.busy_rules = true;
        let tx = self.tx.clone();
        let rules_dir = self.paths.rules_dir.clone();
        thread::spawn(move || {
            let _ = tx.send(WorkerMsg::RulesTestDone(test_rules_dir(&rules_dir, None)));
        });
    }

    fn spawn_doctor_refresh(&mut self) {
        let tx = self.tx.clone();
        let paths = self.paths.clone();
        let engine = Arc::clone(&self.engine);
        let pack_files = self.loaded_pack.files_loaded.len();
        thread::spawn(move || {
            let integrity = std::env::current_exe()
                .ok()
                .and_then(|exe| verify_or_seal_binary_integrity(&exe, &paths.manifest_path).ok())
                .map(|st| match st {
                    IntegrityStatus::Initialized { sha256 } => {
                        format!("Initialized ({}..)", &sha256[..12])
                    }
                    IntegrityStatus::Verified { sha256 } => {
                        format!("Verified ({}..)", &sha256[..12])
                    }
                    IntegrityStatus::Tampered { actual, .. } => {
                        format!("Changed after rebuild ({}..)", &actual[..12])
                    }
                })
                .unwrap_or_else(|| "Unavailable".to_string());
            let service_status = query_service_status()
                .map(|s| s.as_str().to_string())
                .unwrap_or_else(|e| format!("error ({e})"));
            let lsass_ppl = query_lsass_run_as_ppl();
            let sysmon = detect_sysmon_status();
            let rules_summary = format!(
                "{pack_files} rule file(s), {} patterns, ver=0x{:08x}",
                engine.signatures.pattern_count(),
                engine.signatures.effective_rules_version()
            );
            let cache_summary = ScanCache::open(&paths.cache_path)
                .and_then(|c| c.stats())
                .map(|(v, c)| format!("{v} cached verdicts, {c} verified cert hashes"))
                .unwrap_or_else(|_| "Active / in use".to_string());
            let tasks = audit_scheduled_tasks(&default_tasks_dir());
            let tasks_summary = format!(
                "{} parsed, {} high-risk",
                tasks.total_tasks_parsed,
                tasks.alerts.len()
            );
            let _ = tx.send(WorkerMsg::DoctorDone(DoctorSnapshot {
                acl_note: paths.data_dir.display().to_string(),
                integrity,
                service_status,
                lsass_ppl,
                sysmon,
                rules_summary,
                cache_summary,
                tasks_summary,
            }));
        });
    }

    fn drain_worker_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::ScanDone(res) => {
                    self.busy_scan = false;
                    let threats = res
                        .verdicts
                        .iter()
                        .filter(|v| v.severity == Severity::Malicious && !v.excluded)
                        .count();
                    let msg_txt = format!(
                        "Scan finished: {} files in {:.1} ms ({} threats, {} quarantined).",
                        res.verdicts.len(),
                        res.elapsed_ms,
                        threats,
                        res.quarantined
                    );
                    self.last_scan = Some(res);
                    self.refresh_local_stores();
                    self.set_toast(msg_txt, threats > 0);
                }
                WorkerMsg::MemScanDone(res) => {
                    self.busy_mem = false;
                    match res {
                        Ok((rep, ms)) => {
                            let alerts = rep.alerts.len();
                            self.set_toast(
                                format!(
                                    "Memory scan complete: {} processes, {} exec regions, {} alert(s) in {:.1} ms.",
                                    rep.processes_scanned, rep.regions_inspected, alerts, ms
                                ),
                                alerts > 0,
                            );
                            self.last_mem = Some((rep, ms));
                        }
                        Err(e) => self.set_toast(format!("Memory scan failed: {e}"), true),
                    }
                }
                WorkerMsg::PsAuditDone(res) => {
                    self.busy_ps = false;
                    match res {
                        Ok(r) => {
                            self.set_toast(
                                format!(
                                    "Process audit: {} processes ({} alerts), {} Run keys ({} high-risk).",
                                    r.total_procs,
                                    r.proc_alerts.len(),
                                    r.run_entries,
                                    r.run_alerts.len()
                                ),
                                !r.proc_alerts.is_empty() || !r.run_alerts.is_empty(),
                            );
                            self.last_ps = Some(r);
                        }
                        Err(e) => self.set_toast(format!("Process audit failed: {e}"), true),
                    }
                }
                WorkerMsg::NetAuditDone(res) => {
                    self.busy_net = false;
                    match res {
                        Ok(r) => {
                            self.set_toast(
                                format!(
                                    "Network audit: {} TCP rows ({} alerts), {} DNS domains ({} alerts) in {:.1} ms.",
                                    r.conns.len(),
                                    r.tcp_alerts.len(),
                                    r.dns_count,
                                    r.dns_alerts.len(),
                                    r.elapsed_ms
                                ),
                                !r.tcp_alerts.is_empty() || !r.dns_alerts.is_empty(),
                            );
                            self.last_net = Some(r);
                        }
                        Err(e) => self.set_toast(format!("Network audit failed: {e}"), true),
                    }
                }
                WorkerMsg::RulesTestDone(res) => {
                    self.busy_rules = false;
                    match res {
                        Ok(rep) => {
                            let ok = rep.passed;
                            self.set_toast(
                                format!(
                                    "Rule staging test {}: {} files, {} rules, {} clean FPs.",
                                    if ok { "PASSED" } else { "FAILED" },
                                    rep.files_checked,
                                    rep.total_rules,
                                    rep.clean_corpus_fps
                                ),
                                !ok,
                            );
                            self.last_rules_test = Some(rep);
                        }
                        Err(e) => self.set_toast(format!("Rule test error: {e}"), true),
                    }
                }
                WorkerMsg::DoctorDone(snap) => {
                    self.doctor = Some(snap);
                }
                WorkerMsg::RollbackDone(res) => match res {
                    Ok(files) => {
                        self.hub
                            .files_restored
                            .fetch_add(files.len() as u64, Ordering::Relaxed);
                        self.set_toast(
                            format!("Ransomware rollback restored {} document(s).", files.len()),
                            false,
                        );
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
                    self.wfp_status = "ACTIVE (dynamic Ring-0 session; auto-clears on exit)".to_string();
                    self.wfp = Some(b);
                }
                Err(e) => {
                    self.wfp_status = e.clone();
                    return Err(e);
                }
            }
        }
        Ok(self.wfp.as_mut().unwrap())
    }
}

impl Drop for RubberApp {
    fn drop(&mut self) {
        if let Some(s) = self.shields.take() {
            s.stop();
        }
        self.wfp = None;
    }
}

impl eframe::App for RubberApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_worker_messages();

        // Keep live animations & event feed fresh when shields or background tasks are active.
        if self.shields.is_some()
            || self.busy_scan
            || self.busy_mem
            || self.busy_ps
            || self.busy_net
            || self.busy_rules
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        // Left Navigation Sidebar
        egui::SidePanel::left("rubber_sidebar")
            .resizable(false)
            .exact_width(228.0)
            .frame(
                Frame::new()
                    .fill(BG_SIDEBAR)
                    .inner_margin(Margin::symmetric(14, 18))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui);
            });

        // Main Content Viewport
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 20)),
            )
            .show(ctx, |ui| {
                // Toast Banner (auto-dismisses after 8 seconds)
                if let Some((msg, is_err, at)) = self.toast.clone() {
                    if at.elapsed() < Duration::from_secs(8) {
                        let (fill, stroke, fg) = if is_err {
                            (RED_SOFT, RED, RED)
                        } else {
                            (GREEN_SOFT, GREEN, GREEN)
                        };
                        Frame::new()
                            .fill(fill)
                            .stroke(Stroke::new(1.0_f32, stroke))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&msg).color(fg).strong());
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("Dismiss").clicked() {
                                            self.toast = None;
                                        }
                                    });
                                });
                            });
                        ui.add_space(10.0);
                    } else {
                        self.toast = None;
                    }
                }

                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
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
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        // Brand Header with vector Rubber split-shield emblem.
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
            draw_rubber_shield(ui.painter(), rect, self.shields.is_some(), 0.0);
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("RUBBER")
                        .size(19.0)
                        .strong()
                        .color(YELLOW)
                        .extra_letter_spacing(1.4),
                );
                ui.label(RichText::new("User-Mode AV  v1.4.0").size(11.0).color(TEXT_MUTED));
            });
        });

        ui.add_space(14.0);

        // Live Shield Status Pill
        let armed = self.shields.is_some();
        let (pill_bg, pill_fg, pill_txt) = if armed {
            (GREEN_SOFT, GREEN, "SHIELD ARMED")
        } else {
            (YELLOW_SOFT, YELLOW, "SHIELD STANDBY")
        };
        Frame::new()
            .fill(pill_bg)
            .stroke(Stroke::new(1.0_f32, pill_fg))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(dot_r.center(), 4.5, pill_fg);
                    ui.label(RichText::new(pill_txt).size(11.5).strong().color(pill_fg));
                });
            });

        ui.add_space(16.0);
        ui.label(
            RichText::new("PROTECTION SUITE")
                .size(10.5)
                .strong()
                .color(TEXT_MUTED),
        );
        ui.add_space(6.0);

        let nav_items = [
            (Tab::Overview, "Overview"),
            (Tab::Scanner, "Threat Scanner"),
            (Tab::Memory, "Memory & Processes"),
            (Tab::Network, "Network & WFP"),
            (Tab::Ransomware, "Ransomware Guard"),
            (Tab::Quarantine, "Quarantine Vault"),
            (Tab::System, "Doctor, Rules & Sysmon"),
        ];

        for (tab, label) in nav_items {
            let selected = self.tab == tab;
            let bg = if selected { YELLOW_SOFT } else { Color32::TRANSPARENT };
            let fg = if selected { YELLOW } else { TEXT_PRIMARY };
            let stroke = if selected {
                Stroke::new(1.0_f32, Color32::from_rgb(140, 112, 16))
            } else {
                Stroke::NONE
            };

            let resp = Frame::new()
                .fill(bg)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).size(13.5).color(fg).strong());
                        if tab == Tab::Quarantine && !self.quarantine_items.is_empty() {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                badge(ui, &self.quarantine_items.len().to_string(), RED, RED_SOFT);
                            });
                        }
                    });
                })
                .response
                .interact(Sense::click());

            if resp.clicked() {
                self.tab = tab;
                if matches!(tab, Tab::Quarantine | Tab::Ransomware | Tab::System) {
                    self.refresh_local_stores();
                }
            }
            ui.add_space(4.0);
        }

        // Bottom Footer Info
        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            ui.label(
                RichText::new("AGPL-3.0  |  Zero Kernel Driver")
                    .size(10.5)
                    .color(TEXT_MUTED),
            );
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!(
                    "{} patterns  |  {} IP rules",
                    self.engine.signatures.pattern_count(),
                    self.loaded_pack.ip_rules.len()
                ))
                .size(11.0)
                .color(TEXT_MUTED),
            );
        });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let armed = self.shields.is_some();
        let pulse = (self.started_at.elapsed().as_secs_f32() * 2.2).sin() * 0.5 + 0.5;

        // Hero Protection Status Card
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                let (shield_rect, _) = ui.allocate_exact_size(Vec2::splat(84.0), Sense::hover());
                draw_rubber_shield(ui.painter(), shield_rect, armed, pulse);
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if armed {
                            "Real-Time Protection is Active"
                        } else {
                            "Protection is in Standby"
                        })
                        .size(21.0)
                        .strong()
                        .color(if armed { GREEN } else { YELLOW }),
                    );
                    ui.add_space(4.0);
                    let subtitle = if let Some(ref s) = self.shields {
                        format!(
                            "File Shield + Process/Registry Monitor + Ransomware Guard online  |  {}",
                            s.etw_note
                        )
                    } else {
                        "Click 'Arm Protection' to activate real-time file monitoring, process lineage scoring, and ransomware rollback."
                            .to_string()
                    };
                    ui.label(RichText::new(subtitle).size(12.5).color(TEXT_MUTED));
                    ui.add_space(10.0);

                    ui.horizontal_wrapped(|ui| {
                        let btn_text = if armed {
                            "Disarm Protection"
                        } else {
                            "Arm Protection"
                        };
                        let btn_bg = if armed { BG_CARD_ALT } else { YELLOW };
                        let btn_fg = if armed { TEXT_PRIMARY } else { BG_CANVAS };
                        if primary_button(ui, btn_text, btn_bg, btn_fg).clicked() {
                            if armed {
                                self.disarm_protection();
                            } else {
                                self.arm_protection();
                            }
                        }
                        ui.add_space(8.0);
                        ui.add_enabled_ui(!armed, |ui| {
                            ui.checkbox(&mut self.opt_auto_quarantine, "Auto-Quarantine");
                            ui.checkbox(&mut self.opt_ransom_freeze, "Freeze Ransomware");
                            ui.checkbox(&mut self.opt_ransom_rollback, "Auto-Rollback");
                            ui.checkbox(&mut self.opt_wfp_enforce, "WFP Ring-0 IP Block");
                        });
                    });
                });
            });
        });

        ui.add_space(14.0);

        // 6 Live KPI Metric Cards
        let metrics = [
            (
                "FILES SCANNED",
                self.hub.files_scanned.load(Ordering::Relaxed).to_string(),
                TEXT_PRIMARY,
            ),
            (
                "THREATS CAUGHT",
                self.hub.threats_detected.load(Ordering::Relaxed).to_string(),
                RED,
            ),
            (
                "QUARANTINED",
                self.quarantine_items.len().to_string(),
                YELLOW,
            ),
            (
                "BEHAVIOR ALERTS",
                self.hub.behavior_alerts.load(Ordering::Relaxed).to_string(),
                YELLOW,
            ),
            (
                "ROLLBACKS",
                self.hub.files_restored.load(Ordering::Relaxed).to_string(),
                GREEN,
            ),
            (
                "BACKED-UP DOCS",
                self.backup_items.len().to_string(),
                SKY,
            ),
        ];

        ui.columns(6, |cols| {
            for (i, (lbl, val, color)) in metrics.iter().enumerate() {
                card_frame(&mut cols[i], |ui| {
                    ui.label(RichText::new(*lbl).size(10.0).strong().color(TEXT_MUTED));
                    ui.add_space(4.0);
                    ui.label(RichText::new(val).size(24.0).strong().color(*color));
                });
            }
        });

        ui.add_space(14.0);

        // Quick Actions Card
        card_frame(ui, |ui| {
            ui.label(RichText::new("Quick Actions").size(14.5).strong().color(TEXT_PRIMARY));
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if secondary_button(ui, "Quick Scan Downloads").clicked() {
                    if let Some(dl) = default_watch_paths().into_iter().next() {
                        self.scan_target = dl.display().to_string();
                        self.spawn_scan(dl);
                    }
                }
                if secondary_button(ui, "Scan Process Memory").clicked() {
                    self.tab = Tab::Memory;
                    self.spawn_memscan();
                }
                if secondary_button(ui, "Audit Network & DNS").clicked() {
                    self.tab = Tab::Network;
                    self.spawn_net_audit();
                }
                if secondary_button(ui, "Stage-Test Rules").clicked() {
                    self.tab = Tab::System;
                    self.spawn_rules_test();
                }
                if secondary_button(ui, "Refresh Health Doctor").clicked() {
                    self.tab = Tab::System;
                    self.spawn_doctor_refresh();
                }
            });
        });

        ui.add_space(14.0);

        // Protection Modules Status Grid (fills Overview cleanly with live layer posture)
        let layers = [
            (
                "Real-Time File Shield",
                "NTFS MotW, hidden ADS, PE imphash/overlay, LNK/OOXML/PDF/HTML",
                if armed { ("ACTIVE", GREEN, GREEN_SOFT) } else { ("STANDBY", YELLOW, YELLOW_SOFT) },
                Tab::Scanner,
            ),
            (
                "Memory & Process Guard",
                "QueryWorkingSetEx patched-DLL, hollowing/ghosting, unbacked RWX",
                if armed { ("ACTIVE", GREEN, GREEN_SOFT) } else { ("ON-DEMAND", SKY, SKY_SOFT) },
                Tab::Memory,
            ),
            (
                "Network & WFP Ring-0",
                "GetExtendedTcpTable, DNS/DGA cache, FWPM_SESSION_FLAG_DYNAMIC",
                if self.wfp.is_some() { ("RING-0 ON", GREEN, GREEN_SOFT) } else { ("AUDIT READY", SKY, SKY_SOFT) },
                Tab::Network,
            ),
            (
                "Ransomware Recovery",
                "Canary decoys, ~95 extensions, Restart Manager + Kernel-File ETW",
                if armed { ("PROTECTING", GREEN, GREEN_SOFT) } else { ("SNAPSHOTS OK", YELLOW, YELLOW_SOFT) },
                Tab::Ransomware,
            ),
        ];
        ui.columns(2, |cols| {
            for (i, (title, desc, (st_txt, st_fg, st_bg), dest)) in layers.iter().enumerate() {
                let col = &mut cols[i % 2];
                let resp = Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(col, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(*title).size(13.5).strong().color(TEXT_PRIMARY));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                badge(ui, st_txt, *st_fg, *st_bg);
                            });
                        });
                        ui.add_space(3.0);
                        ui.label(RichText::new(*desc).size(11.5).color(TEXT_MUTED));
                    })
                    .response
                    .interact(Sense::click());
                if resp.clicked() {
                    self.tab = *dest;
                }
                col.add_space(8.0);
            }
        });

        ui.add_space(6.0);

        // Live Security Activity Feed
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Live Security Activity")
                        .size(14.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let events = self.hub.recent_events();
                    ui.label(
                        RichText::new(format!("{} event(s)", events.len()))
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                });
            });
            ui.add_space(8.0);
            let events = self.hub.recent_events();
            if events.is_empty() {
                ui.label(
                    RichText::new(
                        "No security events recorded yet. Run a scan or arm Real-Time Protection.",
                    )
                    .color(TEXT_MUTED),
                );
            } else {
                for ev in events.iter().take(25) {
                    let (fg, bg) = severity_colors(&ev.severity);
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, &ev.severity, fg, bg);
                                badge(ui, &ev.kind.to_ascii_uppercase(), TEXT_MUTED, BG_SIDEBAR);
                                ui.label(RichText::new(&ev.title).strong().color(TEXT_PRIMARY));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(&ev.detail).size(11.5).color(TEXT_MUTED));
                                });
                            });
                        });
                    ui.add_space(4.0);
                }
            }
        });
    }

    fn render_scanner(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "On-Demand Threat Scanner",
            "Multi-threaded SHA-256, SIMD patterns, PE imphash/overlay, LNK/OOXML/PDF/HTML, MotW & hidden NTFS ADS scanner.",
        );

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.scan_target)
                    .desired_width((ui.available_width() - 335.0).max(200.0))
                    .hint_text(r"Select or type a file or folder path (e.g. C:\Users\You\Downloads)");
                ui.add(edit);

                if secondary_button(ui, "Browse Folder...").clicked() {
                    if let Some(p) = pick_folder_dialog("Select folder to scan with Rubber") {
                        self.scan_target = p.display().to_string();
                    }
                }
                if secondary_button(ui, "Browse File...").clicked() {
                    if let Some(p) = pick_file_dialog("Select file to scan with Rubber") {
                        self.scan_target = p.display().to_string();
                    }
                }
                let scan_btn = ui.add_enabled(
                    !self.busy_scan,
                    egui::Button::new(
                        RichText::new(if self.busy_scan { "Scanning..." } else { "Scan Now" })
                            .strong()
                            .color(BG_CANVAS),
                    )
                    .fill(YELLOW)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(92.0, 30.0)),
                );
                if scan_btn.clicked() {
                    let p = PathBuf::from(self.scan_target.trim());
                    if p.exists() {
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

        // Extract actions triggered inside result rows so we don't double-borrow `self`.
        let mut quarantine_req: Option<Verdict> = None;
        let mut exclude_req: Option<(String, String)> = None;

        if let Some(ref res) = self.last_scan {
            let mb = res.total_bytes as f64 / (1024.0 * 1024.0);
            let mbs = if res.elapsed_ms > 0.0 {
                mb / (res.elapsed_ms / 1000.0)
            } else {
                0.0
            };
            let mal = res
                .verdicts
                .iter()
                .filter(|v| v.severity == Severity::Malicious && !v.excluded)
                .count();
            let susp = res
                .verdicts
                .iter()
                .filter(|v| v.severity == Severity::Suspicious && !v.excluded)
                .count();

            card_frame(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Results for {}", res.target.display()))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} files ({:.2} MiB) in {:.1} ms ({:.1} MiB/s)  |  Cache: {}  |  Malicious: {}  |  Suspicious: {}  |  Errors: {}",
                                res.verdicts.len(),
                                mb,
                                res.elapsed_ms,
                                mbs,
                                res.cache_hits,
                                mal,
                                susp,
                                res.errors
                            ))
                            .size(11.5)
                            .color(TEXT_MUTED),
                        );
                    });
                });
                ui.add_space(8.0);

                let shown: Vec<&Verdict> = res
                    .verdicts
                    .iter()
                    .filter(|v| self.scan_show_clean || v.severity != Severity::Clean)
                    .take(150)
                    .collect();

                if shown.is_empty() {
                    ui.label(
                        RichText::new("No threats or suspicious files found in this scan.")
                            .color(GREEN)
                            .strong(),
                    );
                } else {
                    for v in shown {
                        let (fg, bg) = severity_colors(v.severity.as_str());
                        Frame::new()
                            .fill(BG_CARD_ALT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    badge(ui, v.severity.as_str(), fg, bg);
                                    badge(ui, &format!("{}/100", v.score), fg, BG_SIDEBAR);
                                    badge(ui, v.file_kind.as_str(), TEXT_MUTED, BG_SIDEBAR);
                                    badge(
                                        ui,
                                        &format!("trust:{}", v.trust.as_str()),
                                        TEXT_MUTED,
                                        BG_SIDEBAR,
                                    );
                                    ui.label(
                                        RichText::new(v.path.display().to_string())
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if v.severity != Severity::Clean && v.path.is_file() {
                                            if ui.small_button("Quarantine").clicked() {
                                                quarantine_req = Some(v.clone());
                                            }
                                            if !v.sha256.is_empty()
                                                && ui.small_button("Exclude Hash").clicked()
                                            {
                                                exclude_req = Some((
                                                    v.sha256.clone(),
                                                    v.path.display().to_string(),
                                                ));
                                            }
                                        }
                                    });
                                });
                                for f in &v.findings {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add_space(12.0);
                                        ui.label(
                                            RichText::new(format!("+{} [{}]", f.score, f.rule_id))
                                                .size(11.5)
                                                .strong()
                                                .color(YELLOW),
                                        );
                                        if let Some(ref m) = f.mitre {
                                            badge(ui, m, SKY, SKY_SOFT);
                                        }
                                        ui.label(
                                            RichText::new(&f.detail).size(11.5).color(TEXT_MUTED),
                                        );
                                    });
                                }
                            });
                        ui.add_space(5.0);
                    }
                }
            });
        }

        if let Some(verdict) = quarantine_req {
            if let Some(ref qv) = self.shared_vault {
                match qv.quarantine_file(&verdict.path, &verdict) {
                    Ok(rec) => {
                        self.hub.files_quarantined.fetch_add(1, Ordering::Relaxed);
                        self.refresh_local_stores();
                        self.set_toast(
                            format!("Quarantined '{}' (id={}).", verdict.path.display(), rec.id),
                            false,
                        );
                    }
                    Err(e) => self.set_toast(format!("Quarantine failed: {e}"), true),
                }
            }
        }
        if let Some((sha, note)) = exclude_req {
            if let Ok(digest) = parse_sha256_hex(&sha) {
                match ExclusionStore::open(&self.paths.exclusions_path)
                    .and_then(|s| s.add_hash(digest, &note))
                {
                    Ok(_) => {
                        self.refresh_local_stores();
                        self.set_toast(format!("Excluded SHA-256 {}..", &sha[..16]), false);
                    }
                    Err(e) => self.set_toast(format!("Exclusion failed: {e}"), true),
                }
            }
        }
    }

    fn render_memory(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "Memory & Process Inspector",
            "Non-admin QueryWorkingSetEx patched-DLL check (AMSI/ETW bypasses), hollowing/herpaderping/ghosting, unbacked RWX PE, thread-start, and process lineage audit.",
        );

        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.busy_mem,
                        egui::Button::new(
                            RichText::new(if self.busy_mem {
                                "Scanning Memory..."
                            } else {
                                "Scan Process Memory"
                            })
                            .strong()
                            .color(BG_CANVAS),
                        )
                        .fill(YELLOW)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(155.0, 30.0)),
                    )
                    .clicked()
                {
                    self.spawn_memscan();
                }
                ui.checkbox(&mut self.mem_include_jit, "Include JIT Browsers/Runtimes");
                ui.separator();
                if ui
                    .add_enabled(
                        !self.busy_ps,
                        egui::Button::new(if self.busy_ps {
                            "Auditing Processes..."
                        } else {
                            "Audit Processes & HKCU Run Keys"
                        })
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(200.0, 30.0)),
                    )
                    .clicked()
                {
                    self.spawn_ps_audit();
                }
                if self.busy_mem || self.busy_ps {
                    ui.spinner();
                }
            });
        });

        ui.add_space(12.0);

        // Memory Scan Results Card
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("User-Mode Process Memory Scan")
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            if let Some((ref rep, ms)) = self.last_mem {
                ui.label(
                    RichText::new(format!(
                        "Scanned {} processes (skipped {})  |  Private exec regions: {}  |  Alerts: {}  |  {:.1} ms",
                        rep.processes_scanned,
                        rep.processes_skipped,
                        rep.regions_inspected,
                        rep.alerts.len(),
                        ms
                    ))
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                if rep.alerts.is_empty() {
                    ui.label(
                        RichText::new("All scanned processes are clean (zero unbacked PE, hollowing, or patched OS DLLs).")
                            .color(GREEN),
                    );
                } else {
                    for a in &rep.alerts {
                        let (fg, bg) = severity_colors(a.severity.as_str());
                        Frame::new()
                            .fill(BG_CARD_ALT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    badge(ui, a.severity.as_str(), fg, bg);
                                    badge(ui, &format!("{}/100", a.score), fg, BG_SIDEBAR);
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  (pid={}, exec_regions={})",
                                            a.exe_name, a.pid, a.regions_scanned
                                        ))
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                    );
                                });
                                for f in &a.findings {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add_space(12.0);
                                        ui.label(
                                            RichText::new(format!("+{} [{}]", f.score, f.rule_id))
                                                .size(11.5)
                                                .strong()
                                                .color(YELLOW),
                                        );
                                        if let Some(ref m) = f.mitre {
                                            badge(ui, m, SKY, SKY_SOFT);
                                        }
                                        ui.label(RichText::new(&f.detail).size(11.5).color(TEXT_MUTED));
                                    });
                                }
                            });
                        ui.add_space(4.0);
                    }
                }
            } else {
                ui.label(RichText::new("Click 'Scan Process Memory' to run a live memory audit.").color(TEXT_MUTED));
            }
        });

        ui.add_space(12.0);

        // Process & Registry Persistence Results Card
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("Process Command-Line & HKCU Persistence Audit")
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            if let Some(ref ps) = self.last_ps {
                ui.label(
                    RichText::new(format!(
                        "Live processes: {} (Alerts: {})  |  HKCU Run keys: {} (High-risk: {})  |  {:.1} ms",
                        ps.total_procs,
                        ps.proc_alerts.len(),
                        ps.run_entries,
                        ps.run_alerts.len(),
                        ps.elapsed_ms
                    ))
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                ui.add_space(6.0);
                if ps.proc_alerts.is_empty() && ps.run_alerts.is_empty() {
                    ui.label(RichText::new("No suspicious processes or high-risk autorun keys detected.").color(GREEN));
                } else {
                    for a in ps.proc_alerts.iter().chain(ps.run_alerts.iter()) {
                        let (fg, bg) = severity_colors(a.severity.as_str());
                        Frame::new()
                            .fill(BG_CARD_ALT)
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    badge(ui, a.severity.as_str(), fg, bg);
                                    ui.label(RichText::new(&a.subject).strong().color(TEXT_PRIMARY));
                                });
                                if !a.detail_line.is_empty() {
                                    ui.label(
                                        RichText::new(&a.detail_line)
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(TEXT_MUTED),
                                    );
                                }
                            });
                        ui.add_space(4.0);
                    }
                }
            } else {
                ui.label(RichText::new("Click 'Audit Processes & HKCU Run Keys' to inspect running processes.").color(TEXT_MUTED));
            }
        });
    }

    fn render_network(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "Network, DNS & Dynamic WFP Containment",
            "Live IPv4 TCP process attribution, Windows DNS cache DGA detection, and crash-safe FWPM_SESSION_FLAG_DYNAMIC Ring-0 blocking.",
        );

        // WFP Dynamic Containment Control Card
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Dynamic Ring-0 WFP Containment (fwpuclnt.dll)")
                        .size(14.5)
                        .strong()
                        .color(YELLOW),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(&self.wfp_status).size(11.5).color(TEXT_MUTED));
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.wfp_ip_input)
                        .desired_width(170.0)
                        .hint_text("Remote IPv4 (e.g. 198.51.100.250)"),
                );
                if secondary_button(ui, "Block IP (Ring-0)").clicked() {
                    let s = self.wfp_ip_input.trim().to_string();
                    match s.parse::<Ipv4Addr>() {
                        Ok(ip) => match self
                            .ensure_wfp()
                            .and_then(|b| b.block_remote_ipv4(ip, "UI dynamic block"))
                        {
                            Ok(id) => {
                                self.wfp_ip_input.clear();
                                self.set_toast(format!("WFP Ring-0 blocked {ip} (filter id={id})."), false);
                            }
                            Err(e) => self.set_toast(e, true),
                        },
                        Err(_) => self.set_toast("Enter a valid IPv4 address.", true),
                    }
                }
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.wfp_app_input)
                        .desired_width(240.0)
                        .hint_text(r"Executable path to network-isolate"),
                );
                if secondary_button(ui, "Browse...").clicked() {
                    if let Some(p) = pick_file_dialog("Select executable to isolate via WFP") {
                        self.wfp_app_input = p.display().to_string();
                    }
                }
                if secondary_button(ui, "Isolate App").clicked() {
                    let p = PathBuf::from(self.wfp_app_input.trim());
                    match self
                        .ensure_wfp()
                        .and_then(|b| b.isolate_app(&p, "UI dynamic isolation"))
                    {
                        Ok(id) => {
                            self.wfp_app_input.clear();
                            self.set_toast(
                                format!("WFP Ring-0 isolated '{}' (id={id}).", p.display()),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            });

            let active_rules: Vec<WfpRuleRecord> = self
                .wfp
                .as_ref()
                .map(|b| b.active_rules())
                .unwrap_or_default();
            if !active_rules.is_empty() {
                ui.add_space(8.0);
                let mut unblock_id = None;
                for r in active_rules {
                    ui.horizontal(|ui| {
                        badge(ui, r.kind.to_ascii_uppercase().as_str(), RED, RED_SOFT);
                        ui.label(
                            RichText::new(format!("{}  (id={})", r.target, r.filter_id))
                                .font(FontId::new(12.0, FontFamily::Monospace)),
                        );
                        if ui.small_button("Release").clicked() {
                            unblock_id = Some(r.filter_id);
                        }
                    });
                }
                if let Some(id) = unblock_id {
                    if let Some(ref mut b) = self.wfp {
                        let _ = b.unblock(id);
                        self.set_toast(format!("Released WFP filter id={id}."), false);
                    }
                }
            }
        });

        ui.add_space(12.0);

        // Live TCP & DNS Audit Card
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.busy_net,
                        egui::Button::new(
                            RichText::new(if self.busy_net {
                                "Auditing..."
                            } else {
                                "Audit TCP & DNS Cache"
                            })
                            .strong()
                            .color(BG_CANVAS),
                        )
                        .fill(YELLOW)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(165.0, 30.0)),
                    )
                    .clicked()
                {
                    self.spawn_net_audit();
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.net_filter)
                        .desired_width(220.0)
                        .hint_text("Filter by process or IP..."),
                );
                ui.checkbox(&mut self.net_show_clean, "Show Clean TCP Rows");
                if self.busy_net {
                    ui.spinner();
                }
            });

            ui.add_space(8.0);
            let mut isolate_req: Option<PathBuf> = None;

            if let Some(ref net) = self.last_net {
                ui.label(
                    RichText::new(format!(
                        "Active IPv4 TCP rows: {} (Alerts: {})  |  Cached DNS domains: {} (Alerts: {})  |  {:.1} ms",
                        net.conns.len(),
                        net.tcp_alerts.len(),
                        net.dns_count,
                        net.dns_alerts.len(),
                        net.elapsed_ms
                    ))
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                for a in &net.tcp_alerts {
                    let (fg, bg) = severity_colors(a.severity.as_str());
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, a.severity.as_str(), fg, bg);
                                ui.label(
                                    RichText::new(format!(
                                        "{} (pid={}) -> {}:{} ({})",
                                        a.connection.exe_name,
                                        a.connection.pid,
                                        a.connection.remote_ip,
                                        a.connection.remote_port,
                                        a.connection.state
                                    ))
                                    .strong(),
                                );
                                if let Some(ref img) = a.connection.image_path {
                                    if ui.small_button("WFP Isolate").clicked() {
                                        isolate_req = Some(PathBuf::from(img));
                                    }
                                }
                            });
                        });
                    ui.add_space(4.0);
                }

                for d in &net.dns_alerts {
                    let (fg, bg) = severity_colors(d.severity.as_str());
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, "DNS", fg, bg);
                                ui.label(RichText::new(&d.domain).strong());
                            });
                        });
                    ui.add_space(4.0);
                }

                if self.net_show_clean {
                    let q = self.net_filter.to_ascii_lowercase();
                    for c in net
                        .conns
                        .iter()
                        .filter(|c| {
                            !c.remote_ip.is_unspecified()
                                && (q.is_empty()
                                    || c.exe_name.to_ascii_lowercase().contains(&q)
                                    || c.remote_ip.to_string().contains(&q))
                        })
                        .take(100)
                    {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{:<22} pid={:<6} {}:{} -> {}:{}  [{}]",
                                    c.exe_name,
                                    c.pid,
                                    c.local_ip,
                                    c.local_port,
                                    c.remote_ip,
                                    c.remote_port,
                                    c.state
                                ))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(TEXT_MUTED),
                            );
                        });
                    }
                } else if net.tcp_alerts.is_empty() && net.dns_alerts.is_empty() {
                    ui.label(
                        RichText::new(
                            "Zero suspicious TCP connections or DGA domains found. Toggle 'Show Clean TCP Rows' to inspect all sockets.",
                        )
                        .color(GREEN),
                    );
                }
            } else {
                ui.label(RichText::new("Click 'Audit TCP & DNS Cache' to inspect live host network activity.").color(TEXT_MUTED));
            }

            if let Some(exe) = isolate_req {
                match self
                    .ensure_wfp()
                    .and_then(|b| b.isolate_app(&exe, "UI socket isolation"))
                {
                    Ok(id) => self.set_toast(format!("WFP isolated '{}' (id={id}).", exe.display()), false),
                    Err(e) => self.set_toast(e, true),
                }
            }
        });
    }

    fn render_ransomware(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "Ransomware Guard & Document Recovery",
            "Hidden canary tripwires, ~95 monitored user extensions, compressed redb snapshots, Restart Manager + Kernel-File ETW freeze, and automatic rollback.",
        );

        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let dirs = default_protected_user_dirs();
                ui.label(
                    RichText::new(format!("Protected Folders ({}):", dirs.len()))
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                for d in &dirs {
                    badge(ui, &d.display().to_string(), YELLOW, YELLOW_SOFT);
                }
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, "Rollback Damaged / Deleted Files", YELLOW, BG_CANVAS).clicked()
                {
                    if let Some(bv) = self.shared_backup.clone() {
                        let tx = self.tx.clone();
                        thread::spawn(move || {
                            let _ = tx.send(WorkerMsg::RollbackDone(bv.rollback_all(None)));
                        });
                    } else if self.paths.backup_dir.join("recovery.redb").exists() {
                        let bdir = self.paths.backup_dir.clone();
                        let tx = self.tx.clone();
                        thread::spawn(move || {
                            let res = BackupVault::open(&bdir).and_then(|b| b.rollback_all(None));
                            let _ = tx.send(WorkerMsg::RollbackDone(res));
                        });
                    } else {
                        self.set_toast("No recovery snapshots exist yet. Arm Protection first.", true);
                    }
                }
                if secondary_button(ui, "Refresh Snapshot List").clicked() {
                    self.refresh_local_stores();
                }
            });
        });

        ui.add_space(12.0);

        card_frame(ui, |ui| {
            ui.label(
                RichText::new(format!("Backed-Up User Documents ({})", self.backup_items.len()))
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);
            if self.backup_items.is_empty() {
                ui.label(
                    RichText::new("No document snapshots stored yet. Arm Real-Time Protection on Overview to create compressed baselines.")
                        .color(TEXT_MUTED),
                );
            } else {
                for b in self.backup_items.iter().take(100) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(b.original_path.display().to_string())
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{:.1} KiB  |  entropy {:.2}",
                                    b.file_size as f64 / 1024.0,
                                    b.baseline_entropy
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                        });
                    });
                }
                if self.backup_items.len() > 100 {
                    ui.label(
                        RichText::new(format!("... and {} more backed-up files.", self.backup_items.len() - 100))
                            .color(TEXT_MUTED),
                    );
                }
            }
        });
    }

    fn render_quarantine(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "Encrypted Quarantine Vault",
            "Isolated threats encrypted at rest with ChaCha20-Poly1305 AEAD and a DPAPI-sealed master key.",
        );

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                if secondary_button(ui, "Refresh Vault").clicked() {
                    self.refresh_local_stores();
                }
                if secondary_button(ui, "Purge Older Than 30 Days").clicked() {
                    if let Some(ref qv) = self.shared_vault {
                        match qv.purge_expired(DEFAULT_RETENTION_SECS) {
                            Ok(n) => {
                                self.refresh_local_stores();
                                self.set_toast(format!("Purged {n} expired quarantine item(s)."), false);
                            }
                            Err(e) => self.set_toast(format!("Purge failed: {e}"), true),
                        }
                    }
                }
            });
            ui.add_space(10.0);

            if self.quarantine_items.is_empty() {
                ui.label(RichText::new("Quarantine vault is empty.").color(GREEN));
            } else {
                let mut restore_id: Option<String> = None;
                let mut delete_id: Option<String> = None;

                for rec in &self.quarantine_items {
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, &format!("{}/100", rec.score), RED, RED_SOFT);
                                ui.label(
                                    RichText::new(rec.original_path.display().to_string())
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Delete").clicked() {
                                        delete_id = Some(rec.id.clone());
                                    }
                                    if ui.small_button("Restore + Exclude").clicked() {
                                        restore_id = Some(rec.id.clone());
                                    }
                                });
                            });
                            ui.label(
                                RichText::new(format!(
                                    "ID: {}  |  Reason: {}  |  SHA-256: {}..",
                                    rec.id,
                                    rec.reason,
                                    &rec.sha256_hex()[..20]
                                ))
                                .size(11.0)
                                .color(TEXT_MUTED),
                            );
                        });
                    ui.add_space(5.0);
                }

                if let Some(id) = restore_id {
                    if let Some(ref qv) = self.shared_vault {
                        let excl = ExclusionStore::open(&self.paths.exclusions_path).ok();
                        match qv.restore(&id, None, false, excl.as_ref(), true) {
                            Ok((dest, _)) => {
                                self.refresh_local_stores();
                                self.set_toast(format!("Restored to '{}' and added SHA-256 exclusion.", dest.display()), false);
                            }
                            Err(e) => self.set_toast(format!("Restore failed: {e}"), true),
                        }
                    }
                }
                if let Some(id) = delete_id {
                    if let Some(ref qv) = self.shared_vault {
                        match qv.delete(&id) {
                            Ok(_) => {
                                self.refresh_local_stores();
                                self.set_toast(format!("Permanently deleted quarantine {id}."), false);
                            }
                            Err(e) => self.set_toast(format!("Delete failed: {e}"), true),
                        }
                    }
                }
            }
        });
    }

    fn render_system(&mut self, ui: &mut egui::Ui) {
        section_header(
            ui,
            "System Doctor, Rules Staging & Sysmon Co-Pilot",
            "Security posture checks, NTFS ACL hardening, pre-activation rule testing, exclusions, and Sysmon Event 27 PE-block XML.",
        );

        // Health Doctor Card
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
                    if secondary_button(ui, "Refresh Doctor").clicked() {
                        self.spawn_doctor_refresh();
                    }
                });
            });
            ui.add_space(8.0);
            if let Some(ref doc) = self.doctor {
                let rows = [
                    ("Data Directory", doc.acl_note.as_str(), TEXT_PRIMARY),
                    ("Binary Integrity", doc.integrity.as_str(), SKY),
                    ("Windows Service", doc.service_status.as_str(), TEXT_PRIMARY),
                    (
                        "LSASS PPL (RunAsPPL)",
                        if doc.lsass_ppl { "ENABLED (RunAsPPL=1)" } else { "Disabled (enable RunAsPPL=1 recommended)" },
                        if doc.lsass_ppl { GREEN } else { YELLOW },
                    ),
                    (
                        "Sysmon Co-Pilot",
                        doc.sysmon.as_str(),
                        if doc.sysmon == SysmonStatus::Running { GREEN } else { YELLOW },
                    ),
                    ("Active Rules", doc.rules_summary.as_str(), TEXT_PRIMARY),
                    ("Verdict Cache", doc.cache_summary.as_str(), TEXT_MUTED),
                    ("Scheduled Tasks", doc.tasks_summary.as_str(), TEXT_MUTED),
                ];
                for (k, v, col) in rows {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{k:<22}")).strong().color(TEXT_MUTED));
                        ui.label(RichText::new(v).color(col));
                    });
                }
            } else {
                ui.spinner();
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if secondary_button(
                    ui,
                    if self.show_sysmon_xml {
                        "Hide Sysmon Event 27 XML"
                    } else {
                        "Show Sysmon Event 27 PE-Block XML"
                    },
                )
                .clicked()
                {
                    self.show_sysmon_xml = !self.show_sysmon_xml;
                }
                if secondary_button(ui, "Copy Sysmon XML").clicked() {
                    ui.ctx().copy_text(generate_sysmon_config_xml().to_string());
                    self.set_toast("Copied Sysmon Event 27 XML config to clipboard.", false);
                }
            });
            if self.show_sysmon_xml {
                ui.add_space(6.0);
                let mut xml = generate_sysmon_config_xml().to_string();
                egui::ScrollArea::vertical()
                    .max_height(200.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut xml)
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .desired_width(f32::INFINITY)
                                .interactive(false),
                        );
                    });
            }
        });

        ui.add_space(12.0);

        // Rule Staging Smoke Test Card
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("External Rules Pre-Activation Smoke Test").size(14.5).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.busy_rules,
                            egui::Button::new(RichText::new("Run `rules test`").strong().color(BG_CANVAS))
                                .fill(YELLOW)
                                .corner_radius(CornerRadius::same(7)),
                        )
                        .clicked()
                    {
                        self.spawn_rules_test();
                    }
                });
            });
            if let Some(ref rep) = self.last_rules_test {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if rep.passed {
                        badge(ui, "PASS", GREEN, GREEN_SOFT);
                    } else {
                        badge(ui, "FAIL", RED, RED_SOFT);
                    }
                    ui.label(format!(
                        "Files: {}  |  Rules: {}  |  Clean FPs: {}  |  Synthetic Detected: {}",
                        rep.files_checked, rep.total_rules, rep.clean_corpus_fps, rep.synthetic_detected
                    ));
                });
                for w in &rep.warnings {
                    ui.label(RichText::new(format!("Warning: {w}")).color(RED));
                }
            }
        });

        ui.add_space(12.0);

        // Exclusions Manager Card
        card_frame(ui, |ui| {
            ui.label(RichText::new("Exclusions Manager").size(14.5).strong());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.excl_path_input)
                        .desired_width(280.0)
                        .hint_text(r"Trusted directory path (drive roots rejected)"),
                );
                if secondary_button(ui, "Add Path").clicked() {
                    let p = PathBuf::from(self.excl_path_input.trim());
                    match ExclusionStore::open(&self.paths.exclusions_path)
                        .and_then(|s| s.add_path(&p, "Added via UI"))
                    {
                        Ok(_) => {
                            self.excl_path_input.clear();
                            self.refresh_local_stores();
                            self.set_toast("Path exclusion added.", false);
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.excl_hash_input)
                        .desired_width(220.0)
                        .hint_text("64-char SHA-256 hash"),
                );
                if secondary_button(ui, "Add Hash").clicked() {
                    match parse_sha256_hex(self.excl_hash_input.trim()).and_then(|d| {
                        ExclusionStore::open(&self.paths.exclusions_path)
                            .and_then(|s| s.add_hash(d, "Added via UI"))
                    }) {
                        Ok(_) => {
                            self.excl_hash_input.clear();
                            self.refresh_local_stores();
                            self.set_toast("SHA-256 hash exclusion added.", false);
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            });

            ui.add_space(8.0);
            let mut remove_path: Option<String> = None;
            let mut remove_hash: Option<String> = None;
            for (p, note) in &self.exclusions.paths {
                ui.horizontal(|ui| {
                    badge(ui, "PATH", YELLOW, YELLOW_SOFT);
                    ui.label(
                        RichText::new(format!("{p}  ({note})"))
                            .font(FontId::new(11.5, FontFamily::Monospace)),
                    );
                    if ui.small_button("Remove").clicked() {
                        remove_path = Some(p.clone());
                    }
                });
            }
            for (h, note) in &self.exclusions.hashes {
                ui.horizontal(|ui| {
                    badge(ui, "SHA256", SKY, SKY_SOFT);
                    ui.label(
                        RichText::new(format!("{}..  ({note})", &h[..20.min(h.len())]))
                            .font(FontId::new(11.5, FontFamily::Monospace)),
                    );
                    if ui.small_button("Remove").clicked() {
                        remove_hash = Some(h.clone());
                    }
                });
            }
            if let Some(p) = remove_path {
                let _ = ExclusionStore::open(&self.paths.exclusions_path)
                    .and_then(|s| s.remove_path(Path::new(&p)));
                self.refresh_local_stores();
            }
            if let Some(h) = remove_hash {
                if let Ok(d) = parse_sha256_hex(&h) {
                    let _ = ExclusionStore::open(&self.paths.exclusions_path)
                        .and_then(|s| s.remove_hash(&d));
                    self.refresh_local_stores();
                }
            }
        });
    }
}

fn configure_rubber_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(10, 12, 17);
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 46, 64);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, YELLOW);
    visuals.widgets.active.bg_fill = YELLOW_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, YELLOW);
    visuals.selection.bg_fill = YELLOW_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, YELLOW);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    ctx.set_style(style);
}

fn card_frame(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn section_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(20.0).strong().color(TEXT_PRIMARY));
    ui.label(RichText::new(subtitle).size(12.0).color(TEXT_MUTED));
    ui.add_space(12.0);
}

fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(fg));
        });
}

fn primary_button(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).strong().color(fg))
            .fill(bg)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(120.0, 32.0)),
    )
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(TEXT_PRIMARY))
            .fill(BG_CARD_ALT)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

fn severity_colors(sev: &str) -> (Color32, Color32) {
    match sev {
        "MALICIOUS" => (RED, RED_SOFT),
        "SUSPICIOUS" => (YELLOW, YELLOW_SOFT),
        "CLEAN" => (GREEN, GREEN_SOFT),
        _ => (SKY, SKY_SOFT),
    }
}

/// Draws Rubber's geometric split-shield emblem cleanly at any DPI using `egui::Painter`.
fn draw_rubber_shield(painter: &egui::Painter, rect: Rect, armed: bool, pulse: f32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.44;
    let accent = if armed { GREEN } else { YELLOW };

    if armed {
        let glow_alpha = (22.0 + pulse * 30.0) as u8;
        painter.circle_filled(
            c,
            r * (1.12 + pulse * 0.08),
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), glow_alpha),
        );
    }

    let pts = vec![
        Pos2::new(c.x, c.y - r),
        Pos2::new(c.x + r * 0.82, c.y - r * 0.56),
        Pos2::new(c.x + r * 0.68, c.y + r * 0.34),
        Pos2::new(c.x, c.y + r),
        Pos2::new(c.x - r * 0.68, c.y + r * 0.34),
        Pos2::new(c.x - r * 0.82, c.y - r * 0.56),
    ];
    painter.add(egui::Shape::convex_polygon(
        pts.clone(),
        Color32::from_rgb(20, 24, 34),
        Stroke::new(2.4_f32, YELLOW),
    ));

    // Left solid yellow half (mirroring Rubber's split-shield brand icon).
    let left_half = vec![
        Pos2::new(c.x, c.y - r * 0.78),
        Pos2::new(c.x, c.y + r * 0.78),
        Pos2::new(c.x - r * 0.52, c.y + r * 0.25),
        Pos2::new(c.x - r * 0.62, c.y - r * 0.44),
    ];
    painter.add(egui::Shape::convex_polygon(left_half, YELLOW, Stroke::NONE));

    // Status checkmark or ring on right half.
    if armed {
        let p1 = Pos2::new(c.x + r * 0.14, c.y + r * 0.02);
        let p2 = Pos2::new(c.x + r * 0.30, c.y + r * 0.20);
        let p3 = Pos2::new(c.x + r * 0.56, c.y - r * 0.20);
        painter.line_segment([p1, p2], Stroke::new(2.5_f32, GREEN));
        painter.line_segment([p2, p3], Stroke::new(2.5_f32, GREEN));
    }
}

/// Opens a native Windows Explorer folder picker dialog (`SHBrowseForFolderW`).
#[cfg(windows)]
pub fn pick_folder_dialog(title: &str) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::mem::zeroed;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
    };
    use windows_sys::Win32::UI::Shell::{
        SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS,
        BROWSEINFOW,
    };

    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let mut display_buf = [0u16; 260];
    let mut bi: BROWSEINFOW = unsafe { zeroed() };
    bi.pszDisplayName = display_buf.as_mut_ptr();
    bi.lpszTitle = wide_title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    let hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) };
    let pidl = unsafe { SHBrowseForFolderW(&mut bi) };
    let mut out = None;
    if !pidl.is_null() {
        let mut path_buf = [0u16; 1024];
        if unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) } != 0 {
            let end = path_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(path_buf.len());
            out = Some(PathBuf::from(OsString::from_wide(&path_buf[..end])));
        }
        unsafe { CoTaskMemFree(pidl as *const _) };
    }
    if hr >= 0 {
        unsafe { CoUninitialize() };
    }
    out
}

#[cfg(not(windows))]
pub fn pick_folder_dialog(_title: &str) -> Option<PathBuf> {
    None
}

/// Opens a native Windows File Open dialog (`GetOpenFileNameW`).
#[cfg(windows)]
pub fn pick_file_dialog(title: &str) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let filter: Vec<u16> = "All Files (*.*)\0*.*\0\0".encode_utf16().collect();
    let mut file_buf = [0u16; 1024];

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = wide_title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        Some(PathBuf::from(OsString::from_wide(&file_buf[..end])))
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn pick_file_dialog(_title: &str) -> Option<PathBuf> {
    None
}
