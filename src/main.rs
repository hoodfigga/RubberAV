use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rubber::behavior::{read_hkcu_run_values, HKCU_RUN_KEYS};
use rubber::exclusions::parse_sha256_hex;
use rubber::signatures::{decode_eicar_for_test, decode_synthetic_marker_for_test};
use rubber::{
    audit_scheduled_tasks, default_protected_user_dirs, default_tasks_dir, default_watch_paths,
    detect_sysmon_status, enable_process_self_protection, evaluate_connection, evaluate_domain,
    evaluate_persistence_entry, evaluate_process, generate_rule_keypair, generate_sysmon_config_xml,
    harden_all_process_threads, harden_directory_acl, harden_readonly_public_dir, install_service,
    launch_desktop_app, load_rules_dir, query_lsass_run_as_ppl, query_service_status,
    run_as_windows_service, scan_process_memory, service_data_dir, service_status_dir,
    service_status_path, sign_rules_file, snapshot_dns_cache, snapshot_processes,
    snapshot_tcp_connections, start_dashboard, start_dashboard_with_stores, start_etw_sensor,
    start_service, stop_service, test_rules_dir, uninstall_service, update_open_threat_feeds,
    verify_or_seal_binary_integrity, verify_rules_file, AppPaths, BackupVault, BehaviorConfig,
    BehaviorMonitor, EventHub, ExclusionSnapshot, ExclusionStore, Finding, HashFeedDb,
    IntegrityStatus, LoadedRulePack, PersistenceEntry, QuarantineVault, RansomwareConfig,
    RansomwareGuard, RealtimeShield, ScanCache, ScanConfig, ScanEngine, ServiceRuntimeStatus,
    Severity, ShieldEvent, TrustStatus, WatchConfig, WfpBlocker, DEFAULT_RETENTION_SECS,
};

static CTRL_C_PRESSED: AtomicBool = AtomicBool::new(false);

enum CmdErr {
    Usage(String),
    Fail(String),
}

impl From<String> for CmdErr {
    fn from(s: String) -> Self {
        Self::Fail(s)
    }
}

type CmdResult = Result<ExitCode, CmdErr>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let res: CmdResult = match args.first().map(String::as_str) {
        None => run_desktop_app(&[]),
        Some("app" | "gui") => run_desktop_app(rest),
        Some("protect") => run_protect(rest),
        Some("scan") => run_scan(rest),
        Some("watch") => run_watch(rest),
        Some("monitor") => run_monitor(rest),
        Some("ps") => run_ps_audit(rest),
        Some("memscan") => run_memscan(rest),
        Some("net") => run_net_audit(rest),
        Some("wfp") => run_wfp(rest),
        Some("sysmon") => run_sysmon(rest),
        Some("tasks") => run_tasks_audit(rest),
        Some("rules") => run_rules(rest),
        Some("service") => run_service(rest),
        Some("quarantine") => run_quarantine(rest),
        Some("recover") => run_recover(rest),
        Some("exclude") => run_exclude(rest),
        Some("ui") => run_ui(rest),
        Some("doctor") => run_doctor(rest),
        Some("selftest") => Ok(run_selftest()),
        Some(other) => {
            eprintln!("Unknown subcommand '{other}'.");
            print_usage();
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(code) => code,
        Err(CmdErr::Usage(m)) => {
            eprintln!("{m}");
            ExitCode::from(2)
        }
        Err(CmdErr::Fail(m)) => {
            eprintln!("{m}");
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    println!(
        "RubberAV v1.4.0 (Open-source user-mode Windows antivirus)\n\
         Usage:\n  \
           rubber [app] [--arm] [--show]  (default when double-clicked: launch in system tray; --show opens window immediately)\n  \
           rubber protect [watch_dirs...] [--ransom-dir <dir>] [--quarantine] [--freeze]\n                     [--no-rollback] [--terminate] [--wfp-block] [--rules <dir>] [--pubkey <file>] [--ui [port]] [--json]\n  \
           rubber scan <path> [--quarantine] [--rules <dir>] [--pubkey <file>] [--json] [--all]\n                     [--threads N] [--max-depth N] [--no-archives] [--cache <path> | --no-cache]\n                     [--no-verify] [--vault <dir>] [--exclusions <path>]\n  \
           rubber watch [dir1 dir2 ...] [--quarantine] [--debounce-ms N] [--no-recursive] [--json] [--all]\n  \
           rubber monitor [--interval-ms N] [--terminate] [--audit-existing] [--no-registry] [--json]\n  \
           rubber ps [--json] [--all]\n  \
           rubber memscan [--pid <pid>] [--include-jit] [--rules <dir>] [--json]\n  \
           rubber net [--json] [--all] [--rules <dir>]\n  \
           rubber wfp <block-ip <ipv4> | isolate-app <exe_path>> (dynamic Ring-0 session; Ctrl+C releases)\n  \
           rubber sysmon <status | config>\n  \
           rubber tasks [--dir <path>] [--json]\n  \
           rubber rules <list | update [--abusech-key <key>] | test [dir] [--pubkey <pub>] | keygen <dir> | sign <file> --key <priv> | verify <file> --pubkey <pub> | import-csv <file> [--source <name>]>\n  \
           rubber service <status | install | uninstall | start | stop | run>\n  \
           rubber recover <list | rollback [dir]> [--backup-dir <dir>]\n  \
           rubber quarantine <list | restore <id> [--to <path>] [--no-exclude] | delete <id> | purge [--days N]>\n  \
           rubber exclude <list | add-path <path> | add-hash <sha256> | remove <path_or_sha256>>\n  \
           rubber ui [--port 17890]\n  \
           rubber doctor [--harden]\n  \
           rubber selftest"
    );
}

fn paths_for_dir(data_dir: PathBuf) -> AppPaths {
    AppPaths {
        cache_path: data_dir.join("cache.redb"),
        vault_dir: data_dir.join("quarantine"),
        backup_dir: data_dir.join("recovery"),
        exclusions_path: data_dir.join("exclusions.redb"),
        rules_dir: data_dir.join("rules"),
        feed_db_path: data_dir.join("rules_hashes.redb"),
        manifest_path: data_dir.join("integrity.manifest"),
        data_dir,
    }
}

fn default_paths() -> AppPaths {
    let data_dir = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("Rubber");
    paths_for_dir(data_dir)
}

/// Enumerates real user profile directories under `C:\Users\*` for the `LOCAL SYSTEM` service
/// (since `LOCAL SYSTEM`'s own `%USERPROFILE%` points to `systemprofile`, not real desktop users).
fn all_user_service_dirs() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut watch_dirs, mut ransom_dirs) = (Vec::new(), Vec::new());
    let users_root = PathBuf::from(r"C:\Users");
    if let Ok(rd) = std::fs::read_dir(&users_root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if ent.file_type().map(|t| !t.is_dir() || t.is_symlink()).unwrap_or(true) {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(name.as_str(), "default" | "default user" | "all users") {
                continue;
            }
            if name == "public" {
                watch_dirs.push(p);
                continue;
            }
            for sub in [
                "Downloads",
                "Desktop",
                r"AppData\Local\Temp",
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            ] {
                let d = p.join(sub);
                if d.is_dir() && !rubber::util::has_symlink_or_junction_in_ancestry(&d) {
                    watch_dirs.push(d);
                }
            }
            for sub in ["Documents", "Desktop", "Pictures"] {
                let d = p.join(sub);
                if d.is_dir() && !rubber::util::has_symlink_or_junction_in_ancestry(&d) {
                    ransom_dirs.push(d);
                }
            }
        }
    }
    for global_dir in [
        r"C:\Windows\Temp",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    ] {
        let p = PathBuf::from(global_dir);
        if p.is_dir() && !rubber::util::has_symlink_or_junction_in_ancestry(&p) {
            watch_dirs.push(p);
        }
    }
    if watch_dirs.is_empty() {
        watch_dirs = default_watch_paths();
    }
    if ransom_dirs.is_empty() {
        ransom_dirs = default_protected_user_dirs();
    }
    (watch_dirs, ransom_dirs)
}

fn reject_unc_path(p: &Path) -> Result<(), CmdErr> {
    if rubber::util::is_unc_or_device_path(p) {
        return Err(CmdErr::Usage(format!(
            "Refused UNC or Win32 device path '{}' (prevents NTLMv2 relay).",
            p.display()
        )));
    }
    Ok(())
}

fn next_str<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, CmdErr> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| CmdErr::Usage(format!("{flag} expects a value")))
}

fn next_path(args: &[String], i: &mut usize, flag: &str) -> Result<PathBuf, CmdErr> {
    Ok(PathBuf::from(next_str(args, i, flag)?))
}

fn next_parse<T: FromStr>(args: &[String], i: &mut usize, flag: &str, hint: &str) -> Result<T, CmdErr> {
    next_str(args, i, flag)?
        .parse::<T>()
        .map_err(|_| CmdErr::Usage(format!("{flag} expects {hint}")))
}

fn print_findings(findings: &[Finding]) {
    for f in findings {
        let mitre = f
            .mitre
            .as_deref()
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        println!("    +{} [{}]{mitre} {}", f.score, f.rule_id, f.detail);
    }
}

fn load_exclusions_snap(path: &Path) -> ExclusionSnapshot {
    if !path.exists() {
        return ExclusionSnapshot::default();
    }
    match ExclusionStore::open(path).and_then(|s| s.snapshot()) {
        Ok(snap) => snap,
        Err(e) => {
            eprintln!("Warning: could not load exclusions ({e})");
            ExclusionSnapshot::default()
        }
    }
}

fn build_engine_with_rules(
    rules_dir: &Path,
    pubkey: Option<&Path>,
    feed_db_path: &Path,
) -> Result<(ScanEngine, LoadedRulePack, Option<Arc<HashFeedDb>>), String> {
    let feed_db = feed_db_path
        .exists()
        .then(|| HashFeedDb::open(feed_db_path).map(Arc::new))
        .transpose()?;
    let feed_gen = feed_db.as_ref().map(|f| f.count_and_generation().1).unwrap_or(0);
    let pack = load_rules_dir(rules_dir, pubkey, feed_gen)?;
    let engine = ScanEngine::with_rules(pack.clone(), feed_db.clone());
    Ok((engine, pack, feed_db))
}

#[cfg(windows)]
fn wait_for_ctrl_c() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        CTRL_C_PRESSED.store(true, Ordering::SeqCst);
        1
    }
    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(not(windows))]
fn wait_for_ctrl_c() {
    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(windows)]
fn hide_standalone_console() {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut pids = [0u32; 2];
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    // Detach only when Windows spawned a fresh console solely for this GUI launch
    // (preserves stdout/stderr when launched from an existing PowerShell/CMD terminal).
    if count <= 1 {
        unsafe { FreeConsole() };
    }
}

#[cfg(not(windows))]
fn hide_standalone_console() {}

fn run_desktop_app(args: &[String]) -> CmdResult {
    hide_standalone_console();
    let auto_arm = args.iter().any(|a| a == "--arm");
    let start_visible = args.iter().any(|a| a == "--show");
    launch_desktop_app(default_paths(), auto_arm, start_visible)?;
    Ok(ExitCode::SUCCESS)
}

fn run_rules(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let dp = default_paths();
    let (mut rules_dir, mut feed_db_path) = (dp.rules_dir, dp.feed_db_path);
    let (mut key_path, mut pubkey_path) = (None, None);
    let mut abusech_key = std::env::var("ABUSECH_AUTH_KEY").ok();
    let mut source_name = String::from("external_feed");
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--rules" => rules_dir = next_path(args, &mut i, "--rules")?,
            "--feed-db" => feed_db_path = next_path(args, &mut i, "--feed-db")?,
            "--key" => key_path = Some(next_path(args, &mut i, "--key")?),
            "--pubkey" => pubkey_path = Some(next_path(args, &mut i, "--pubkey")?),
            "--abusech-key" => abusech_key = Some(next_str(args, &mut i, "--abusech-key")?.to_string()),
            "--source" => source_name = next_str(args, &mut i, "--source")?.to_string(),
            s => pos.push(s),
        }
        i += 1;
    }

    match action {
        "update" => {
            let rep = update_open_threat_feeds(&rules_dir, &feed_db_path, abusech_key.as_deref())?;
            println!("Threat-Intel Feeds Updated:");
            println!("  SHA-256 hashes imported : {}", rep.hashes_imported);
            println!("  C2 IP rules written     : {}", rep.ip_rules_written);
            println!("  Malware domain rules    : {}", rep.domain_rules_written);
            for s in &rep.sources {
                println!("  [OK] {s}");
            }
            for w in &rep.warnings {
                println!("  [WARN] {w}");
            }
        }
        "list" => {
            let (engine, pack, feed) = build_engine_with_rules(&rules_dir, pubkey_path.as_deref(), &feed_db_path)?;
            let (fc, fg) = feed.map(|f| f.count_and_generation()).unwrap_or((0, 0));
            println!("Rules directory      : {}", rules_dir.display());
            println!("Rule files loaded    : {}", pack.files_loaded.len());
            for f in &pack.files_loaded {
                println!("  - {}", f.display());
            }
            println!(
                "Active rules         : {} byte patterns, {} inline hashes, {} IP, {} domain, {} imphash, {} blocked certs",
                engine.signatures.pattern_count(),
                engine.signatures.inline_hash_count(),
                pack.ip_rules.len(),
                pack.domain_rules.len(),
                pack.imphash_rules.len(),
                pack.blocked_cert_rules.len()
            );
            println!("External hash feed   : {fc} SHA-256 hashes (gen={fg})");
            println!("Effective rules ver  : 0x{:08x}", engine.signatures.effective_rules_version());
        }
        "test" => {
            let target_dir = pos.first().map(PathBuf::from).unwrap_or(rules_dir);
            let rep = test_rules_dir(&target_dir, pubkey_path.as_deref())?;
            println!("Rule Staging Smoke Test ({}): {}", target_dir.display(), if rep.passed { "PASS" } else { "FAIL" });
            println!(
                "  files={} | rules={} | clean_fps={} | synthetic_detected={}",
                rep.files_checked, rep.total_rules, rep.clean_corpus_fps, rep.synthetic_detected
            );
            for w in &rep.warnings {
                println!("  [WARN] {w}");
            }
            if !rep.passed {
                return Ok(ExitCode::from(1));
            }
        }
        "keygen" => {
            let out_dir = pos.first().map(PathBuf::from).unwrap_or(rules_dir);
            let (priv_p, pub_p) = generate_rule_keypair(&out_dir)?;
            println!("Generated Ed25519 rule signing keypair:");
            println!("  private key (keep offline): {}", priv_p.display());
            println!("  public key  (distribute)  : {}", pub_p.display());
        }
        "sign" => {
            let rf = pos.first().ok_or_else(|| CmdErr::Usage("Usage: rubber rules sign <file> --key <priv>".into()))?;
            let pk = key_path.as_ref().ok_or_else(|| CmdErr::Usage("Missing --key <private_key>".into()))?;
            let sig_p = sign_rules_file(Path::new(rf), pk)?;
            println!("Signed '{rf}' -> {}", sig_p.display());
        }
        "verify" => {
            let rf = pos.first().ok_or_else(|| CmdErr::Usage("Usage: rubber rules verify <file> --pubkey <pub>".into()))?;
            let pk = pubkey_path.as_ref().ok_or_else(|| CmdErr::Usage("Missing --pubkey <public_key>".into()))?;
            verify_rules_file(Path::new(rf), pk)?;
            println!("OK: Ed25519 signature valid for '{rf}'.");
        }
        "import-csv" => {
            let ff = pos.first().ok_or_else(|| CmdErr::Usage("Usage: rubber rules import-csv <file> [--source <name>]".into()))?;
            let count = HashFeedDb::open(&feed_db_path)?.import_feed_file(Path::new(ff), &source_name)?;
            println!("Imported {count} SHA-256 hash(es) into {} (source={source_name}).", feed_db_path.display());
        }
        other => return Err(CmdErr::Usage(format!("Unknown rules subcommand '{other}'."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_service(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let name = rubber::SERVICE_NAME;
    match action {
        "status" => println!("Windows Service ({name}) : {}", query_service_status()?.as_str()),
        "install" => {
            let exe = std::env::current_exe().map_err(|e| format!("Cannot locate current exe: {e}"))?;
            install_service(&exe)?;
            println!("Installed Windows Service '{name}' ({}) running as LOCAL SYSTEM.", exe.display());
        }
        "uninstall" => {
            uninstall_service()?;
            println!("Uninstalled Windows Service '{name}'.");
        }
        "start" => {
            start_service()?;
            println!("Started Windows Service '{name}'.");
        }
        "stop" => {
            stop_service()?;
            println!("Stopped Windows Service '{name}'.");
        }
        "run" => run_as_windows_service(|stop_flag| {
            let _ = enable_process_self_protection();
            let dp = paths_for_dir(service_data_dir());
            let _ = harden_directory_acl(&dp.data_dir);
            let _ = harden_readonly_public_dir(&service_status_dir());
            let (engine, loaded_pack, _) =
                build_engine_with_rules(&dp.rules_dir, None, &dp.feed_db_path)
                    .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));
            let engine = Arc::new(engine);
            let cache = ScanCache::open(&dp.cache_path).ok().map(Arc::new);
            let vault = QuarantineVault::open(&dp.vault_dir).ok().map(Arc::new);
            let hub = Arc::new(EventHub::new());
            let (watch_dirs, ransom_dirs) = all_user_service_dirs();
            let (watched_cnt, ransom_cnt) = (watch_dirs.len(), ransom_dirs.len());

            // 1. Real-Time File Shield (auto-quarantine ON across all user profiles + Temp + Public)
            let hub_fs = Arc::clone(&hub);
            let fs_h = (!watch_dirs.is_empty())
                .then(|| {
                    RealtimeShield::start(
                        Arc::clone(&engine),
                        ScanConfig { exclusions: load_exclusions_snap(&dp.exclusions_path), ..Default::default() },
                        WatchConfig {
                            paths: watch_dirs,
                            recursive: true,
                            debounce: Duration::from_millis(150),
                            auto_quarantine: true,
                            ignore_prefixes: vec![dp.data_dir.clone(), service_status_dir()],
                        },
                        cache,
                        vault,
                        move |ev| {
                            if let ShieldEvent::Scanned { verdict, quarantined_id } = ev {
                                hub_fs.files_scanned.fetch_add(1, Ordering::Relaxed);
                                if verdict.severity == Severity::Malicious && !verdict.excluded {
                                    hub_fs.threats_detected.fetch_add(1, Ordering::Relaxed);
                                }
                                if quarantined_id.is_some() {
                                    hub_fs.files_quarantined.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        },
                    )
                    .ok()
                })
                .flatten();

            // 2. Behavioral Process + Registry Monitor
            let hub_beh = Arc::clone(&hub);
            let beh_h = BehaviorMonitor::start(BehaviorConfig::default(), move |_| {
                hub_beh.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            })
            .ok();

            // 3. 12-Provider Elevated Real-Time ETW Sensor (Kernel-Process, Kernel-File, PS, WMI, DotNET, etc.)
            let hub_etw = Arc::clone(&hub);
            let etw_h = start_etw_sensor(move |_| {
                hub_etw.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            })
            .ok();

            // 4. Ransomware Guard (canaries + Restart Manager freeze + auto-rollback across all user profiles)
            let hub_rw = Arc::clone(&hub);
            let mut rw_cfg = RansomwareConfig::with_defaults(dp.backup_dir.clone());
            rw_cfg.protected_dirs = ransom_dirs;
            rw_cfg.auto_rollback = true;
            rw_cfg.freeze_offenders = true;
            let rw_h = (!rw_cfg.protected_dirs.is_empty())
                .then(|| {
                    RansomwareGuard::start(rw_cfg, move |a| {
                        hub_rw.ransomware_alerts.fetch_add(1, Ordering::Relaxed);
                        hub_rw.files_restored.fetch_add(a.restored_files.len() as u64, Ordering::Relaxed);
                    })
                    .ok()
                    .map(|(h, _)| h)
                })
                .flatten();

            // 5. Dynamic Ring-0 WFP Blocker (crash-safe dynamic session for feed C2 IP rules)
            let (wfp_h, wfp_rules) = match WfpBlocker::open_dynamic() {
                Ok(mut b) => {
                    let n = loaded_pack
                        .ip_rules
                        .iter()
                        .filter(|r| b.block_remote_ipv4(r.ip, &r.rule_id).is_ok())
                        .count();
                    (Some(b), n)
                }
                Err(_) => (None, 0),
            };

            let _ = harden_all_process_threads();
            let status_path = service_status_path();
            let mut last_hb = Instant::now() - Duration::from_secs(10);
            while !stop_flag.load(Ordering::Relaxed) {
                if last_hb.elapsed() >= Duration::from_secs(3) {
                    last_hb = Instant::now();
                    let st = ServiceRuntimeStatus {
                        updated_at: rubber::util::now_epoch_secs(),
                        pid: std::process::id(),
                        files_scanned: hub.files_scanned.load(Ordering::Relaxed),
                        threats_detected: hub.threats_detected.load(Ordering::Relaxed),
                        files_quarantined: hub.files_quarantined.load(Ordering::Relaxed),
                        behavior_alerts: hub.behavior_alerts.load(Ordering::Relaxed),
                        ransomware_alerts: hub.ransomware_alerts.load(Ordering::Relaxed),
                        files_restored: hub.files_restored.load(Ordering::Relaxed),
                        etw_active: etw_h.is_some(),
                        wfp_rules,
                        watched_dirs: watched_cnt,
                        ransom_dirs: ransom_cnt,
                    };
                    let _ = st.write_to(&status_path);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            drop(wfp_h);
            if let Some(h) = etw_h { h.stop(); }
            if let Some(h) = rw_h { let _ = h.stop(); }
            if let Some(h) = beh_h { let _ = h.stop(); }
            if let Some(h) = fs_h { let _ = h.stop(); }
        })?,
        other => return Err(CmdErr::Usage(format!("Unknown service subcommand '{other}'."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_net_audit(args: &[String]) -> CmdResult {
    let (mut json_mode, mut show_all, mut rules_dir) = (false, false, default_paths().rules_dir);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            "--rules" => rules_dir = next_path(args, &mut i, "--rules")?,
            other => return Err(CmdErr::Usage(format!("Unknown flag '{other}'"))),
        }
        i += 1;
    }

    let started = Instant::now();
    let pack = load_rules_dir(&rules_dir, None, 0).unwrap_or_default();
    let conns = snapshot_tcp_connections()?;
    let (mut alerts, mut dns_alerts, mut malicious) = (0usize, 0usize, 0usize);

    for c in &conns {
        if let Some(a) = evaluate_connection(c, &pack.ip_rules) {
            alerts += 1;
            malicious += usize::from(a.severity == Severity::Malicious);
            if json_mode {
                println!("{}", a.to_json());
            } else {
                println!(
                    "[NET {:<10}] score={:>3}/100 {} (pid={}) -> {}:{} ({})",
                    a.severity, a.score, c.exe_name, c.pid, c.remote_ip, c.remote_port, c.state
                );
                print_findings(&a.findings);
            }
        } else if show_all && !json_mode && !c.remote_ip.is_unspecified() {
            println!(
                "[NET CLEAN     ] {:<20} pid={:<6} {}:{} -> {}:{} ({})",
                c.exe_name, c.pid, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.state
            );
        }
    }

    let mut seen_domains = std::collections::HashSet::new();
    for entry in &snapshot_dns_cache() {
        if seen_domains.insert(entry.domain.to_ascii_lowercase())
            && let Some(a) = evaluate_domain(&entry.domain, &pack.domain_rules)
        {
            dns_alerts += 1;
            malicious += usize::from(a.severity == Severity::Malicious);
            if json_mode {
                println!("{}", a.to_json());
            } else {
                println!("[DNS {:<10}] score={:>3}/100 {}", a.severity, a.score, a.domain);
                print_findings(&a.findings);
            }
        }
    }

    if !json_mode {
        println!(
            "\nNetwork audit finished in {:.1} ms | Active TCP rows: {} (Alerts: {}) | Cached DNS domains: {} (Alerts: {}) | Malicious: {}",
            started.elapsed().as_secs_f64() * 1000.0,
            conns.len(), alerts, seen_domains.len(), dns_alerts, malicious
        );
    }
    Ok(if malicious > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_wfp(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(CmdErr::Usage("Usage: rubber wfp <block-ip <ipv4> | isolate-app <exe_path>>".into()));
    };
    let Some(target) = args.get(1) else {
        return Err(CmdErr::Usage(format!("Missing target argument for `rubber wfp {action}`")));
    };
    let mut blocker = WfpBlocker::open_dynamic()?;
    let filter_id = match action {
        "block-ip" => {
            let ip: std::net::Ipv4Addr = target
                .parse()
                .map_err(|_| CmdErr::Usage(format!("Invalid IPv4 address '{target}'")))?;
            blocker.block_remote_ipv4(ip, "CLI dynamic block")?
        }
        "isolate-app" => blocker.isolate_app(Path::new(target), "CLI dynamic isolation")?,
        other => return Err(CmdErr::Usage(format!("Unknown wfp action '{other}'. Expected `block-ip` or `isolate-app`."))),
    };
    println!(
        "WFP dynamic Ring-0 filter ACTIVE (id={filter_id}, action={action}, target={target}).\n\
         Loopback and RubberAV self-exemptions installed. Press Ctrl+C to release automatically."
    );
    wait_for_ctrl_c();
    drop(blocker);
    println!("\nWFP dynamic session closed; all filters auto-removed.");
    Ok(ExitCode::SUCCESS)
}

fn run_sysmon(args: &[String]) -> CmdResult {
    match args.first().map(String::as_str) {
        Some("status") | None => {
            let st = detect_sysmon_status();
            println!("Sysmon Co-Pilot status : {}", st.as_str());
            if st == rubber::SysmonStatus::NotInstalled {
                println!(
                    "Tip: Install Microsoft Sysinternals Sysmon separately, then apply `rubber sysmon config > sysmon_rubber.xml` with `sysmon64 -c sysmon_rubber.xml` for Ring-0 Event 27 PE drop blocking."
                );
            }
        }
        Some("config") => print!("{}", generate_sysmon_config_xml()),
        Some(other) => return Err(CmdErr::Usage(format!("Unknown sysmon subcommand '{other}'. Expected `status` or `config`."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_memscan(args: &[String]) -> CmdResult {
    let dp = default_paths();
    let (mut target_pid, mut include_jit, mut json_mode, mut rules_dir) = (None, false, false, dp.rules_dir);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => target_pid = Some(next_parse::<u32>(args, &mut i, "--pid", "a numeric PID")?),
            "--include-jit" => include_jit = true,
            "--json" => json_mode = true,
            "--rules" => rules_dir = next_path(args, &mut i, "--rules")?,
            other => return Err(CmdErr::Usage(format!("Unknown flag '{other}'"))),
        }
        i += 1;
    }

    let started = Instant::now();
    let (engine, _, _) = build_engine_with_rules(&rules_dir, None, &dp.feed_db_path)
        .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));
    let report = scan_process_memory(target_pid, include_jit, &engine.signatures)?;

    let mut malicious = 0usize;
    for a in &report.alerts {
        malicious += usize::from(a.severity == Severity::Malicious);
        if json_mode {
            println!("{}", a.to_json());
        } else {
            println!(
                "[MEM {:<10}] score={:>3}/100 {} (pid={}, exec_regions={})",
                a.severity, a.score, a.exe_name, a.pid, a.regions_scanned
            );
            print_findings(&a.findings);
        }
    }
    if !json_mode {
        println!(
            "\nMemory scan finished in {:.1} ms | Processes scanned: {} (skipped: {}) | Private exec regions: {} | Alerts: {} (Malicious: {})",
            started.elapsed().as_secs_f64() * 1000.0,
            report.processes_scanned, report.processes_skipped, report.regions_inspected, report.alerts.len(), malicious
        );
    }
    Ok(if malicious > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_tasks_audit(args: &[String]) -> CmdResult {
    let (mut tasks_dir, mut json_mode) = (default_tasks_dir(), false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--dir" => tasks_dir = next_path(args, &mut i, "--dir")?,
            other => return Err(CmdErr::Usage(format!("Unknown flag '{other}'"))),
        }
        i += 1;
    }
    let started = Instant::now();
    let audit = audit_scheduled_tasks(&tasks_dir);
    for a in &audit.alerts {
        if json_mode {
            println!("{}", a.to_json());
        } else {
            println!("[TASK {:<10}] score={:>3}/100 {} = {}", a.severity, a.score, a.subject, a.detail_line);
            print_findings(&a.findings);
        }
    }
    if !json_mode {
        println!(
            "\nScheduled tasks audit finished in {:.1} ms | Tasks parsed: {} | High-risk alerts: {}",
            started.elapsed().as_secs_f64() * 1000.0, audit.total_tasks_parsed, audit.alerts.len()
        );
    }
    Ok(if !audit.alerts.is_empty() { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_protect(args: &[String]) -> CmdResult {
    let dp = default_paths();
    let (mut watch_paths, mut ransom_dirs) = (Vec::new(), Vec::new());
    let (mut rules_dir, mut pubkey_path) = (dp.rules_dir.clone(), None);
    let (mut auto_q, mut auto_rb, mut freeze, mut auto_term, mut wfp_block, mut json_mode) =
        (false, true, false, false, false, false);
    let mut ui_port: Option<u16> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quarantine" => auto_q = true,
            "--freeze" => freeze = true,
            "--no-rollback" => auto_rb = false,
            "--terminate" => auto_term = true,
            "--wfp-block" => wfp_block = true,
            "--json" => json_mode = true,
            "--rules" => rules_dir = next_path(args, &mut i, "--rules")?,
            "--pubkey" => pubkey_path = Some(next_path(args, &mut i, "--pubkey")?),
            "--ransom-dir" => ransom_dirs.push(next_path(args, &mut i, "--ransom-dir")?),
            "--ui" => {
                if let Some(p) = args.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    ui_port = Some(p);
                    i += 1;
                } else {
                    ui_port = Some(17890);
                }
            }
            f if f.starts_with('-') => return Err(CmdErr::Usage(format!("Unknown flag '{f}'"))),
            p => watch_paths.push(PathBuf::from(p)),
        }
        i += 1;
    }

    if watch_paths.is_empty() { watch_paths = default_watch_paths(); }
    if ransom_dirs.is_empty() { ransom_dirs = default_protected_user_dirs(); }
    for p in watch_paths.iter().chain(ransom_dirs.iter()) {
        reject_unc_path(p)?;
    }

    let _ = enable_process_self_protection();
    let _ = harden_directory_acl(&dp.data_dir);
    let (engine_raw, loaded_pack, _) = build_engine_with_rules(&rules_dir, pubkey_path.as_deref(), &dp.feed_db_path)?;
    let engine = Arc::new(engine_raw);

    let _wfp_session = if wfp_block {
        match WfpBlocker::open_dynamic() {
            Ok(mut b) => {
                let n = loaded_pack.ip_rules.iter().filter(|r| b.block_remote_ipv4(r.ip, &r.rule_id).is_ok()).count();
                if !json_mode { println!("  wfp-blocker : ACTIVE (dynamic session, {n} IP block filter(s) installed)"); }
                Some(b)
            }
            Err(msg) => {
                if !json_mode { println!("  wfp-blocker : {msg}"); }
                None
            }
        }
    } else {
        None
    };

    let scan_cfg = ScanConfig { exclusions: load_exclusions_snap(&dp.exclusions_path), ..Default::default() };
    let cache = ScanCache::open(&dp.cache_path).ok().map(Arc::new);
    let vault = QuarantineVault::open(&dp.vault_dir).ok().map(Arc::new);
    let hub = Arc::new(EventHub::new());

    let hub_fs = Arc::clone(&hub);
    let fs_handle = RealtimeShield::start(
        Arc::clone(&engine),
        scan_cfg,
        WatchConfig {
            paths: watch_paths.clone(),
            recursive: true,
            debounce: Duration::from_millis(150),
            auto_quarantine: auto_q,
            ignore_prefixes: vec![dp.data_dir.clone()],
        },
        cache,
        vault.clone(),
        move |ev| match ev {
            ShieldEvent::Scanned { verdict, quarantined_id } => {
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
                    if json_mode {
                        println!("{}", verdict.to_json());
                    } else {
                        let qtag = quarantined_id.as_deref().map(|id| format!("[QUARANTINED id={id}]")).unwrap_or_default();
                        println!("[SHIELD {:<10}] score={:>3}/100 {} {qtag}", verdict.severity, verdict.score, verdict.path.display());
                    }
                }
            }
            ShieldEvent::QuarantineError { path, error } => eprintln!("[SHIELD QUAR ERR] {}: {error}", path.display()),
            ShieldEvent::ScanError { path, error } => eprintln!("[SHIELD SCAN ERR] {}: {error}", path.display()),
        },
    )?;

    let hub_beh = Arc::clone(&hub);
    let beh_handle = BehaviorMonitor::start(
        BehaviorConfig { auto_terminate: auto_term, ..Default::default() },
        move |a| {
            hub_beh.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            hub_beh.push_event(a.source, a.severity.as_str(), a.subject.clone(), a.detail_line.clone());
            if json_mode {
                println!("{}", a.to_json());
            } else {
                println!("[BEH    {:<10}] score={:>3}/100 {} {}", a.severity, a.score, a.subject, if a.terminated { "[TERMINATED]" } else { "" });
            }
        },
    )?;

    let hub_etw = Arc::clone(&hub);
    let etw_handle = match start_etw_sensor(move |a| {
        hub_etw.behavior_alerts.fetch_add(1, Ordering::Relaxed);
        hub_etw.push_event(a.source, a.severity.as_str(), a.subject.clone(), a.detail_line.clone());
        if json_mode {
            println!("{}", a.to_json());
        } else {
            println!("[ETW    {:<10}] score={:>3}/100 {}", a.severity, a.score, a.subject);
        }
    }) {
        Ok(h) => Some(h),
        Err(msg) => {
            if !json_mode { println!("  etw-sensor  : {msg}"); }
            None
        }
    };

    let hub_rw = Arc::clone(&hub);
    let mut rw_cfg = RansomwareConfig::with_defaults(dp.backup_dir.clone());
    rw_cfg.protected_dirs = ransom_dirs.clone();
    rw_cfg.auto_rollback = auto_rb;
    rw_cfg.freeze_offenders = freeze;
    let (rw_handle, shared_backup) = if !ransom_dirs.is_empty() {
        match RansomwareGuard::start(rw_cfg, move |a| {
            hub_rw.ransomware_alerts.fetch_add(1, Ordering::Relaxed);
            hub_rw.files_restored.fetch_add(a.restored_files.len() as u64, Ordering::Relaxed);
            hub_rw.push_event("ransomware", "MALICIOUS", a.rule_id.clone(), format!("{} (restored {})", a.detail, a.restored_files.len()));
            if json_mode {
                println!("{}", a.to_json());
            } else {
                println!(
                    "[RANSOM MALICIOUS ] [{}] {} | Frozen PIDs: {:?}, Restored: {}, Removed: {}",
                    a.rule_id, a.detail, a.frozen_pids, a.restored_files.len(), a.removed_ransom_files.len()
                );
            }
        }) {
            Ok((h, bv)) => (Some(h), Some(bv)),
            Err(e) => {
                eprintln!("Warning: Ransomware Guard disabled ({e})");
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let ui_handle = ui_port.and_then(|port| {
        match start_dashboard_with_stores(
            port, Arc::clone(&engine), dp.vault_dir, dp.exclusions_path, dp.backup_dir, vault, shared_backup, Arc::clone(&hub),
        ) {
            Ok(h) => {
                if !json_mode { println!("  dashboard   : {}", h.url()); }
                Some(h)
            }
            Err(e) => {
                eprintln!("Warning: dashboard failed to start ({e})");
                None
            }
        }
    });

    if !json_mode {
        println!(
            "RubberAV Protection ACTIVE (quarantine={auto_q}, freeze={freeze}, rollback={auto_rb}, terminate={auto_term}, etw={}). Press Ctrl+C to stop.",
            etw_handle.is_some()
        );
        for d in &watch_paths { println!("  file-shield : {}", d.display()); }
        for d in &ransom_dirs { println!("  ransom-guard: {}", d.display()); }
    }

    let _ = harden_all_process_threads();
    wait_for_ctrl_c();
    if let Some(h) = ui_handle { h.stop(); }
    if let Some(h) = etw_handle { h.stop(); }
    let rw_s = rw_handle.map(|h| h.stop()).unwrap_or_default();
    let beh_s = beh_handle.stop();
    let fs_s = fs_handle.stop();

    if !json_mode {
        println!(
            "\nRubberAV stopped | Files scanned: {}, Quarantined: {} | New procs: {}, Reg changes: {}, Beh alerts: {} | Backed up: {}, Restored: {}",
            fs_s.files_scanned, fs_s.files_quarantined, beh_s.processes_observed, beh_s.registry_changes,
            beh_s.alerts_emitted, rw_s.files_backed_up, rw_s.files_restored
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ui(args: &[String]) -> CmdResult {
    let mut port: u16 = 17890;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => port = next_parse::<u16>(args, &mut i, "--port", "a valid TCP port (1-65535)")?,
            other => return Err(CmdErr::Usage(format!("Unknown flag '{other}'"))),
        }
        i += 1;
    }
    let dp = default_paths();
    let (engine, _, _) = build_engine_with_rules(&dp.rules_dir, None, &dp.feed_db_path)
        .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));
    let handle = start_dashboard(port, Arc::new(engine), dp.vault_dir, dp.exclusions_path, dp.backup_dir, Arc::new(EventHub::new()))?;
    println!("RubberAV Localhost Dashboard listening at {} (press Ctrl+C to stop)", handle.url());
    wait_for_ctrl_c();
    handle.stop();
    println!("\nDashboard stopped.");
    Ok(ExitCode::SUCCESS)
}

fn run_recover(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let mut backup_dir = default_paths().backup_dir;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--backup-dir" {
            backup_dir = next_path(args, &mut i, "--backup-dir")?;
        } else {
            pos.push(args[i].as_str());
        }
        i += 1;
    }
    let vault = BackupVault::open(&backup_dir)?;
    match action {
        "list" => {
            let entries = vault.list()?;
            println!("Backed-up documents ({}):", entries.len());
            for e in entries.iter().take(50) {
                println!("  {} ({} B, entropy={:.2})", e.original_path.display(), e.file_size, e.baseline_entropy);
            }
            if entries.len() > 50 {
                println!("  ... and {} more", entries.len() - 50);
            }
        }
        "rollback" => {
            let restored = vault.rollback_all(pos.first().map(Path::new))?;
            println!("Restored {} modified/deleted document(s).", restored.len());
            for p in restored {
                println!("  restored: {}", p.display());
            }
        }
        other => return Err(CmdErr::Usage(format!("Unknown recover subcommand '{other}'."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_doctor(args: &[String]) -> CmdResult {
    let dp = default_paths();
    println!("RubberAV Health & Hardening Doctor\n==================================");
    println!("Data directory  : {}", dp.data_dir.display());
    if args.iter().any(|a| a == "--harden") {
        let sddl = harden_directory_acl(&dp.data_dir)?;
        println!("NTFS ACL        : HARDENED ({sddl})");
    } else {
        println!("NTFS ACL        : pass `--harden` to apply strict SYSTEM+Admin+Owner DACL");
    }

    if let Ok(exe) = std::env::current_exe() {
        match verify_or_seal_binary_integrity(&exe, &dp.manifest_path) {
            Ok(IntegrityStatus::Initialized { sha256 }) => println!("Binary Integrity: INITIALIZED (DPAPI-sealed sha256={sha256})"),
            Ok(IntegrityStatus::Verified { sha256 }) => println!("Binary Integrity: VERIFIED (sha256={sha256})"),
            Ok(IntegrityStatus::Tampered { expected, actual }) => {
                println!("Binary Integrity: CHANGED (expected={expected}, actual={actual}; expected after rebuild)")
            }
            Err(e) => eprintln!("Binary Integrity: ERROR ({e})"),
        }
    }

    let svc = query_service_status().map(|s| s.as_str().to_string()).unwrap_or_else(|e| format!("error ({e})"));
    println!("Windows Service : {} ({svc})", rubber::SERVICE_NAME);
    println!(
        "LSASS PPL       : {}",
        if query_lsass_run_as_ppl() { "ENABLED (RunAsPPL=1)" } else { "disabled (recommended: enable HKLM\\...\\Lsa\\RunAsPPL=1)" }
    );
    println!("Sysmon Co-Pilot : {} (run `rubber sysmon config` for Event 27 PE-block XML)", detect_sysmon_status().as_str());

    let (rules_info, feed_info) = match build_engine_with_rules(&dp.rules_dir, None, &dp.feed_db_path) {
        Ok((eng, pack, feed)) => {
            let (fc, fg) = feed.map(|f| f.count_and_generation()).unwrap_or((0, 0));
            (
                format!("{} files, {} patterns, ver=0x{:08x}", pack.files_loaded.len(), eng.signatures.pattern_count(), eng.signatures.effective_rules_version()),
                format!("{fc} hashes (gen={fg})"),
            )
        }
        Err(e) => (format!("error ({e})"), "n/a".to_string()),
    };
    println!("External Rules  : {rules_info}");
    println!("IOC Hash Feed   : {feed_info}");
    println!(
        "Verdict Cache   : {}",
        ScanCache::open(&dp.cache_path)
            .and_then(|c| c.stats())
            .map(|(v, c)| format!("{v} cached verdicts, {c} verified cert hashes"))
            .unwrap_or_else(|e| format!("unavailable ({e})"))
    );
    println!(
        "Quarantine      : {}",
        QuarantineVault::open(&dp.vault_dir)
            .and_then(|v| v.list())
            .map(|l| format!("{} item(s) (DPAPI-sealed ChaCha20-Poly1305 vault)", l.len()))
            .unwrap_or_else(|e| format!("unavailable ({e})"))
    );
    let tasks = audit_scheduled_tasks(&default_tasks_dir());
    println!("Process Sensor  : OK ({} live processes)", snapshot_processes().map(|p| p.len()).unwrap_or(0));
    println!("Network Sensor  : OK ({} active IPv4 TCP entries)", snapshot_tcp_connections().map(|c| c.len()).unwrap_or(0));
    println!("Task Auditor    : OK ({} scheduled tasks parsed, {} high-risk)", tasks.total_tasks_parsed, tasks.alerts.len());
    Ok(ExitCode::SUCCESS)
}

struct ScanCommonOpts {
    json: bool,
    show_all: bool,
    quarantine: bool,
    use_cache: bool,
    cache_path: PathBuf,
    vault_dir: PathBuf,
    exclusions_path: PathBuf,
    rules_dir: PathBuf,
    pubkey_path: Option<PathBuf>,
    scan_cfg: ScanConfig,
}

impl ScanCommonOpts {
    fn from_paths(dp: &AppPaths) -> Self {
        Self {
            json: false,
            show_all: false,
            quarantine: false,
            use_cache: true,
            cache_path: dp.cache_path.clone(),
            vault_dir: dp.vault_dir.clone(),
            exclusions_path: dp.exclusions_path.clone(),
            rules_dir: dp.rules_dir.clone(),
            pubkey_path: None,
            scan_cfg: ScanConfig::default(),
        }
    }

    fn try_parse(&mut self, args: &[String], i: &mut usize) -> Result<bool, CmdErr> {
        match args[*i].as_str() {
            "--json" => self.json = true,
            "--all" => self.show_all = true,
            "--quarantine" => self.quarantine = true,
            "--no-archives" => self.scan_cfg.scan_archives = false,
            "--no-cache" => self.use_cache = false,
            "--no-verify" => self.scan_cfg.verify_signatures = false,
            "--rules" => self.rules_dir = next_path(args, i, "--rules")?,
            "--pubkey" => self.pubkey_path = Some(next_path(args, i, "--pubkey")?),
            "--cache" => self.cache_path = next_path(args, i, "--cache")?,
            "--vault" => self.vault_dir = next_path(args, i, "--vault")?,
            "--exclusions" => self.exclusions_path = next_path(args, i, "--exclusions")?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

fn run_watch(args: &[String]) -> CmdResult {
    let dp = default_paths();
    let mut o = ScanCommonOpts::from_paths(&dp);
    let (mut watch_paths, mut recursive, mut debounce_ms) = (Vec::new(), true, 150u64);

    let mut i = 0;
    while i < args.len() {
        if !o.try_parse(args, &mut i)? {
            match args[i].as_str() {
                "--no-recursive" => recursive = false,
                "--debounce-ms" => debounce_ms = next_parse::<u64>(args, &mut i, "--debounce-ms", "a non-negative integer")?,
                f if f.starts_with('-') => return Err(CmdErr::Usage(format!("Unknown flag '{f}'"))),
                p => watch_paths.push(PathBuf::from(p)),
            }
        }
        i += 1;
    }

    if watch_paths.is_empty() { watch_paths = default_watch_paths(); }
    for p in &watch_paths { reject_unc_path(p)?; }
    o.scan_cfg.exclusions = load_exclusions_snap(&o.exclusions_path);
    let (engine_raw, _, _) = build_engine_with_rules(&o.rules_dir, o.pubkey_path.as_deref(), &dp.feed_db_path)?;
    let cache = o.use_cache.then(|| ScanCache::open(&o.cache_path).ok().map(Arc::new)).flatten();
    let vault = o.quarantine
        .then(|| QuarantineVault::open(&o.vault_dir).map(Arc::new))
        .transpose()
        .map_err(|e| CmdErr::Usage(format!("Failed to open quarantine vault: {e}")))?;

    let mut ignore_prefixes = vec![dp.data_dir, o.vault_dir];
    if let Some(p) = o.cache_path.parent()
        && !p.as_os_str().is_empty()
    {
        ignore_prefixes.push(p.to_path_buf());
    }
    let (json_mode, show_all, auto_q) = (o.json, o.show_all, o.quarantine);

    let handle = RealtimeShield::start(
        Arc::new(engine_raw),
        o.scan_cfg,
        WatchConfig {
            paths: watch_paths.clone(),
            recursive,
            debounce: Duration::from_millis(debounce_ms),
            auto_quarantine: auto_q,
            ignore_prefixes,
        },
        cache,
        vault,
        move |ev| match ev {
            ShieldEvent::Scanned { verdict, quarantined_id } => {
                if show_all || verdict.severity != Severity::Clean {
                    if json_mode {
                        println!("{}", verdict.to_json());
                    } else {
                        println!(
                            "[RT {:<10}] score={:>3}/100 ({:<6}, trust={:<9}, {:>5} us) {}",
                            if verdict.excluded { "EXCLUDED" } else { verdict.severity.as_str() },
                            verdict.score, verdict.file_kind.as_str(), verdict.trust.as_str(),
                            verdict.elapsed_us, verdict.path.display()
                        );
                        print_findings(&verdict.findings);
                        if let Some(qid) = quarantined_id { println!("    -> AUTO-QUARANTINED (id={qid})"); }
                    }
                }
            }
            ShieldEvent::QuarantineError { path, error } => eprintln!("[RT QUARANTINE ERROR] {}: {error}", path.display()),
            ShieldEvent::ScanError { path, error } => eprintln!("[RT SCAN ERROR] {}: {error}", path.display()),
        },
    )?;

    if !json_mode {
        println!("RubberAV Real-Time Shield active (debounce={debounce_ms}ms, auto_quarantine={auto_q}). Press Ctrl+C to stop.");
        for p in &watch_paths { println!("  watching: {}", p.display()); }
    }
    wait_for_ctrl_c();
    let stats = handle.stop();
    if !json_mode {
        println!(
            "\nShield stopped | Raw events: {} | Files scanned: {} | Threats: {} | Quarantined: {} | Errors: {}",
            stats.raw_events, stats.files_scanned, stats.threats_detected, stats.files_quarantined, stats.errors
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_monitor(args: &[String]) -> CmdResult {
    let (mut cfg, mut json_mode) = (BehaviorConfig::default(), false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--terminate" => cfg.auto_terminate = true,
            "--audit-existing" => cfg.audit_existing = true,
            "--no-registry" => cfg.watch_registry = false,
            "--interval-ms" => {
                let v = next_parse::<u64>(args, &mut i, "--interval-ms", "an integer >= 50")?;
                cfg.poll_interval = Duration::from_millis(v.max(50));
            }
            f => return Err(CmdErr::Usage(format!("Unknown flag '{f}'"))),
        }
        i += 1;
    }

    let (ms, auto_t, watch_r) = (cfg.poll_interval.as_millis(), cfg.auto_terminate, cfg.watch_registry);
    let handle = BehaviorMonitor::start(cfg, move |a| {
        if json_mode {
            println!("{}", a.to_json());
        } else {
            println!(
                "[BEH {:<10}] score={:>3}/100 ({}) {}{}",
                a.severity, a.score, a.source, a.subject, if a.terminated { " [TERMINATED]" } else { "" }
            );
            if !a.detail_line.is_empty() { println!("    cmd/val: {}", a.detail_line); }
            print_findings(&a.findings);
        }
    })?;
    if !json_mode {
        println!("RubberAV Behavioral Monitor active (poll={ms}ms, registry_watch={watch_r}, auto_terminate={auto_t}). Press Ctrl+C to stop.");
    }
    wait_for_ctrl_c();
    let s = handle.stop();
    if !json_mode {
        println!(
            "\nBehavior monitor stopped | New processes: {} | Registry changes: {} | Alerts: {} | Terminated: {}",
            s.processes_observed, s.registry_changes, s.alerts_emitted, s.processes_terminated
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ps_audit(args: &[String]) -> CmdResult {
    let (mut json_mode, mut show_all) = (false, false);
    for a in args {
        match a.as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            other => return Err(CmdErr::Usage(format!("Unknown flag '{other}'"))),
        }
    }
    let started = Instant::now();
    let procs = snapshot_processes()?;
    let (mut proc_alerts, mut malicious, mut run_entries, mut high_risk_run) = (0, 0, 0, 0);

    for p in &procs {
        if let Some(a) = evaluate_process(p) {
            proc_alerts += 1;
            malicious += usize::from(a.severity == Severity::Malicious);
            if json_mode {
                println!("{}", a.to_json());
            } else {
                println!("[PROC {:<10}] score={:>3}/100 {}", a.severity, a.score, a.subject);
                if !a.detail_line.is_empty() { println!("    cmd: {}", a.detail_line); }
                print_findings(&a.findings);
            }
        } else if show_all && !json_mode {
            println!("[PROC CLEAN     ] pid={:<6} parent={:<18} name={}", p.pid, p.parent_name.as_deref().unwrap_or("?"), p.exe_name);
        }
    }

    for &subkey in HKCU_RUN_KEYS {
        for (name, val) in read_hkcu_run_values(subkey) {
            run_entries += 1;
            let a = evaluate_persistence_entry(&PersistenceEntry {
                key_path: format!("HKCU\\{subkey}"),
                value_name: name,
                value_data: val,
            });
            if a.severity == Severity::Malicious {
                high_risk_run += 1;
                if json_mode {
                    println!("{}", a.to_json());
                } else {
                    println!("[RUN  {:<10}] score={:>3}/100 {} = {}", a.severity, a.score, a.subject, a.detail_line);
                    print_findings(&a.findings);
                }
            } else if show_all && !json_mode {
                println!("[RUN  INFO      ] score={:>3}/100 {} = {}", a.score, a.subject, a.detail_line);
            }
        }
    }

    if !json_mode {
        println!(
            "\nLive audit finished in {:.1} ms | Running processes: {} (Alerts: {}, Malicious: {}) | HKCU Run entries: {} (High-risk: {})",
            started.elapsed().as_secs_f64() * 1000.0, procs.len(), proc_alerts, malicious, run_entries, high_risk_run
        );
    }
    Ok(if malicious > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_scan(args: &[String]) -> CmdResult {
    let dp = default_paths();
    let mut o = ScanCommonOpts::from_paths(&dp);
    let mut target = None;

    let mut i = 0;
    while i < args.len() {
        if !o.try_parse(args, &mut i)? {
            match args[i].as_str() {
                "--threads" => o.scan_cfg.threads = next_parse::<usize>(args, &mut i, "--threads", "a positive integer")?.max(1),
                "--max-depth" => o.scan_cfg.max_archive_depth = next_parse::<usize>(args, &mut i, "--max-depth", "an integer")?,
                f if f.starts_with('-') => return Err(CmdErr::Usage(format!("Unknown flag '{f}'"))),
                p => target = Some(PathBuf::from(p)),
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| {
        print_usage();
        CmdErr::Usage("Missing target path.".into())
    })?;
    reject_unc_path(&target)?;
    if !target.exists() {
        return Err(CmdErr::Usage(format!("Path not found: {}", target.display())));
    }

    o.scan_cfg.exclusions = load_exclusions_snap(&o.exclusions_path);
    let (engine, _, _) = build_engine_with_rules(&o.rules_dir, o.pubkey_path.as_deref(), &dp.feed_db_path)?;
    let cache = o.use_cache.then(|| ScanCache::open(&o.cache_path).ok()).flatten();
    let vault = o.quarantine
        .then(|| QuarantineVault::open(&o.vault_dir))
        .transpose()
        .map_err(|e| CmdErr::Usage(format!("Failed to open quarantine vault: {e}")))?;

    let started = Instant::now();
    let (verdicts, errors) = engine.scan_path_cached(&target, &o.scan_cfg, cache.as_ref());
    let total_elapsed = started.elapsed();

    let (mut clean, mut excluded, mut suspicious, mut malicious, mut quarantined, mut cache_hits, mut verified_sigs) =
        (0usize, 0, 0, 0, 0, 0, 0);
    let mut total_bytes = 0u64;

    for v in &verdicts {
        total_bytes += v.file_size;
        cache_hits += usize::from(v.from_cache);
        excluded += usize::from(v.excluded);
        verified_sigs += usize::from(v.trust == TrustStatus::Verified);
        match v.severity {
            Severity::Clean => clean += 1,
            Severity::Suspicious => suspicious += 1,
            Severity::Malicious => malicious += 1,
        }

        if o.show_all || v.severity != Severity::Clean {
            if o.json {
                println!("{}", v.to_json());
            } else {
                println!(
                    "[{:<10}] score={:>3}/100 ({:<6}, trust={:<9}, {:<8}, {:>6} us) {}",
                    if v.excluded { "EXCLUDED" } else { v.severity.as_str() },
                    v.score, v.file_kind.as_str(), v.trust.as_str(),
                    if v.from_cache { "cached" } else { "fresh" }, v.elapsed_us, v.path.display()
                );
                print_findings(&v.findings);
            }
        }

        if v.severity == Severity::Malicious && !v.excluded
            && let Some(ref qv) = vault
        {
            match qv.quarantine_file(&v.path, v) {
                Ok(rec) => {
                    quarantined += 1;
                    if !o.json { println!("    -> QUARANTINED (id={}, sha256={})", rec.id, rec.sha256_hex()); }
                }
                Err(e) => eprintln!("    -> Quarantine failed for {}: {e}", v.path.display()),
            }
        }
    }

    if !o.json {
        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        let mbs = mib / total_elapsed.as_secs_f64().max(1e-6);
        println!(
            "\nSummary: {} files ({mib:.2} MiB) in {:.1} ms ({mbs:.1} MiB/s, {} threads) | Cache: {cache_hits}/{} | Verified PEs: {verified_sigs} | Clean: {clean} (Excluded: {excluded}), Suspicious: {suspicious}, Malicious: {malicious} (Quarantined: {quarantined}), Errors: {}",
            verdicts.len(), total_elapsed.as_secs_f64() * 1000.0, o.scan_cfg.threads, verdicts.len(), errors.len()
        );
        for (p, err) in errors.iter().take(5) { eprintln!("  [error] {}: {err}", p.display()); }
    }
    Ok(if malicious > 0 && quarantined < malicious { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_quarantine(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let dp = default_paths();
    let (mut vault_dir, mut exclusions_path, mut dest_override) = (dp.vault_dir, dp.exclusions_path, None);
    let (mut add_exclusion, mut days) = (true, DEFAULT_RETENTION_SECS / 86_400);
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => vault_dir = next_path(args, &mut i, "--vault")?,
            "--exclusions" => exclusions_path = next_path(args, &mut i, "--exclusions")?,
            "--to" => dest_override = Some(next_path(args, &mut i, "--to")?),
            "--no-exclude" => add_exclusion = false,
            "--days" => days = next_parse::<u64>(args, &mut i, "--days", "an integer")?,
            s => pos.push(s),
        }
        i += 1;
    }

    let vault = QuarantineVault::open(&vault_dir)?;
    match action {
        "list" => {
            let items = vault.list()?;
            if items.is_empty() {
                println!("Quarantine vault is empty ({}).", vault_dir.display());
            } else {
                println!("Quarantined items ({}):", items.len());
                for r in items {
                    println!(
                        "  id={} | score={}/100 | size={} B | ts={} | orig={} | reason={}",
                        r.id, r.score, r.file_size, r.quarantined_at, r.original_path.display(), r.reason
                    );
                }
            }
        }
        "restore" => {
            let id = pos.first().ok_or_else(|| CmdErr::Usage("Missing quarantine <id>.".into()))?;
            let excl = add_exclusion.then(|| ExclusionStore::open(&exclusions_path).ok()).flatten();
            let (dest, rec) = vault.restore(id, dest_override.as_deref(), false, excl.as_ref(), add_exclusion)?;
            println!(
                "Restored '{}' to {} (sha256={}{})",
                rec.id, dest.display(), rec.sha256_hex(),
                if add_exclusion { ", SHA-256 added to exclusions" } else { "" }
            );
        }
        "delete" => {
            let id = pos.first().ok_or_else(|| CmdErr::Usage("Missing quarantine <id>.".into()))?;
            if vault.delete(id)? {
                println!("Permanently deleted quarantine entry '{id}'.");
            } else {
                return Err(CmdErr::Fail(format!("Quarantine entry '{id}' not found.")));
            }
        }
        "purge" => {
            let n = vault.purge_expired(days.saturating_mul(86_400))?;
            println!("Purged {n} expired quarantine item(s) older than {days} day(s).");
        }
        other => return Err(CmdErr::Usage(format!("Unknown quarantine command '{other}'."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_exclude(args: &[String]) -> CmdResult {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let (mut exclusions_path, mut note, mut pos) = (default_paths().exclusions_path, String::from("user exclusion"), Vec::new());
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--exclusions" => exclusions_path = next_path(args, &mut i, "--exclusions")?,
            "--note" => note = next_str(args, &mut i, "--note")?.to_string(),
            s => pos.push(s),
        }
        i += 1;
    }

    let store = ExclusionStore::open(&exclusions_path)?;
    match action {
        "list" => {
            let list = store.list()?;
            println!("SHA-256 exclusions ({}):", list.hashes.len());
            for (h, n) in list.hashes { println!("  {h}  ({n})"); }
            println!("Path exclusions ({}):", list.paths.len());
            for (p, n) in list.paths { println!("  {p}  ({n})"); }
        }
        "add-path" => {
            let raw = pos.first().ok_or_else(|| CmdErr::Usage("Missing path to exclude.".into()))?;
            println!("Added path exclusion: {}", store.add_path(Path::new(raw), &note)?);
        }
        "add-hash" => {
            let hex = pos.first().ok_or_else(|| CmdErr::Usage("Missing 64-char SHA-256 hash.".into()))?;
            store.add_hash_hex(hex, &note)?;
            println!("Added SHA-256 exclusion: {}", hex.to_ascii_lowercase());
        }
        "remove" => {
            let target = pos.first().ok_or_else(|| CmdErr::Usage("Missing path or SHA-256 hash to remove.".into()))?;
            let removed = match parse_sha256_hex(target) {
                Ok(d) => store.remove_hash(&d)?,
                Err(_) => store.remove_path(Path::new(target))?,
            };
            if removed {
                println!("Removed exclusion '{target}'.");
            } else {
                return Err(CmdErr::Fail(format!("Exclusion '{target}' not found.")));
            }
        }
        other => return Err(CmdErr::Usage(format!("Unknown exclude command '{other}'."))),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_selftest() -> ExitCode {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();
    let synth = decode_synthetic_marker_for_test();
    let cases = [
        ("clean_notes.txt", b"Hello from RubberAV benign test file.".to_vec(), Severity::Clean),
        ("eicar.com", decode_eicar_for_test(), Severity::Malicious),
        ("synthetic_marker.bin", synth.into_bytes(), Severity::Malicious),
        ("report.pdf.exe", b"stub".to_vec(), Severity::Suspicious),
        ("photo_\u{202E}gpj.exe", b"stub".to_vec(), Severity::Malicious),
    ];
    let mut passed = 0usize;
    for (name, bytes, expected) in &cases {
        let v = engine.scan_bytes(Path::new(name), bytes, &cfg);
        let ok = v.severity == *expected;
        passed += usize::from(ok);
        println!(
            "[{}] {:<28} -> {:<10} (score {:>3}/100, {:>5} us, {} findings)",
            if ok { "PASS" } else { "FAIL" }, name, v.severity, v.score, v.elapsed_us, v.findings.len()
        );
    }
    println!("\nRubberAV selftest: {passed}/{} passed (run `cargo test` for full suite).", cases.len());
    if passed == cases.len() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
