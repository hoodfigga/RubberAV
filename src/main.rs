use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rubber::behavior::{read_hkcu_run_values, HKCU_RUN_KEYS};
use rubber::exclusions::parse_sha256_hex;
use rubber::signatures::{decode_eicar_for_test, SYNTHETIC_TEST_MARKER_PARTS};
use rubber::{
    audit_scheduled_tasks, default_protected_user_dirs, default_tasks_dir, default_watch_paths,
    detect_sysmon_status, evaluate_connection, evaluate_domain, evaluate_persistence_entry,
    evaluate_process, generate_rule_keypair, generate_sysmon_config_xml, harden_directory_acl,
    install_service, launch_desktop_app, load_rules_dir, query_lsass_run_as_ppl,
    query_service_status, run_as_windows_service, scan_process_memory, sign_rules_file,
    snapshot_dns_cache, snapshot_processes, snapshot_tcp_connections, start_dashboard,
    start_dashboard_with_stores, start_etw_sensor, start_service, stop_service, test_rules_dir,
    uninstall_service, verify_or_seal_binary_integrity, verify_rules_file, AppPaths, BackupVault,
    BehaviorConfig, BehaviorMonitor, EventHub, ExclusionStore, HashFeedDb, IntegrityStatus,
    LoadedRulePack, PersistenceEntry, QuarantineVault, RansomwareConfig, RansomwareGuard,
    RealtimeShield, ScanCache, ScanConfig, ScanEngine, Severity, ShieldEvent, TrustStatus,
    WatchConfig, WfpBlocker, DEFAULT_RETENTION_SECS,
};

static CTRL_C_PRESSED: AtomicBool = AtomicBool::new(false);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "app" | "gui" => run_desktop_app(&args[1..]),
        "protect" => run_protect(&args[1..]),
        "scan" => run_scan(&args[1..]),
        "watch" => run_watch(&args[1..]),
        "monitor" => run_monitor(&args[1..]),
        "ps" => run_ps_audit(&args[1..]),
        "memscan" => run_memscan(&args[1..]),
        "net" => run_net_audit(&args[1..]),
        "wfp" => run_wfp(&args[1..]),
        "sysmon" => run_sysmon(&args[1..]),
        "tasks" => run_tasks_audit(&args[1..]),
        "rules" => run_rules(&args[1..]),
        "service" => run_service(&args[1..]),
        "quarantine" => run_quarantine(&args[1..]),
        "recover" => run_recover(&args[1..]),
        "exclude" => run_exclude(&args[1..]),
        "ui" => run_ui(&args[1..]),
        "doctor" => run_doctor(&args[1..]),
        "selftest" => run_selftest(),
        other => {
            eprintln!("Unknown subcommand '{other}'.");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    println!(
        "RubberAV v1.4.0 (Open-source user-mode Windows antivirus)\n\
         Usage:\n  \
           rubber app [--arm]   (launch standalone native desktop application dialog)\n  \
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
           rubber rules <list | test [dir] [--pubkey <pub>] | keygen <dir> | sign <file> --key <priv> | verify <file> --pubkey <pub> | import-csv <file> [--source <name>]>\n  \
           rubber service <status | install | uninstall | start | stop | run>\n  \
           rubber recover <list | rollback [dir]> [--backup-dir <dir>]\n  \
           rubber quarantine <list | restore <id> [--to <path>] [--no-exclude] | delete <id> | purge [--days N]>\n  \
           rubber exclude <list | add-path <path> | add-hash <sha256> | remove <path_or_sha256>>\n  \
           rubber ui [--port 17890]\n  \
           rubber doctor [--harden]\n  \
           rubber selftest"
    );
}

fn run_desktop_app(args: &[String]) -> ExitCode {
    let auto_arm = args.iter().any(|a| a == "--arm");
    let paths = AppPaths {
        data_dir: default_data_dir(),
        cache_path: default_cache_path(),
        vault_dir: default_vault_dir(),
        backup_dir: default_backup_dir(),
        exclusions_path: default_exclusions_path(),
        rules_dir: default_rules_dir(),
        feed_db_path: default_feed_db_path(),
        manifest_path: default_manifest_path(),
    };
    match launch_desktop_app(paths, auto_arm) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn default_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("Rubber")
    } else {
        std::env::temp_dir().join("Rubber")
    }
}

fn default_cache_path() -> PathBuf {
    default_data_dir().join("cache.redb")
}

fn default_vault_dir() -> PathBuf {
    default_data_dir().join("quarantine")
}

fn default_backup_dir() -> PathBuf {
    default_data_dir().join("recovery")
}

fn default_rules_dir() -> PathBuf {
    default_data_dir().join("rules")
}

fn default_feed_db_path() -> PathBuf {
    default_data_dir().join("rules_hashes.redb")
}

fn default_exclusions_path() -> PathBuf {
    default_data_dir().join("exclusions.redb")
}

fn default_manifest_path() -> PathBuf {
    default_data_dir().join("integrity.manifest")
}

fn build_engine_with_rules(
    rules_dir: &Path,
    pubkey: Option<&Path>,
    feed_db_path: &Path,
) -> Result<(ScanEngine, LoadedRulePack, Option<Arc<HashFeedDb>>), String> {
    let feed_db = if feed_db_path.exists() {
        Some(Arc::new(HashFeedDb::open(feed_db_path)?))
    } else {
        None
    };
    let feed_gen = feed_db
        .as_ref()
        .map(|f| f.count_and_generation().1)
        .unwrap_or(0);
    let pack = load_rules_dir(rules_dir, pubkey, feed_gen)?;
    let engine = ScanEngine::with_rules(pack.clone(), feed_db.clone());
    Ok((engine, pack, feed_db))
}

#[cfg(windows)]
fn install_ctrl_c_handler() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        CTRL_C_PRESSED.store(true, Ordering::SeqCst);
        1
    }
    unsafe {
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(not(windows))]
fn install_ctrl_c_handler() {}

fn run_rules(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    let mut rules_dir = default_rules_dir();
    let mut feed_db_path = default_feed_db_path();
    let mut key_path: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut source_name = String::from("external_feed");
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            "--feed-db" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    feed_db_path = PathBuf::from(p);
                }
            }
            "--key" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    key_path = Some(PathBuf::from(p));
                }
            }
            "--pubkey" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    pubkey_path = Some(PathBuf::from(p));
                }
            }
            "--source" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    source_name = s.clone();
                }
            }
            s => positional.push(s),
        }
        i += 1;
    }

    match action {
        "list" => {
            match build_engine_with_rules(&rules_dir, pubkey_path.as_deref(), &feed_db_path) {
                Ok((engine, pack, feed)) => {
                    let (feed_count, feed_gen) = feed
                        .as_ref()
                        .map(|f| f.count_and_generation())
                        .unwrap_or((0, 0));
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
                    println!(
                        "External hash feed   : {} SHA-256 hashes (gen={})",
                        feed_count, feed_gen
                    );
                    println!(
                        "Effective rules ver  : 0x{:08x}",
                        engine.signatures.effective_rules_version()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Failed loading rules: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "test" => {
            let target_dir = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or(rules_dir);
            match test_rules_dir(&target_dir, pubkey_path.as_deref()) {
                Ok(rep) => {
                    println!(
                        "Rule Staging Smoke Test ({}): {}",
                        target_dir.display(),
                        if rep.passed { "PASS" } else { "FAIL" }
                    );
                    println!(
                        "  files={} | rules={} | clean_fps={} | synthetic_detected={}",
                        rep.files_checked,
                        rep.total_rules,
                        rep.clean_corpus_fps,
                        rep.synthetic_detected
                    );
                    for w in &rep.warnings {
                        println!("  [WARN] {w}");
                    }
                    if rep.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("Rule staging test FAILED: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "keygen" => {
            let out_dir = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(default_rules_dir);
            match generate_rule_keypair(&out_dir) {
                Ok((priv_p, pub_p)) => {
                    println!("Generated Ed25519 rule signing keypair:");
                    println!("  private key (keep offline): {}", priv_p.display());
                    println!("  public key  (distribute)  : {}", pub_p.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Keygen failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "sign" => {
            let Some(&rules_file) = positional.first() else {
                eprintln!("Usage: rubber rules sign <rules_file> --key <private_key>");
                return ExitCode::from(2);
            };
            let Some(ref priv_key) = key_path else {
                eprintln!("Missing --key <private_key>");
                return ExitCode::from(2);
            };
            match sign_rules_file(Path::new(rules_file), priv_key) {
                Ok(sig_p) => {
                    println!("Signed '{}' -> {}", rules_file, sig_p.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Signing failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "verify" => {
            let Some(&rules_file) = positional.first() else {
                eprintln!("Usage: rubber rules verify <rules_file> --pubkey <public_key>");
                return ExitCode::from(2);
            };
            let Some(ref pub_key) = pubkey_path else {
                eprintln!("Missing --pubkey <public_key>");
                return ExitCode::from(2);
            };
            match verify_rules_file(Path::new(rules_file), pub_key) {
                Ok(()) => {
                    println!("OK: Ed25519 signature valid for '{rules_file}'.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("INVALID: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "import-csv" => {
            let Some(&feed_file) = positional.first() else {
                eprintln!("Usage: rubber rules import-csv <csv_or_txt_file> [--source <name>]");
                return ExitCode::from(2);
            };
            match HashFeedDb::open(&feed_db_path)
                .and_then(|db| db.import_feed_file(Path::new(feed_file), &source_name))
            {
                Ok(count) => {
                    println!(
                        "Imported {count} SHA-256 hash(es) into {} (source={source_name}).",
                        feed_db_path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Feed import failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("Unknown rules subcommand '{other}'.");
            ExitCode::from(2)
        }
    }
}

fn run_service(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };
    match action {
        "status" => match query_service_status() {
            Ok(st) => {
                println!("Windows Service ({}) : {}", rubber::SERVICE_NAME, st.as_str());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Service query failed: {e}");
                ExitCode::from(1)
            }
        },
        "install" => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Cannot locate current executable: {e}");
                    return ExitCode::from(1);
                }
            };
            match install_service(&exe) {
                Ok(()) => {
                    println!(
                        "Installed Windows Service '{}' ({}) running as LOCAL SYSTEM.",
                        rubber::SERVICE_NAME,
                        exe.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Service install failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "uninstall" => match uninstall_service() {
            Ok(()) => {
                println!("Uninstalled Windows Service '{}'.", rubber::SERVICE_NAME);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Service uninstall failed: {e}");
                ExitCode::from(1)
            }
        },
        "start" => match start_service() {
            Ok(()) => {
                println!("Started Windows Service '{}'.", rubber::SERVICE_NAME);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Service start failed: {e}");
                ExitCode::from(1)
            }
        },
        "stop" => match stop_service() {
            Ok(()) => {
                println!("Stopped Windows Service '{}'.", rubber::SERVICE_NAME);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Service stop failed: {e}");
                ExitCode::from(1)
            }
        },
        "run" => {
            match run_as_windows_service(|stop_flag| {
                let data_dir = default_data_dir();
                let _ = harden_directory_acl(&data_dir);
                let (engine, _, _) = build_engine_with_rules(
                    &default_rules_dir(),
                    None,
                    &default_feed_db_path(),
                )
                .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));
                let engine = Arc::new(engine);
                let cache = ScanCache::open(&default_cache_path()).ok().map(Arc::new);
                let vault = QuarantineVault::open(&default_vault_dir()).ok().map(Arc::new);

                let watch_dirs = default_watch_paths();
                let fs_handle = if !watch_dirs.is_empty() {
                    RealtimeShield::start(
                        Arc::clone(&engine),
                        ScanConfig::default(),
                        WatchConfig {
                            paths: watch_dirs,
                            recursive: true,
                            debounce: Duration::from_millis(150),
                            auto_quarantine: true,
                            ignore_prefixes: vec![data_dir.clone()],
                        },
                        cache,
                        vault,
                        |_| {},
                    )
                    .ok()
                } else {
                    None
                };
                let beh_handle = BehaviorMonitor::start(BehaviorConfig::default(), |_| {}).ok();
                let etw_handle = start_etw_sensor(|_| {}).ok();

                while !stop_flag.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                }

                if let Some(h) = etw_handle {
                    h.stop();
                }
                if let Some(h) = beh_handle {
                    let _ = h.stop();
                }
                if let Some(h) = fs_handle {
                    let _ = h.stop();
                }
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("Unknown service subcommand '{other}'.");
            ExitCode::from(2)
        }
    }
}

fn run_net_audit(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut show_all = false;
    let mut rules_dir = default_rules_dir();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            other => {
                eprintln!("Unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let started = Instant::now();
    let pack = load_rules_dir(&rules_dir, None, 0).unwrap_or_default();
    let conns = match snapshot_tcp_connections() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("TCP snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };

    let mut alerts = 0usize;
    let mut malicious = 0usize;
    for c in &conns {
        if let Some(alert) = evaluate_connection(c, &pack.ip_rules) {
            alerts += 1;
            if alert.severity == Severity::Malicious {
                malicious += 1;
            }
            if json_mode {
                println!("{}", alert.to_json());
            } else {
                println!(
                    "[NET {:<10}] score={:>3}/100 {} (pid={}) -> {}:{} ({})",
                    alert.severity.as_str(),
                    alert.score,
                    c.exe_name,
                    c.pid,
                    c.remote_ip,
                    c.remote_port,
                    c.state
                );
                for f in &alert.findings {
                    println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
                }
            }
        } else if show_all && !json_mode && !c.remote_ip.is_unspecified() {
            println!(
                "[NET CLEAN     ] {:<20} pid={:<6} {}:{} -> {}:{} ({})",
                c.exe_name, c.pid, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.state
            );
        }
    }

    let dns_entries = snapshot_dns_cache();
    let mut dns_alerts = 0usize;
    let mut seen_domains = std::collections::HashSet::new();
    for entry in &dns_entries {
        let key = entry.domain.to_ascii_lowercase();
        if !seen_domains.insert(key) {
            continue;
        }
        if let Some(alert) = evaluate_domain(&entry.domain, &pack.domain_rules) {
            dns_alerts += 1;
            if alert.severity == Severity::Malicious {
                malicious += 1;
            }
            if json_mode {
                println!("{}", alert.to_json());
            } else {
                println!(
                    "[DNS {:<10}] score={:>3}/100 {}",
                    alert.severity.as_str(),
                    alert.score,
                    alert.domain
                );
                for f in &alert.findings {
                    println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
                }
            }
        }
    }

    if !json_mode {
        println!(
            "\nNetwork audit finished in {:.1} ms | Active TCP rows: {} (Alerts: {}) | Cached DNS domains: {} (Alerts: {}) | Malicious: {}",
            started.elapsed().as_secs_f64() * 1000.0,
            conns.len(),
            alerts,
            seen_domains.len(),
            dns_alerts,
            malicious
        );
    }

    if malicious > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_wfp(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        eprintln!("Usage: rubber wfp <block-ip <ipv4> | isolate-app <exe_path>>");
        return ExitCode::from(2);
    };
    let Some(target) = args.get(1) else {
        eprintln!("Missing target argument for `rubber wfp {action}`");
        return ExitCode::from(2);
    };

    let mut blocker = match WfpBlocker::open_dynamic() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("WFP dynamic session failed: {e}");
            return ExitCode::from(1);
        }
    };

    let filter_id = match action {
        "block-ip" => {
            let Ok(ip) = target.parse::<std::net::Ipv4Addr>() else {
                eprintln!("Invalid IPv4 address '{target}'");
                return ExitCode::from(2);
            };
            match blocker.block_remote_ipv4(ip, "CLI dynamic block") {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            }
        }
        "isolate-app" => match blocker.isolate_app(Path::new(target), "CLI dynamic isolation") {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        },
        other => {
            eprintln!("Unknown wfp action '{other}'. Expected `block-ip` or `isolate-app`.");
            return ExitCode::from(2);
        }
    };

    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    install_ctrl_c_handler();
    println!(
        "WFP dynamic Ring-0 filter ACTIVE (id={filter_id}, action={action}, target={target}).\n\
         Loopback and Rubber self-exemptions installed. Press Ctrl+C to release automatically."
    );
    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(blocker);
    println!("\nWFP dynamic session closed; all filters auto-removed.");
    ExitCode::SUCCESS
}

fn run_sysmon(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("status") | None => {
            let st = detect_sysmon_status();
            println!("Sysmon Co-Pilot status : {}", st.as_str());
            if st == rubber::SysmonStatus::NotInstalled {
                println!(
                    "Tip: Install Microsoft Sysinternals Sysmon separately, then apply `rubber sysmon config > sysmon_rubber.xml` with `sysmon64 -c sysmon_rubber.xml` for Ring-0 Event 27 PE drop blocking."
                );
            }
            ExitCode::SUCCESS
        }
        Some("config") => {
            print!("{}", generate_sysmon_config_xml());
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("Unknown sysmon subcommand '{other}'. Expected `status` or `config`.");
            ExitCode::from(2)
        }
    }
}

fn run_memscan(args: &[String]) -> ExitCode {
    let mut target_pid: Option<u32> = None;
    let mut include_jit = false;
    let mut json_mode = false;
    let mut rules_dir = default_rules_dir();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse::<u32>().ok()) {
                    target_pid = Some(p);
                } else {
                    eprintln!("--pid expects a numeric process ID");
                    return ExitCode::from(2);
                }
            }
            "--include-jit" => include_jit = true,
            "--json" => json_mode = true,
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            other => {
                eprintln!("Unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let started = Instant::now();
    let (engine, _, _) =
        build_engine_with_rules(&rules_dir, None, &default_feed_db_path())
            .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));

    let report = match scan_process_memory(target_pid, include_jit, &engine.signatures) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Memory scan failed: {e}");
            return ExitCode::from(1);
        }
    };

    let mut malicious = 0usize;
    for alert in &report.alerts {
        if alert.severity == Severity::Malicious {
            malicious += 1;
        }
        if json_mode {
            println!("{}", alert.to_json());
        } else {
            println!(
                "[MEM {:<10}] score={:>3}/100 {} (pid={}, exec_regions={})",
                alert.severity.as_str(),
                alert.score,
                alert.exe_name,
                alert.pid,
                alert.regions_scanned
            );
            for f in &alert.findings {
                println!(
                    "    +{} [{}]{} {}",
                    f.score,
                    f.rule_id,
                    f.mitre
                        .as_deref()
                        .map(|m| format!(" ({m})"))
                        .unwrap_or_default(),
                    f.detail
                );
            }
        }
    }

    if !json_mode {
        println!(
            "\nMemory scan finished in {:.1} ms | Processes scanned: {} (skipped: {}) | Private exec regions: {} | Alerts: {} (Malicious: {})",
            started.elapsed().as_secs_f64() * 1000.0,
            report.processes_scanned,
            report.processes_skipped,
            report.regions_inspected,
            report.alerts.len(),
            malicious
        );
    }

    if malicious > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_tasks_audit(args: &[String]) -> ExitCode {
    let mut tasks_dir = default_tasks_dir();
    let mut json_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--dir" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    tasks_dir = PathBuf::from(p);
                }
            }
            other => {
                eprintln!("Unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let started = Instant::now();
    let audit = audit_scheduled_tasks(&tasks_dir);
    for a in &audit.alerts {
        if json_mode {
            println!("{}", a.to_json());
        } else {
            println!(
                "[TASK {:<10}] score={:>3}/100 {} = {}",
                a.severity.as_str(),
                a.score,
                a.subject,
                a.detail_line
            );
            for f in &a.findings {
                println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
            }
        }
    }
    if !json_mode {
        println!(
            "\nScheduled tasks audit finished in {:.1} ms | Tasks parsed: {} | High-risk alerts: {}",
            started.elapsed().as_secs_f64() * 1000.0,
            audit.total_tasks_parsed,
            audit.alerts.len()
        );
    }
    if !audit.alerts.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_protect(args: &[String]) -> ExitCode {
    let mut watch_paths: Vec<PathBuf> = Vec::new();
    let mut ransom_dirs: Vec<PathBuf> = Vec::new();
    let mut rules_dir = default_rules_dir();
    let mut pubkey_path: Option<PathBuf> = None;
    let mut auto_quarantine = false;
    let mut auto_rollback = true;
    let mut freeze_offenders = false;
    let mut auto_terminate = false;
    let mut wfp_block = false;
    let mut json_mode = false;
    let mut ui_port: Option<u16> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quarantine" => auto_quarantine = true,
            "--freeze" => freeze_offenders = true,
            "--no-rollback" => auto_rollback = false,
            "--terminate" => auto_terminate = true,
            "--wfp-block" => wfp_block = true,
            "--json" => json_mode = true,
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            "--pubkey" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    pubkey_path = Some(PathBuf::from(p));
                }
            }
            "--ransom-dir" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    ransom_dirs.push(PathBuf::from(p));
                } else {
                    eprintln!("--ransom-dir expects a directory path");
                    return ExitCode::from(2);
                }
            }
            "--ui" => {
                let next_port = args.get(i + 1).and_then(|s| s.parse::<u16>().ok());
                if let Some(p) = next_port {
                    ui_port = Some(p);
                    i += 1;
                } else {
                    ui_port = Some(17890);
                }
            }
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag '{flag}'");
                return ExitCode::from(2);
            }
            p => watch_paths.push(PathBuf::from(p)),
        }
        i += 1;
    }

    if watch_paths.is_empty() {
        watch_paths = default_watch_paths();
    }
    if ransom_dirs.is_empty() {
        ransom_dirs = default_protected_user_dirs();
    }

    let data_dir = default_data_dir();
    let _ = harden_directory_acl(&data_dir);

    let (engine_raw, loaded_pack, _) = match build_engine_with_rules(
        &rules_dir,
        pubkey_path.as_deref(),
        &default_feed_db_path(),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Rule load failed: {e}");
            return ExitCode::from(1);
        }
    };
    let engine = Arc::new(engine_raw);

    // Optional Ring-0 dynamic WFP session: enforces external `ip` block rules in inbox tcpip.sys while running.
    let _wfp_session = if wfp_block {
        match WfpBlocker::open_dynamic() {
            Ok(mut blocker) => {
                let mut count = 0usize;
                for rule in &loaded_pack.ip_rules {
                    if blocker.block_remote_ipv4(rule.ip, &rule.rule_id).is_ok() {
                        count += 1;
                    }
                }
                if !json_mode {
                    println!(
                        "  wfp-blocker : ACTIVE (dynamic session, {} IP block filter(s) installed)",
                        count
                    );
                }
                Some(blocker)
            }
            Err(msg) => {
                if !json_mode {
                    println!("  wfp-blocker : {msg}");
                }
                None
            }
        }
    } else {
        None
    };

    let cache_path = default_cache_path();
    let vault_dir = default_vault_dir();
    let backup_dir = default_backup_dir();
    let exclusions_path = default_exclusions_path();

    let mut scan_cfg = ScanConfig::default();
    if exclusions_path.exists() {
        if let Ok(snap) = ExclusionStore::open(&exclusions_path).and_then(|s| s.snapshot()) {
            scan_cfg.exclusions = snap;
        }
    }

    let cache = ScanCache::open(&cache_path).ok().map(Arc::new);
    let vault = QuarantineVault::open(&vault_dir).ok().map(Arc::new);
    let hub = Arc::new(EventHub::new());

    // 1. Real-Time Filesystem Shield.
    let watch_cfg = WatchConfig {
        paths: watch_paths.clone(),
        recursive: true,
        debounce: Duration::from_millis(150),
        auto_quarantine,
        ignore_prefixes: vec![data_dir.clone()],
    };
    let hub_fs = Arc::clone(&hub);
    let fs_handle = match RealtimeShield::start(
        Arc::clone(&engine),
        scan_cfg,
        watch_cfg,
        cache,
        vault.clone(),
        move |ev| match ev {
            ShieldEvent::Scanned {
                verdict,
                quarantined_id,
            } => {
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
                    if json_mode {
                        println!("{}", verdict.to_json());
                    } else {
                        println!(
                            "[SHIELD {:<10}] score={:>3}/100 {} {}",
                            verdict.severity.as_str(),
                            verdict.score,
                            verdict.path.display(),
                            quarantined_id
                                .as_deref()
                                .map(|id| format!("[QUARANTINED id={id}]"))
                                .unwrap_or_default()
                        );
                    }
                }
            }
            ShieldEvent::QuarantineError { path, error } => {
                eprintln!("[SHIELD QUAR ERR] {}: {error}", path.display());
            }
            ShieldEvent::ScanError { path, error } => {
                eprintln!("[SHIELD SCAN ERR] {}: {error}", path.display());
            }
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start File Shield: {e}");
            return ExitCode::from(1);
        }
    };

    // 2. Process, Command-Line & Registry Persistence Monitor.
    let hub_beh = Arc::clone(&hub);
    let beh_handle = match BehaviorMonitor::start(
        BehaviorConfig {
            poll_interval: Duration::from_millis(200),
            watch_registry: true,
            auto_terminate,
            audit_existing: false,
        },
        move |alert| {
            hub_beh.behavior_alerts.fetch_add(1, Ordering::Relaxed);
            hub_beh.push_event(
                alert.source,
                alert.severity.as_str(),
                alert.subject.clone(),
                alert.detail_line.clone(),
            );
            if json_mode {
                println!("{}", alert.to_json());
            } else {
                println!(
                    "[BEH    {:<10}] score={:>3}/100 {} {}",
                    alert.severity.as_str(),
                    alert.score,
                    alert.subject,
                    if alert.terminated { "[TERMINATED]" } else { "" }
                );
            }
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs_handle.stop();
            eprintln!("Failed to start Behavioral Monitor: {e}");
            return ExitCode::from(1);
        }
    };

    // 3. Optional ETW Real-Time PowerShell / Kernel-Process Sensor (activates automatically if elevated).
    let hub_etw = Arc::clone(&hub);
    let etw_handle = match start_etw_sensor(move |alert| {
        hub_etw.behavior_alerts.fetch_add(1, Ordering::Relaxed);
        hub_etw.push_event(
            alert.source,
            alert.severity.as_str(),
            alert.subject.clone(),
            alert.detail_line.clone(),
        );
        if json_mode {
            println!("{}", alert.to_json());
        } else {
            println!(
                "[ETW    {:<10}] score={:>3}/100 {}",
                alert.severity.as_str(),
                alert.score,
                alert.subject
            );
        }
    }) {
        Ok(h) => Some(h),
        Err(msg) => {
            if !json_mode {
                println!("  etw-sensor  : {msg}");
            }
            None
        }
    };

    // 4. Ransomware Guard (canaries + document snapshots + optional Restart Manager freeze + auto-rollback).
    let hub_rw = Arc::clone(&hub);
    let mut rw_cfg = RansomwareConfig::with_defaults(backup_dir.clone());
    rw_cfg.protected_dirs = ransom_dirs.clone();
    rw_cfg.auto_rollback = auto_rollback;
    rw_cfg.freeze_offenders = freeze_offenders;
    let (rw_handle, shared_backup) = if !ransom_dirs.is_empty() {
        match RansomwareGuard::start(rw_cfg, move |alert| {
            hub_rw.ransomware_alerts.fetch_add(1, Ordering::Relaxed);
            hub_rw
                .files_restored
                .fetch_add(alert.restored_files.len() as u64, Ordering::Relaxed);
            hub_rw.push_event(
                "ransomware",
                "MALICIOUS",
                alert.rule_id.clone(),
                format!("{} (restored {})", alert.detail, alert.restored_files.len()),
            );
            if json_mode {
                println!("{}", alert.to_json());
            } else {
                println!(
                    "[RANSOM MALICIOUS ] [{}] {} | Frozen PIDs: {:?}, Restored: {}, Removed: {}",
                    alert.rule_id,
                    alert.detail,
                    alert.frozen_pids,
                    alert.restored_files.len(),
                    alert.removed_ransom_files.len()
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

    // 5. Optional Localhost Dashboard (shares open redb vault handles to avoid Windows lock conflict).
    let ui_handle = if let Some(port) = ui_port {
        match start_dashboard_with_stores(
            port,
            Arc::clone(&engine),
            vault_dir,
            exclusions_path,
            backup_dir,
            vault.clone(),
            shared_backup,
            Arc::clone(&hub),
        ) {
            Ok(h) => {
                if !json_mode {
                    println!("  dashboard   : {}", h.url());
                }
                Some(h)
            }
            Err(e) => {
                eprintln!("Warning: dashboard failed to start ({e})");
                None
            }
        }
    } else {
        None
    };

    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    install_ctrl_c_handler();

    if !json_mode {
        println!(
            "Rubber Protection ACTIVE (quarantine={}, freeze={}, rollback={}, terminate={}, etw={}). Press Ctrl+C to stop.",
            auto_quarantine,
            freeze_offenders,
            auto_rollback,
            auto_terminate,
            etw_handle.is_some()
        );
        for d in &watch_paths {
            println!("  file-shield : {}", d.display());
        }
        for d in &ransom_dirs {
            println!("  ransom-guard: {}", d.display());
        }
    }

    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }

    if let Some(h) = ui_handle {
        h.stop();
    }
    if let Some(h) = etw_handle {
        h.stop();
    }
    let rw_stats = rw_handle.map(|h| h.stop()).unwrap_or_default();
    let beh_stats = beh_handle.stop();
    let fs_stats = fs_handle.stop();

    if !json_mode {
        println!(
            "\nRubber stopped | Files scanned: {}, Quarantined: {} | New procs: {}, Reg changes: {}, Beh alerts: {} | Backed up: {}, Restored: {}",
            fs_stats.files_scanned,
            fs_stats.files_quarantined,
            beh_stats.processes_observed,
            beh_stats.registry_changes,
            beh_stats.alerts_emitted,
            rw_stats.files_backed_up,
            rw_stats.files_restored
        );
    }
    ExitCode::SUCCESS
}

fn run_ui(args: &[String]) -> ExitCode {
    let mut port: u16 = 17890;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--port" {
            i += 1;
            if let Some(p) = args.get(i).and_then(|s| s.parse::<u16>().ok()) {
                port = p;
            } else {
                eprintln!("--port expects a valid TCP port (1-65535)");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (engine, _, _) =
        build_engine_with_rules(&default_rules_dir(), None, &default_feed_db_path())
            .unwrap_or_else(|_| (ScanEngine::new(), LoadedRulePack::default(), None));
    let hub = Arc::new(EventHub::new());
    let handle = match start_dashboard(
        port,
        Arc::new(engine),
        default_vault_dir(),
        default_exclusions_path(),
        default_backup_dir(),
        hub,
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start dashboard: {e}");
            return ExitCode::from(1);
        }
    };

    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    install_ctrl_c_handler();
    println!(
        "Rubber Localhost Dashboard listening at {} (press Ctrl+C to stop)",
        handle.url()
    );
    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
    handle.stop();
    println!("\nDashboard stopped.");
    ExitCode::SUCCESS
}

fn run_recover(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };
    let mut backup_dir = default_backup_dir();
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--backup-dir" {
            i += 1;
            if let Some(p) = args.get(i) {
                backup_dir = PathBuf::from(p);
            }
        } else {
            positional.push(args[i].as_str());
        }
        i += 1;
    }

    let vault = match BackupVault::open(&backup_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Failed to open recovery backup vault: {e}");
            return ExitCode::from(1);
        }
    };

    match action {
        "list" => match vault.list() {
            Ok(entries) => {
                println!("Backed-up documents ({}):", entries.len());
                for e in entries.iter().take(50) {
                    println!(
                        "  {} ({} B, entropy={:.2})",
                        e.original_path.display(),
                        e.file_size,
                        e.baseline_entropy
                    );
                }
                if entries.len() > 50 {
                    println!("  ... and {} more", entries.len() - 50);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to list backups: {e}");
                ExitCode::from(1)
            }
        },
        "rollback" => {
            let prefix = positional.first().map(Path::new);
            match vault.rollback_all(prefix) {
                Ok(restored) => {
                    println!("Restored {} modified/deleted document(s).", restored.len());
                    for p in restored {
                        println!("  restored: {}", p.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Rollback failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("Unknown recover subcommand '{other}'.");
            ExitCode::from(2)
        }
    }
}

fn run_doctor(args: &[String]) -> ExitCode {
    let apply_harden = args.iter().any(|a| a == "--harden");
    let data_dir = default_data_dir();
    println!("RubberAV Health & Hardening Doctor\n==================================");
    println!("Data directory  : {}", data_dir.display());

    if apply_harden {
        match harden_directory_acl(&data_dir) {
            Ok(sddl) => println!("NTFS ACL        : HARDENED ({sddl})"),
            Err(e) => {
                eprintln!("NTFS ACL        : FAILED ({e})");
                return ExitCode::from(1);
            }
        }
    } else {
        println!("NTFS ACL        : pass `--harden` to apply strict SYSTEM+Admin+Owner DACL");
    }

    if let Ok(exe) = std::env::current_exe() {
        match verify_or_seal_binary_integrity(&exe, &default_manifest_path()) {
            Ok(IntegrityStatus::Initialized { sha256 }) => {
                println!("Binary Integrity: INITIALIZED (DPAPI-sealed sha256={sha256})");
            }
            Ok(IntegrityStatus::Verified { sha256 }) => {
                println!("Binary Integrity: VERIFIED (sha256={sha256})");
            }
            Ok(IntegrityStatus::Tampered { expected, actual }) => {
                println!(
                    "Binary Integrity: CHANGED (expected={expected}, actual={actual}; expected after rebuild)"
                );
            }
            Err(e) => eprintln!("Binary Integrity: ERROR ({e})"),
        }
    }

    let svc = query_service_status()
        .map(|s| s.as_str().to_string())
        .unwrap_or_else(|e| format!("error ({e})"));
    println!("Windows Service : {} ({})", rubber::SERVICE_NAME, svc);
    let lsass_ppl = query_lsass_run_as_ppl();
    println!(
        "LSASS PPL       : {}",
        if lsass_ppl {
            "ENABLED (RunAsPPL=1)"
        } else {
            "disabled (recommended: enable HKLM\\...\\Lsa\\RunAsPPL=1)"
        }
    );
    let sysmon = detect_sysmon_status();
    println!(
        "Sysmon Co-Pilot : {} (run `rubber sysmon config` for Event 27 PE-block XML)",
        sysmon.as_str()
    );

    let (rules_info, feed_info) =
        match build_engine_with_rules(&default_rules_dir(), None, &default_feed_db_path()) {
            Ok((eng, pack, feed)) => {
                let (fc, fg) = feed.map(|f| f.count_and_generation()).unwrap_or((0, 0));
                (
                    format!(
                        "{} files, {} patterns, ver=0x{:08x}",
                        pack.files_loaded.len(),
                        eng.signatures.pattern_count(),
                        eng.signatures.effective_rules_version()
                    ),
                    format!("{fc} hashes (gen={fg})"),
                )
            }
            Err(e) => (format!("error ({e})"), "n/a".to_string()),
        };
    println!("External Rules  : {rules_info}");
    println!("IOC Hash Feed   : {feed_info}");

    let cache_stats = ScanCache::open(&default_cache_path())
        .and_then(|c| c.stats())
        .map(|(v, c)| format!("{v} cached verdicts, {c} verified cert hashes"))
        .unwrap_or_else(|e| format!("unavailable ({e})"));
    println!("Verdict Cache   : {cache_stats}");

    let quar_count = QuarantineVault::open(&default_vault_dir())
        .and_then(|v| v.list())
        .map(|l| format!("{} item(s) (DPAPI-sealed ChaCha20-Poly1305 vault)", l.len()))
        .unwrap_or_else(|e| format!("unavailable ({e})"));
    println!("Quarantine      : {quar_count}");

    let procs = snapshot_processes().map(|p| p.len()).unwrap_or(0);
    let tcp = snapshot_tcp_connections().map(|c| c.len()).unwrap_or(0);
    let tasks = audit_scheduled_tasks(&default_tasks_dir());
    println!("Process Sensor  : OK ({procs} live processes)");
    println!("Network Sensor  : OK ({tcp} active IPv4 TCP entries)");
    println!(
        "Task Auditor    : OK ({} scheduled tasks parsed, {} high-risk)",
        tasks.total_tasks_parsed,
        tasks.alerts.len()
    );
    ExitCode::SUCCESS
}

fn run_watch(args: &[String]) -> ExitCode {
    let mut watch_paths: Vec<PathBuf> = Vec::new();
    let mut json_mode = false;
    let mut show_all = false;
    let mut auto_quarantine = false;
    let mut recursive = true;
    let mut debounce_ms: u64 = 150;
    let mut use_cache = true;
    let mut cache_path = default_cache_path();
    let mut vault_dir = default_vault_dir();
    let mut exclusions_path = default_exclusions_path();
    let mut rules_dir = default_rules_dir();
    let mut pubkey_path: Option<PathBuf> = None;
    let mut scan_cfg = ScanConfig::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            "--quarantine" => auto_quarantine = true,
            "--no-recursive" => recursive = false,
            "--no-archives" => scan_cfg.scan_archives = false,
            "--no-cache" => use_cache = false,
            "--no-verify" => scan_cfg.verify_signatures = false,
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            "--pubkey" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    pubkey_path = Some(PathBuf::from(p));
                }
            }
            "--debounce-ms" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    debounce_ms = v;
                } else {
                    eprintln!("--debounce-ms expects a non-negative integer");
                    return ExitCode::from(2);
                }
            }
            "--cache" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    cache_path = PathBuf::from(p);
                }
            }
            "--vault" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    vault_dir = PathBuf::from(p);
                }
            }
            "--exclusions" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    exclusions_path = PathBuf::from(p);
                }
            }
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag '{flag}'");
                return ExitCode::from(2);
            }
            p => watch_paths.push(PathBuf::from(p)),
        }
        i += 1;
    }

    if watch_paths.is_empty() {
        watch_paths = default_watch_paths();
    }

    if exclusions_path.exists() {
        match ExclusionStore::open(&exclusions_path).and_then(|s| s.snapshot()) {
            Ok(snap) => scan_cfg.exclusions = snap,
            Err(e) => eprintln!("Warning: could not load exclusions ({e})"),
        }
    }

    let (engine_raw, _, _) = match build_engine_with_rules(
        &rules_dir,
        pubkey_path.as_deref(),
        &default_feed_db_path(),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Rule load failed: {e}");
            return ExitCode::from(1);
        }
    };

    let cache = if use_cache {
        ScanCache::open(&cache_path).ok().map(Arc::new)
    } else {
        None
    };

    let vault = if auto_quarantine {
        match QuarantineVault::open(&vault_dir) {
            Ok(v) => Some(Arc::new(v)),
            Err(e) => {
                eprintln!("Failed to open quarantine vault: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let mut ignore_prefixes = vec![default_data_dir(), vault_dir.clone()];
    if let Some(p) = cache_path.parent() {
        if !p.as_os_str().is_empty() {
            ignore_prefixes.push(p.to_path_buf());
        }
    }

    let watch_cfg = WatchConfig {
        paths: watch_paths.clone(),
        recursive,
        debounce: Duration::from_millis(debounce_ms),
        auto_quarantine,
        ignore_prefixes,
    };

    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    install_ctrl_c_handler();

    let handle = match RealtimeShield::start(
        Arc::new(engine_raw),
        scan_cfg,
        watch_cfg,
        cache,
        vault,
        move |ev| match ev {
            ShieldEvent::Scanned {
                verdict,
                quarantined_id,
            } => {
                if json_mode {
                    if show_all || verdict.severity != Severity::Clean {
                        println!("{}", verdict.to_json());
                    }
                } else if show_all || verdict.severity != Severity::Clean {
                    println!(
                        "[RT {:<10}] score={:>3}/100 ({:<6}, trust={:<9}, {:>5} us) {}",
                        if verdict.excluded {
                            "EXCLUDED"
                        } else {
                            verdict.severity.as_str()
                        },
                        verdict.score,
                        verdict.file_kind.as_str(),
                        verdict.trust.as_str(),
                        verdict.elapsed_us,
                        verdict.path.display()
                    );
                    for f in &verdict.findings {
                        println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
                    }
                    if let Some(qid) = quarantined_id {
                        println!("    -> AUTO-QUARANTINED (id={qid})");
                    }
                }
            }
            ShieldEvent::QuarantineError { path, error } => {
                eprintln!("[RT QUARANTINE ERROR] {}: {error}", path.display());
            }
            ShieldEvent::ScanError { path, error } => {
                eprintln!("[RT SCAN ERROR] {}: {error}", path.display());
            }
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start real-time shield: {e}");
            return ExitCode::from(1);
        }
    };

    if !json_mode {
        println!(
            "Rubber Real-Time Shield active (debounce={}ms, auto_quarantine={}). Press Ctrl+C to stop.",
            debounce_ms, auto_quarantine
        );
        for p in &watch_paths {
            println!("  watching: {}", p.display());
        }
    }

    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }

    let stats = handle.stop();
    if !json_mode {
        println!(
            "\nShield stopped | Raw events: {} | Files scanned: {} | Threats: {} | Quarantined: {} | Errors: {}",
            stats.raw_events,
            stats.files_scanned,
            stats.threats_detected,
            stats.files_quarantined,
            stats.errors
        );
    }
    ExitCode::SUCCESS
}

fn run_monitor(args: &[String]) -> ExitCode {
    let mut cfg = BehaviorConfig::default();
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--terminate" => cfg.auto_terminate = true,
            "--audit-existing" => cfg.audit_existing = true,
            "--no-registry" => cfg.watch_registry = false,
            "--interval-ms" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    cfg.poll_interval = Duration::from_millis(v.max(50));
                } else {
                    eprintln!("--interval-ms expects an integer >= 50");
                    return ExitCode::from(2);
                }
            }
            flag => {
                eprintln!("Unknown flag '{flag}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    CTRL_C_PRESSED.store(false, Ordering::SeqCst);
    install_ctrl_c_handler();

    let interval_ms = cfg.poll_interval.as_millis();
    let auto_term = cfg.auto_terminate;
    let watch_reg = cfg.watch_registry;

    let handle = match BehaviorMonitor::start(cfg, move |alert| {
        if json_mode {
            println!("{}", alert.to_json());
        } else {
            println!(
                "[BEH {:<10}] score={:>3}/100 ({}) {}{}",
                alert.severity.as_str(),
                alert.score,
                alert.source,
                alert.subject,
                if alert.terminated { " [TERMINATED]" } else { "" }
            );
            if !alert.detail_line.is_empty() {
                println!("    cmd/val: {}", alert.detail_line);
            }
            for f in &alert.findings {
                println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
            }
        }
    }) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start behavioral monitor: {e}");
            return ExitCode::from(1);
        }
    };

    if !json_mode {
        println!(
            "Rubber Behavioral Monitor active (poll={}ms, registry_watch={}, auto_terminate={}). Press Ctrl+C to stop.",
            interval_ms, watch_reg, auto_term
        );
    }

    while !CTRL_C_PRESSED.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }

    let stats = handle.stop();
    if !json_mode {
        println!(
            "\nBehavior monitor stopped | New processes: {} | Registry changes: {} | Alerts: {} | Terminated: {}",
            stats.processes_observed,
            stats.registry_changes,
            stats.alerts_emitted,
            stats.processes_terminated
        );
    }
    ExitCode::SUCCESS
}

fn run_ps_audit(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    let mut show_all = false;
    for a in args {
        match a.as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            other => {
                eprintln!("Unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let started = Instant::now();
    let procs = match snapshot_processes() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Process snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };

    let mut proc_alerts = 0usize;
    let mut malicious = 0usize;

    for p in &procs {
        if let Some(alert) = evaluate_process(p) {
            proc_alerts += 1;
            if alert.severity == Severity::Malicious {
                malicious += 1;
            }
            if json_mode {
                println!("{}", alert.to_json());
            } else {
                println!(
                    "[PROC {:<10}] score={:>3}/100 {}",
                    alert.severity.as_str(),
                    alert.score,
                    alert.subject
                );
                if !alert.detail_line.is_empty() {
                    println!("    cmd: {}", alert.detail_line);
                }
                for f in &alert.findings {
                    println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
                }
            }
        } else if show_all && !json_mode {
            println!(
                "[PROC CLEAN     ] pid={:<6} parent={:<18} name={}",
                p.pid,
                p.parent_name.as_deref().unwrap_or("?"),
                p.exe_name
            );
        }
    }

    let mut run_entries = 0usize;
    let mut high_risk_run = 0usize;
    for &subkey in HKCU_RUN_KEYS {
        for (name, val) in read_hkcu_run_values(subkey) {
            run_entries += 1;
            let alert = evaluate_persistence_entry(&PersistenceEntry {
                key_path: format!("HKCU\\{subkey}"),
                value_name: name,
                value_data: val,
            });
            if alert.severity == Severity::Malicious {
                high_risk_run += 1;
                if json_mode {
                    println!("{}", alert.to_json());
                } else {
                    println!(
                        "[RUN  {:<10}] score={:>3}/100 {} = {}",
                        alert.severity.as_str(),
                        alert.score,
                        alert.subject,
                        alert.detail_line
                    );
                    for f in &alert.findings {
                        println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
                    }
                }
            } else if show_all && !json_mode {
                println!(
                    "[RUN  INFO      ] score={:>3}/100 {} = {}",
                    alert.score, alert.subject, alert.detail_line
                );
            }
        }
    }

    if !json_mode {
        println!(
            "\nLive audit finished in {:.1} ms | Running processes: {} (Alerts: {}, Malicious: {}) | HKCU Run entries: {} (High-risk: {})",
            started.elapsed().as_secs_f64() * 1000.0,
            procs.len(),
            proc_alerts,
            malicious,
            run_entries,
            high_risk_run
        );
    }

    if malicious > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_scan(args: &[String]) -> ExitCode {
    let mut target: Option<PathBuf> = None;
    let mut json_mode = false;
    let mut show_all = false;
    let mut do_quarantine = false;
    let mut use_cache = true;
    let mut cache_path = default_cache_path();
    let mut vault_dir = default_vault_dir();
    let mut exclusions_path = default_exclusions_path();
    let mut rules_dir = default_rules_dir();
    let mut pubkey_path: Option<PathBuf> = None;
    let mut cfg = ScanConfig::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--all" => show_all = true,
            "--quarantine" => do_quarantine = true,
            "--no-archives" => cfg.scan_archives = false,
            "--no-cache" => use_cache = false,
            "--no-verify" => cfg.verify_signatures = false,
            "--rules" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    rules_dir = PathBuf::from(p);
                }
            }
            "--pubkey" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    pubkey_path = Some(PathBuf::from(p));
                }
            }
            "--cache" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    cache_path = PathBuf::from(p);
                }
            }
            "--vault" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    vault_dir = PathBuf::from(p);
                }
            }
            "--exclusions" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    exclusions_path = PathBuf::from(p);
                }
            }
            "--threads" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    cfg.threads = v.max(1);
                } else {
                    eprintln!("--threads expects a positive integer");
                    return ExitCode::from(2);
                }
            }
            "--max-depth" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    cfg.max_archive_depth = v;
                } else {
                    eprintln!("--max-depth expects an integer");
                    return ExitCode::from(2);
                }
            }
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag '{flag}'");
                return ExitCode::from(2);
            }
            p => target = Some(PathBuf::from(p)),
        }
        i += 1;
    }

    let Some(target) = target else {
        eprintln!("Missing target path.");
        print_usage();
        return ExitCode::from(2);
    };

    if !target.exists() {
        eprintln!("Path not found: {}", target.display());
        return ExitCode::from(2);
    }

    if exclusions_path.exists() {
        match ExclusionStore::open(&exclusions_path).and_then(|s| s.snapshot()) {
            Ok(snap) => cfg.exclusions = snap,
            Err(e) => eprintln!("Warning: could not load exclusions ({e})"),
        }
    }

    let (engine, _, _) = match build_engine_with_rules(
        &rules_dir,
        pubkey_path.as_deref(),
        &default_feed_db_path(),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Rule load failed: {e}");
            return ExitCode::from(1);
        }
    };

    let cache = if use_cache {
        ScanCache::open(&cache_path).ok()
    } else {
        None
    };

    let vault = if do_quarantine {
        match QuarantineVault::open(&vault_dir) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("Failed to open quarantine vault: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let started = Instant::now();
    let (verdicts, errors) = engine.scan_path_cached(&target, &cfg, cache.as_ref());
    let total_elapsed = started.elapsed();

    let mut clean = 0usize;
    let mut excluded = 0usize;
    let mut suspicious = 0usize;
    let mut malicious = 0usize;
    let mut quarantined = 0usize;
    let mut cache_hits = 0usize;
    let mut verified_sigs = 0usize;
    let mut total_bytes = 0u64;

    for v in &verdicts {
        total_bytes += v.file_size;
        if v.from_cache {
            cache_hits += 1;
        }
        if v.excluded {
            excluded += 1;
        }
        if v.trust == TrustStatus::Verified {
            verified_sigs += 1;
        }
        match v.severity {
            Severity::Clean => clean += 1,
            Severity::Suspicious => suspicious += 1,
            Severity::Malicious => malicious += 1,
        }

        if json_mode {
            if show_all || v.severity != Severity::Clean {
                println!("{}", v.to_json());
            }
        } else if show_all || v.severity != Severity::Clean {
            println!(
                "[{:<10}] score={:>3}/100 ({:<6}, trust={:<9}, {:<8}, {:>6} us) {}",
                if v.excluded { "EXCLUDED" } else { v.severity.as_str() },
                v.score,
                v.file_kind.as_str(),
                v.trust.as_str(),
                if v.from_cache { "cached" } else { "fresh" },
                v.elapsed_us,
                v.path.display()
            );
            for f in &v.findings {
                println!("    +{} [{}] {}", f.score, f.rule_id, f.detail);
            }
        }

        if v.severity == Severity::Malicious && !v.excluded {
            if let Some(ref qv) = vault {
                match qv.quarantine_file(&v.path, v) {
                    Ok(rec) => {
                        quarantined += 1;
                        if !json_mode {
                            println!(
                                "    -> QUARANTINED (id={}, sha256={})",
                                rec.id,
                                rec.sha256_hex()
                            );
                        }
                    }
                    Err(e) => eprintln!("    -> Quarantine failed for {}: {e}", v.path.display()),
                }
            }
        }
    }

    let secs = total_elapsed.as_secs_f64().max(1e-6);
    let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / secs;

    if !json_mode {
        println!(
            "\nSummary: {} files ({:.2} MiB) in {:.1} ms ({:.1} MiB/s, {} threads) | Cache: {}/{} | Verified PEs: {} | Clean: {} (Excluded: {}), Suspicious: {}, Malicious: {} (Quarantined: {}), Errors: {}",
            verdicts.len(),
            total_bytes as f64 / (1024.0 * 1024.0),
            total_elapsed.as_secs_f64() * 1000.0,
            mb_per_sec,
            cfg.threads,
            cache_hits,
            verdicts.len(),
            verified_sigs,
            clean,
            excluded,
            suspicious,
            malicious,
            quarantined,
            errors.len()
        );
        for (p, err) in errors.iter().take(5) {
            eprintln!("  [error] {}: {err}", p.display());
        }
    }

    if malicious > 0 && quarantined < malicious {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_quarantine(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    let mut vault_dir = default_vault_dir();
    let mut exclusions_path = default_exclusions_path();
    let mut dest_override: Option<PathBuf> = None;
    let mut add_exclusion = true;
    let mut days: u64 = DEFAULT_RETENTION_SECS / 86_400;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    vault_dir = PathBuf::from(p);
                }
            }
            "--exclusions" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    exclusions_path = PathBuf::from(p);
                }
            }
            "--to" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    dest_override = Some(PathBuf::from(p));
                }
            }
            "--no-exclude" => add_exclusion = false,
            "--days" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    days = v;
                }
            }
            s => positional.push(s),
        }
        i += 1;
    }

    let vault = match QuarantineVault::open(&vault_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error opening quarantine vault: {e}");
            return ExitCode::from(1);
        }
    };

    match action {
        "list" => match vault.list() {
            Ok(items) => {
                if items.is_empty() {
                    println!("Quarantine vault is empty ({}).", vault_dir.display());
                } else {
                    println!("Quarantined items ({}):", items.len());
                    for rec in items {
                        println!(
                            "  id={} | score={}/100 | size={} B | ts={} | orig={} | reason={}",
                            rec.id,
                            rec.score,
                            rec.file_size,
                            rec.quarantined_at,
                            rec.original_path.display(),
                            rec.reason
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to list quarantine: {e}");
                ExitCode::from(1)
            }
        },
        "restore" => {
            let Some(&id) = positional.first() else {
                eprintln!("Missing quarantine <id>.");
                return ExitCode::from(2);
            };
            let excl = if add_exclusion {
                ExclusionStore::open(&exclusions_path).ok()
            } else {
                None
            };
            match vault.restore(id, dest_override.as_deref(), false, excl.as_ref(), add_exclusion) {
                Ok((dest, rec)) => {
                    println!(
                        "Restored '{}' to {} (sha256={}{})",
                        rec.id,
                        dest.display(),
                        rec.sha256_hex(),
                        if add_exclusion {
                            ", SHA-256 added to exclusions"
                        } else {
                            ""
                        }
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Restore failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "delete" => {
            let Some(&id) = positional.first() else {
                eprintln!("Missing quarantine <id>.");
                return ExitCode::from(2);
            };
            match vault.delete(id) {
                Ok(true) => {
                    println!("Permanently deleted quarantine entry '{id}'.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("Quarantine entry '{id}' not found.");
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("Delete failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "purge" => match vault.purge_expired(days.saturating_mul(86_400)) {
            Ok(n) => {
                println!("Purged {n} expired quarantine item(s) older than {days} day(s).");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Purge failed: {e}");
                ExitCode::from(1)
            }
        },
        other => {
            eprintln!("Unknown quarantine command '{other}'.");
            ExitCode::from(2)
        }
    }
}

fn run_exclude(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    let mut exclusions_path = default_exclusions_path();
    let mut note = String::from("user exclusion");
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--exclusions" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    exclusions_path = PathBuf::from(p);
                }
            }
            "--note" => {
                i += 1;
                if let Some(n) = args.get(i) {
                    note = n.clone();
                }
            }
            s => positional.push(s),
        }
        i += 1;
    }

    let store = match ExclusionStore::open(&exclusions_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to open exclusions DB: {e}");
            return ExitCode::from(1);
        }
    };

    match action {
        "list" => match store.list() {
            Ok(list) => {
                println!("SHA-256 exclusions ({}):", list.hashes.len());
                for (h, n) in list.hashes {
                    println!("  {h}  ({n})");
                }
                println!("Path exclusions ({}):", list.paths.len());
                for (p, n) in list.paths {
                    println!("  {p}  ({n})");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to list exclusions: {e}");
                ExitCode::from(1)
            }
        },
        "add-path" => {
            let Some(&raw) = positional.first() else {
                eprintln!("Missing path to exclude.");
                return ExitCode::from(2);
            };
            match store.add_path(Path::new(raw), &note) {
                Ok(norm) => {
                    println!("Added path exclusion: {norm}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Rejected exclusion: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "add-hash" => {
            let Some(&hex) = positional.first() else {
                eprintln!("Missing 64-char SHA-256 hash.");
                return ExitCode::from(2);
            };
            match store.add_hash_hex(hex, &note) {
                Ok(_) => {
                    println!("Added SHA-256 exclusion: {}", hex.to_ascii_lowercase());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Invalid hash: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "remove" => {
            let Some(&target) = positional.first() else {
                eprintln!("Missing path or SHA-256 hash to remove.");
                return ExitCode::from(2);
            };
            let removed = if let Ok(digest) = parse_sha256_hex(target) {
                store.remove_hash(&digest)
            } else {
                store.remove_path(Path::new(target))
            };
            match removed {
                Ok(true) => {
                    println!("Removed exclusion '{target}'.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("Exclusion '{target}' not found.");
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("Remove failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("Unknown exclude command '{other}'.");
            ExitCode::from(2)
        }
    }
}

fn run_selftest() -> ExitCode {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let synth_sig = format!(
        "{}{}",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );

    let cases: Vec<(&str, Vec<u8>, Severity)> = vec![
        (
            "clean_notes.txt",
            b"Hello from Rubber benign test file.".to_vec(),
            Severity::Clean,
        ),
        ("eicar.com", decode_eicar_for_test(), Severity::Malicious),
        (
            "synthetic_marker.bin",
            synth_sig.into_bytes(),
            Severity::Malicious,
        ),
        ("report.pdf.exe", b"stub".to_vec(), Severity::Suspicious),
        ("photo_\u{202E}gpj.exe", b"stub".to_vec(), Severity::Malicious),
    ];

    let mut passed = 0usize;
    for (name, bytes, expected) in &cases {
        let v = engine.scan_bytes(Path::new(name), bytes, &cfg);
        let ok = v.severity == *expected;
        if ok {
            passed += 1;
        }
        println!(
            "[{}] {:<28} -> {:<10} (score {:>3}/100, {:>5} us, {} findings)",
            if ok { "PASS" } else { "FAIL" },
            name,
            v.severity.as_str(),
            v.score,
            v.elapsed_us,
            v.findings.len()
        );
    }

    println!(
        "\nRubber selftest: {passed}/{} passed (run `cargo test` for full suite).",
        cases.len()
    );
    if passed == cases.len() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
