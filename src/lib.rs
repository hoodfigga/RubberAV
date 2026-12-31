pub mod app_ui;
pub mod archive;
pub mod behavior;
pub mod cache;
pub mod dashboard;
pub mod doc;
pub mod etw;
pub mod exclusions;
pub mod hardening;
pub mod memscan;
pub mod ml;
pub mod network;
pub mod pe;
pub mod quarantine;
pub mod ransomware;
pub mod rules;
pub mod scanner;
pub mod script;
pub mod service;
pub mod signatures;
pub mod trust;
pub mod util;
pub mod verdict;
pub mod watcher;
pub mod wfp;

pub use app_ui::{launch_desktop_app, pick_file_dialog, pick_folder_dialog, AppPaths};
pub use behavior::{
    evaluate_persistence_entry, evaluate_process, normalize_cmd_obfuscation, snapshot_processes,
    BehaviorAlert, BehaviorConfig, BehaviorMonitor, BehaviorMonitorHandle, BehaviorStats,
    PersistenceEntry, ProcessInfo, ProcessTreeScorer,
};
pub use cache::{ScanCache, RULES_VERSION};
pub use dashboard::{
    is_allowed_dashboard_host, is_allowed_origin, start_dashboard, start_dashboard_with_stores,
    DashboardHandle, EventHub,
};
pub use doc::{
    analyze_html_smuggling, analyze_lnk, analyze_ooxml_bytes, analyze_pdf, looks_like_lnk,
    looks_like_pdf,
};
pub use etw::{
    audit_scheduled_tasks, default_tasks_dir, detect_sysmon_status, evaluate_etw_event,
    evaluate_lsass_open_event, evaluate_powershell_scriptblock, format_tdh_property_value,
    generate_sysmon_config_xml, lookup_recent_file_pid, parse_scheduled_task_xml,
    query_lsass_run_as_ppl, record_recent_file_pid, start_etw_sensor, EtwSensorHandle,
    ScheduledTaskAudit, SysmonStatus,
};
pub use exclusions::{ExclusionList, ExclusionSnapshot, ExclusionStore};
pub use hardening::{
    dpapi_protect, dpapi_unprotect, enable_process_self_protection, harden_all_process_threads,
    harden_current_thread_dacl, harden_directory_acl, harden_readonly_public_dir,
    verify_or_seal_binary_integrity, IntegrityStatus, SelfProtectionStatus,
};
pub use memscan::{
    count_unshared_valid_pages, evaluate_private_exec_region, scan_process_memory, MemoryAlert,
    MemoryScanReport,
};
pub use ml::{
    evaluate_stage2_laya, extract_lolbin_features, extract_pe_features, parse_laya_score_json,
    parse_loopback_laya_endpoint, score_lolbin_anomaly, score_pe_anomaly, LolbinAutoencoder,
    PeMicroClassifier, LOLBIN_AE_THRESHOLD, PE_ML_THRESHOLD,
};
pub use network::{
    evaluate_connection, evaluate_domain, is_external_ipv4, snapshot_dns_cache,
    snapshot_tcp_connections, DnsCacheEntry, DomainAlert, NetworkAlert, TcpConnection,
    SYNTHETIC_TEST_C2_IP,
};
pub use quarantine::{
    validate_quarantine_id, QuarantineRecord, QuarantineVault, DEFAULT_RETENTION_SECS,
};
pub use ransomware::{
    default_protected_user_dirs, find_locking_pids, BackupEntry, BackupVault, RansomwareAlert,
    RansomwareConfig, RansomwareGuard, RansomwareGuardHandle, RansomwareStats,
};
pub use rules::{
    generate_rule_keypair, load_rules_dir, parse_rules_text, sign_rules_file, test_rules_dir,
    update_open_threat_feeds, verify_rules_file, ExternalBlockedCertRule, ExternalDomainRule,
    ExternalImphashRule, ExternalIpRule, FeedUpdateReport, HashFeedDb, LoadedRulePack,
    RuleTestReport,
};
pub use scanner::{ScanConfig, ScanEngine};
pub use service::{
    install_service, query_service_status, run_as_windows_service, service_data_dir,
    service_status_dir, service_status_path, start_service, stop_service, uninstall_service,
    validate_service_binary_path, ServiceRuntimeStatus, ServiceStateInfo, SERVICE_NAME,
};
pub use trust::{
    enumerate_alternate_streams, extract_embedded_cert_sha256s, parse_zone_identifier, read_motw,
    FileIdentity, MotwInfo, TrustStatus,
};
pub use verdict::{Category, FileKind, Finding, Severity, Verdict};
pub use watcher::{
    default_watch_paths, RealtimeShield, ShieldEvent, ShieldHandle, ShieldStats, WatchConfig,
};
pub use wfp::{validate_block_ip, validate_isolate_app, WfpBlocker, WfpRuleRecord};
