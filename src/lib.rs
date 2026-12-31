pub mod archive;
pub mod behavior;
pub mod cache;
pub mod dashboard;
pub mod etw;
pub mod exclusions;
pub mod hardening;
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
pub mod verdict;
pub mod watcher;

pub use behavior::{
    evaluate_persistence_entry, evaluate_process, snapshot_processes, BehaviorAlert,
    BehaviorConfig, BehaviorMonitor, BehaviorMonitorHandle, BehaviorStats, PersistenceEntry,
    ProcessInfo,
};
pub use cache::{ScanCache, RULES_VERSION};
pub use dashboard::{start_dashboard, start_dashboard_with_stores, DashboardHandle, EventHub};
pub use etw::{
    audit_scheduled_tasks, default_tasks_dir, evaluate_powershell_scriptblock,
    parse_scheduled_task_xml, start_etw_sensor, EtwSensorHandle, ScheduledTaskAudit,
};
pub use exclusions::{ExclusionList, ExclusionSnapshot, ExclusionStore};
pub use hardening::{
    dpapi_protect, dpapi_unprotect, harden_directory_acl, verify_or_seal_binary_integrity,
    IntegrityStatus,
};
pub use network::{
    evaluate_connection, is_external_ipv4, snapshot_tcp_connections, NetworkAlert, TcpConnection,
    SYNTHETIC_TEST_C2_IP,
};
pub use quarantine::{QuarantineRecord, QuarantineVault, DEFAULT_RETENTION_SECS};
pub use ransomware::{
    default_protected_user_dirs, find_locking_pids, BackupEntry, BackupVault, RansomwareAlert,
    RansomwareConfig, RansomwareGuard, RansomwareGuardHandle, RansomwareStats,
};
pub use rules::{
    generate_rule_keypair, load_rules_dir, parse_rules_text, sign_rules_file, verify_rules_file,
    ExternalIpRule, HashFeedDb, LoadedRulePack,
};
pub use scanner::{ScanConfig, ScanEngine};
pub use service::{
    install_service, query_service_status, run_as_windows_service, start_service, stop_service,
    uninstall_service, ServiceStateInfo, SERVICE_NAME,
};
pub use trust::{FileIdentity, TrustStatus};
pub use verdict::{Category, FileKind, Finding, Severity, Verdict};
pub use watcher::{
    default_watch_paths, RealtimeShield, ShieldEvent, ShieldHandle, ShieldStats, WatchConfig,
};
