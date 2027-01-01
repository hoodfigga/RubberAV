//! Real-Time Windows ETW Sensor (Kernel-Process + PowerShell ScriptBlock Event 4104, optional Admin mode)
//! and Windows Scheduled Task XML Persistence Auditor (works without Admin on readable tasks).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use crate::behavior::{
    evaluate_persistence_entry, evaluate_process, snapshot_processes, BehaviorAlert,
    PersistenceEntry, ProcessInfo,
};
use crate::network::evaluate_domain;
use crate::script::analyze_script_content;
use crate::util::{now_epoch_secs, score_findings, to_wide_str};
use crate::verdict::{Category, Finding, Severity};

#[cfg(windows)]
type EtwCallbackSlot = Mutex<Option<Arc<dyn Fn(BehaviorAlert) + Send + Sync>>>;
#[cfg(windows)]
static ETW_CB: OnceLock<EtwCallbackSlot> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct ScheduledTaskAudit {
    pub total_tasks_parsed: usize,
    pub alerts: Vec<BehaviorAlert>,
}

/// Parses a Windows Scheduled Task XML string and extracts `<Command>` + `<Arguments>` actions.
pub fn parse_scheduled_task_xml(xml: &str) -> Vec<String> {
    let mut actions = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0usize;

    while let Some(rel_start) = lower[pos..].find("<exec") {
        let exec_start = pos + rel_start;
        let next_b = lower.as_bytes().get(exec_start + 5).copied();
        if !matches!(next_b, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            pos = exec_start + 5;
            continue;
        }
        let exec_end = lower[exec_start..]
            .find("</exec>")
            .map(|e| exec_start + e)
            .unwrap_or(xml.len());
        let block = &xml[exec_start..exec_end];
        let block_lower = &lower[exec_start..exec_end];

        if let Some(cmd) = extract_xml_tag(block, block_lower, "command") {
            let args = extract_xml_tag(block, block_lower, "arguments").unwrap_or_default();
            let combined = if args.is_empty() {
                cmd
            } else {
                format!("{cmd} {args}")
            };
            actions.push(combined);
        }
        pos = exec_end.max(exec_start + 5);
    }

    actions
}

fn extract_xml_tag(raw: &str, lower: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = lower.find(&open)? + open.len();
    let e = lower[s..].find(&close)? + s;
    let val = raw[s..e]
        .trim()
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">");
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Audits Windows Scheduled Task XML definitions under `tasks_dir` (default `C:\Windows\System32\Tasks`).
/// Returns only high-risk (`Severity::Malicious`) task alerts to keep signal clean on stock Windows.
pub fn audit_scheduled_tasks(tasks_dir: &Path) -> ScheduledTaskAudit {
    let mut parsed = 0usize;
    let mut alerts = Vec::new();
    if !tasks_dir.is_dir() {
        return ScheduledTaskAudit {
            total_tasks_parsed: 0,
            alerts,
        };
    }

    let mut stack = vec![tasks_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let p = ent.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && let Ok(raw) = fs::read(&p) {
                    let xml = decode_task_xml_bytes(&raw);
                    let actions = parse_scheduled_task_xml(&xml);
                    if !actions.is_empty() {
                        parsed += 1;
                    }
                    for action_cmd in actions {
                        let task_name = p
                            .strip_prefix(tasks_dir)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .into_owned();
                        let alert = evaluate_persistence_entry(&PersistenceEntry {
                            key_path: "ScheduledTask".to_string(),
                            value_name: task_name,
                            value_data: action_cmd,
                        });
                        if alert.severity == Severity::Malicious {
                            alerts.push(alert);
                        }
                    }
                }
        }
    }

    ScheduledTaskAudit {
        total_tasks_parsed: parsed,
        alerts,
    }
}

/// Decodes Windows Scheduled Task XML (which is commonly UTF-16LE with BOM or UTF-8).
pub(crate) fn decode_task_xml_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        crate::util::decode_utf16le(&raw[2..])
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Rolling bounded cache mapping normalized file paths (or basenames) from `Microsoft-Windows-Kernel-File`
/// ETW events to the issuing `(pid, Instant)`—solving `ReadDirectoryChangesW`'s missing-PID gap.
static FILE_PID_CACHE: OnceLock<Mutex<HashMap<String, (u32, std::time::Instant)>>> = OnceLock::new();

pub fn record_recent_file_pid(path_or_name: &str, pid: u32) {
    if pid <= 4 || path_or_name.is_empty() {
        return;
    }
    let key = path_or_name.to_ascii_lowercase();
    let now = std::time::Instant::now();
    let map = FILE_PID_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() > 4096 {
        guard.retain(|_, &mut (_, ts)| now.duration_since(ts) <= std::time::Duration::from_secs(30));
        if guard.len() > 8192 {
            guard.clear();
        }
    }
    guard.insert(key, (pid, now));
}

/// Looks up the most recent issuing PID recorded for `path` (exact or basename match within `max_age_secs`).
pub fn lookup_recent_file_pid(path: &Path, max_age_secs: u64) -> Option<u32> {
    lookup_recent_file_pid_after(path, std::time::Duration::from_secs(max_age_secs), None)
}

/// Looks up the most recent issuing PID recorded for `path` strictly after `min_time` (prevents
/// blaming an innocent creator process that saved the clean document shortly before ransomware struck).
pub fn lookup_recent_file_pid_after(
    path: &Path,
    max_age: std::time::Duration,
    min_time: Option<std::time::Instant>,
) -> Option<u32> {
    let now = std::time::Instant::now();
    let map = FILE_PID_CACHE.get()?;
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = |ts: std::time::Instant| {
        now.duration_since(ts) <= max_age && min_time.is_none_or(|mt| ts > mt)
    };
    let full = path.to_string_lossy().to_ascii_lowercase();
    if let Some(&(pid, ts)) = guard.get(&full)
        && fresh(ts)
    {
        return Some(pid);
    }
    if let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase())
        && let Some(&(pid, ts)) = guard.get(&name)
        && fresh(ts)
    {
        return Some(pid);
    }
    None
}

/// Evaluates a `Microsoft-Windows-Kernel-Audit-API-Calls` Event 5 (`OpenProcess`) record targeting LSASS
/// without requiring PPL/Threat-Intelligence ETW.
pub fn evaluate_lsass_open_event(
    caller_pid: u32,
    target_pid: u32,
    lsass_pid: u32,
    desired_access: u32,
) -> Option<BehaviorAlert> {
    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_VM_WRITE: u32 = 0x0020;
    const PROCESS_ALL_ACCESS: u32 = 0x001F_0FFF;

    if lsass_pid == 0 || target_pid != lsass_pid || caller_pid <= 4 || caller_pid == lsass_pid {
        return None;
    }
    let dangerous = (desired_access & (PROCESS_VM_READ | PROCESS_VM_WRITE)) != 0
        || (desired_access & PROCESS_ALL_ACCESS) == PROCESS_ALL_ACCESS;
    if !dangerous {
        return None;
    }
    let ts = now_epoch_secs();
    Some(BehaviorAlert {
        timestamp: ts,
        source: "etw_kernel_audit",
        pid: Some(caller_pid),
        subject: format!("LSASS OpenProcess Access (caller_pid={caller_pid})"),
        detail_line: format!(
            "target_pid={target_pid} desired_access=0x{desired_access:08x}"
        ),
        score: 85,
        severity: Severity::Malicious,
        findings: vec![Finding::new(
            "ETW.LSASS_OPEN_PROCESS",
            Category::Behavior,
            85,
            format!(
                "Process pid={caller_pid} requested dangerous access mask 0x{desired_access:08x} on lsass.exe (pid={lsass_pid})"
            ),
        )
        .with_mitre("T1003.001")],
        terminated: false,
    })
}

fn make_etw_alert(
    source: &'static str,
    pid: u32,
    subject: String,
    detail_line: String,
    finding: Finding,
) -> BehaviorAlert {
    let score = finding.score.min(100);
    BehaviorAlert {
        timestamp: now_epoch_secs(),
        source,
        pid: Some(pid),
        subject,
        detail_line,
        score,
        severity: Severity::from_score(score),
        findings: vec![finding],
        terminated: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn etw_rule_alert(
    source: &'static str,
    pid: u32,
    subject: String,
    preview: String,
    rule_id: &str,
    score: u32,
    detail: &str,
    mitre: &str,
) -> BehaviorAlert {
    make_etw_alert(
        source,
        pid,
        subject,
        preview,
        Finding::new(rule_id, Category::Behavior, score, detail).with_mitre(mitre),
    )
}

/// Evaluates normalized driverless ETW events across all 12 user-mode providers:
/// PowerShell (4103/4104), WMI-Activity (11/23/5857/5858/5860/5861), BITS (3/16403),
/// DotNETRuntime (143/151/152/155), DNS-Client (3008/3020), Backup (5/14/19/517/524),
/// Audit-CVE (1), Eventlog (104), and TaskScheduler (106/140).
pub fn evaluate_etw_event(
    provider: &str,
    event_id: u16,
    pid: u32,
    text_payload: &str,
) -> Option<BehaviorAlert> {
    let lower = text_payload.to_ascii_lowercase();
    let preview: String = text_payload.chars().take(180).collect();

    match (provider, event_id) {
        ("powershell", 4104 | 4103) => evaluate_powershell_scriptblock(pid, text_payload),
        ("wmi", 5861) => {
            let has_consumer = ["commandlineeventconsumer", "activescripteventconsumer", "powershell", "mshta"]
                .iter()
                .any(|k| lower.contains(k));
            Some(etw_rule_alert(
                "etw_wmi", pid, format!("WMI EventSubscription Persistence (pid={pid})"), preview,
                "ETW.WMI_PERMANENT_SUBSCRIPTION", if has_consumer { 85 } else { 55 },
                "WMI permanent FilterToConsumerBinding created (fileless persistence)", "T1546.003",
            ))
        }
        ("wmi", 11 | 23 | 5857 | 5858 | 5860) => {
            let is_proc_create = (lower.contains("win32_process") && lower.contains("create"))
                || (lower.contains("execmethod")
                    && ["powershell", "cmd.exe", "mshta", "wscript", "rundll32", "certutil"]
                        .iter()
                        .any(|k| lower.contains(k)));
            is_proc_create.then(|| etw_rule_alert(
                "etw_wmi", pid, format!("WMI Process Creation / Method Exec (pid={pid})"), preview,
                "ETW.WMI_METHOD_EXEC", 75,
                "WMI Win32_Process::Create or ExecMethod invoked shell/LOLBin", "T1047",
            ))
        }
        ("bits", 3 | 16403) => [".exe", ".dll", ".ps1", ".hta", "\\temp\\", "\\users\\public\\"]
            .iter()
            .any(|k| lower.contains(k))
            .then(|| etw_rule_alert(
                "etw_bits", pid, format!("Suspicious BITS Transfer Job (pid={pid})"), preview,
                "ETW.BITS_EXECUTABLE_TRANSFER", 65,
                "BITS client queued executable/script payload into high-risk directory", "T1197",
            )),
        ("dotnet", 151 | 152 | 155) => {
            if [
                "rubeus", "seatbelt", "sharphound", "sharpkatz", "safetykatz", "mimikatz",
                "donut", "covenant", "sharpdpapi", "sharpwmi", "certify", "whisker",
            ]
            .iter()
            .any(|k| lower.contains(k))
            {
                return Some(etw_rule_alert(
                    "etw_dotnet", pid, format!("Suspicious .NET In-Memory Assembly Load (pid={pid})"), preview,
                    "ETW.DOTNET_OFFENSIVE_ASSEMBLY", 85,
                    "Known offensive C# assembly loaded into .NET runtime", "T1620",
                ));
            }
            let reflective = (lower.contains("assemblyflags=0x") || lower.contains("dynamic"))
                && ["amsi", "etweventwrite", "virtualalloc", "createremotethread", "powershell"]
                    .iter()
                    .any(|k| lower.contains(k));
            reflective.then(|| etw_rule_alert(
                "etw_dotnet", pid, format!("Reflective .NET Dynamic Assembly Load (pid={pid})"), preview,
                "ETW.DOTNET_REFLECTIVE_LOAD", 75,
                "Dynamic/in-memory .NET assembly exhibits evasion or injection indicators", "T1620",
            ))
        }
        ("dotnet", 143) => ((lower.contains("amsiscanbuffer") || lower.contains("amsiutils"))
            || (lower.contains("etweventwrite") && lower.contains("patch")))
            .then(|| etw_rule_alert(
                "etw_dotnet", pid, format!(".NET Runtime Method Tampering (pid={pid})"), preview,
                "ETW.DOTNET_METHOD_TAMPER", 80,
                "DotNETRuntime MethodLoad indicates AMSI/ETW tampering method", "T1562.001",
            )),
        ("backup", 5 | 14 | 19 | 517 | 524) => ["delete", "catalog", "shadow", "backup", "wbadmin", "removed"]
            .iter()
            .any(|k| lower.contains(k))
            .then(|| etw_rule_alert(
                "etw_backup", pid, format!("Windows Backup / Shadow-Copy Tampering (pid={pid})"), preview,
                "ETW.BACKUP_TAMPER", 80,
                "Microsoft-Windows-Backup reported backup catalog or recovery modification", "T1490",
            )),
        ("audit_cve", 1) => Some(etw_rule_alert(
            "etw_audit_cve", pid, format!("Windows Kernel CVE Exploit Attempt (pid={pid})"), preview,
            "ETW.WINDOWS_CVE_EXPLOIT", 90,
            "Microsoft-Windows-Audit-CVE flagged a potential OS privilege-escalation exploit", "T1068",
        )),
        ("eventlog", 104) => Some(etw_rule_alert(
            "etw_eventlog", pid, format!("Windows Event Log Cleared (pid={pid})"), preview,
            "ETW.EVENTLOG_CLEARED", 75,
            "Windows event log channel was cleared (defense evasion / anti-forensics)", "T1070.001",
        )),
        ("taskscheduler", 106 | 140) => {
            // Event 106/140 payloads often contain only `TaskName=\Foo` without the `/tr` action;
            // safely inspect the task's XML file on disk under `C:\Windows\System32\Tasks` as well.
            if let Some(alert) = inspect_registered_task_from_etw(pid, text_payload) {
                return Some(alert);
            }
            [
                "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
                "certutil", "\\temp\\", "\\users\\public\\", "\\appdata\\roaming\\",
            ]
            .iter()
            .any(|k| lower.contains(k))
            .then(|| etw_rule_alert(
                "etw_taskscheduler", pid, format!("Suspicious Scheduled Task Registered (pid={pid})"), preview,
                "ETW.TASK_PERSISTENCE", 70,
                "TaskScheduler registered/updated task invoking script host or drop-zone payload", "T1053.005",
            ))
        }
        ("dns_client", 3008 | 3020) => {
            let candidate = text_payload
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                .find(|tok| tok.contains('.') && tok.len() >= 6 && tok.len() <= 253)?;
            let dom_alert = evaluate_domain(candidate, &[])?;
            Some(BehaviorAlert {
                timestamp: now_epoch_secs(),
                source: "etw_dns",
                pid: Some(pid),
                subject: format!("Suspicious DNS Query '{}' (pid={pid})", dom_alert.domain),
                detail_line: dom_alert.domain,
                score: dom_alert.score,
                severity: dom_alert.severity,
                findings: dom_alert.findings,
                terminated: false,
            })
        }
        _ => None,
    }
}

/// Evaluates a deobfuscated PowerShell ScriptBlock (ETW Event 4104) through the script engine.
pub fn evaluate_powershell_scriptblock(pid: u32, script_text: &str) -> Option<BehaviorAlert> {
    let mut findings = Vec::new();
    let _ = analyze_script_content(Path::new("scriptblock.ps1"), script_text.as_bytes(), &mut findings);
    if findings.is_empty() {
        return None;
    }
    let score = score_findings(&findings);
    let severity = Severity::from_score(score);
    let preview: String = script_text.chars().take(180).collect();

    Some(BehaviorAlert {
        timestamp: now_epoch_secs(),
        source: "etw_powershell",
        pid: Some(pid),
        subject: format!("PowerShell ScriptBlock (pid={pid})"),
        detail_line: preview,
        score,
        severity,
        findings: findings
            .into_iter()
            .map(|f| Finding::new(f.rule_id, Category::Behavior, f.score, f.detail))
            .collect(),
        terminated: false,
    })
}

pub struct EtwSensorHandle {
    stop_flag: Arc<AtomicBool>,
    session_name: String,
    trace_handle: u64,
    thread: Option<JoinHandle<()>>,
    kernel_proc_session: Option<(String, u64, JoinHandle<()>)>,
}

impl EtwSensorHandle {
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            if let Some(slot) = ETW_CB.get() {
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            stop_etw_session(&self.session_name, self.trace_handle);
            self.trace_handle = 0;
            if let Some((kp_name, kp_handle, kp_thread)) = self.kernel_proc_session.take() {
                stop_etw_session(&kp_name, kp_handle);
                let _ = kp_thread.join();
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for EtwSensorHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Starts a real-time ETW trace session subscribed to `Microsoft-Windows-Kernel-Process`
/// and `Microsoft-Windows-PowerShell` (Event 4104). Requires Administrator privileges;
/// returns a clean `Err` on non-admin systems so callers can fall back seamlessly.
#[cfg(windows)]
pub fn start_etw_sensor<F>(on_alert: F) -> Result<EtwSensorHandle, String>
where
    F: Fn(BehaviorAlert) + Send + Sync + 'static,
{
    use std::mem::{size_of, zeroed};
    use std::ptr::null_mut;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE, EVENT_RECORD,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
    };

    const SESSION_NAME: &str = "RubberAV_ETW_Realtime";
    // Driverless ETW provider GUIDs (all 12 work in Admin/SYSTEM user mode without PPL/ELAM):
    // PowerShell, Kernel-Process, WMI-Activity, BITS-Client, DotNETRuntime, Kernel-File,
    // Kernel-Audit-API-Calls, DNS-Client, Backup, Audit-CVE, Eventlog, TaskScheduler.
    const PROVIDERS: &[(GUID, u64, &[u16])] = &[
        (GUID::from_u128(0xA0C1853B_5C40_4B15_8766_3CF1C58F985A), 0x0000_0000_0000_0001, &[4103, 4104]),
        (GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716), 0x10, &[1]),
        (GUID::from_u128(0x1418EF04_B0B4_4623_BF7E_D74AB47BBDAA), u64::MAX, &[11, 23, 5857, 5858, 5860, 5861]),
        (GUID::from_u128(0xEF1CC15B_46C1_414E_BB95_E76B077BD51E), u64::MAX, &[3, 16403]),
        (GUID::from_u128(0xE13C0D23_CCBC_4E12_931B_D9CC2EEE27E4), 0x0000_0000_0000_0038, &[143, 151, 152, 155]),
        (GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289), 0x0000_0000_0000_0A90, &[]),
        (GUID::from_u128(0xE02A841C_75A3_4FA7_AFC8_AE09CF9B7F23), u64::MAX, &[5]),
        (GUID::from_u128(0x1C95126E_7EEA_49A9_A3FE_A378B03DDB4D), u64::MAX, &[3008, 3020]),
        (GUID::from_u128(0x1DB28F2E_8F80_4027_8C5A_A11F7F10F62D), u64::MAX, &[5, 14, 19, 517, 524]),
        (GUID::from_u128(0x85A62A0D_7E17_485F_9D4F_749A287193A6), u64::MAX, &[1]),
        (GUID::from_u128(0xFC65DDD8_D6EF_4962_83D5_6E5CFE9CE148), u64::MAX, &[104]),
        (GUID::from_u128(0xDE7B24EA_73C8_4A09_985D_5BDADCFA9017), u64::MAX, &[106, 140]),
    ];

    static LSASS_PID: AtomicU32 = AtomicU32::new(0);
    if let Ok(procs) = snapshot_processes()
        && let Some(lsass) = procs
            .iter()
            .find(|p| p.exe_name.eq_ignore_ascii_case("lsass.exe"))
        {
            LSASS_PID.store(lsass.pid, Ordering::Relaxed);
        }

    let cb_slot = ETW_CB.get_or_init(|| Mutex::new(None));
    *cb_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(on_alert));

    let name_w = to_wide_str(SESSION_NAME);
    let prop_size = size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2 + 64;
    let mut prop_buf = vec![0u8; prop_size];

    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = prop_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC clock
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;

    let mut session_handle: CONTROLTRACE_HANDLE = unsafe { zeroed() };
    let mut st = unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), props) };
    if st == ERROR_ALREADY_EXISTS {
        stop_etw_session(SESSION_NAME, 0);
        st = unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), props) };
    }
    if st == ERROR_ACCESS_DENIED {
        return Err("ETW real-time trace requires Administrator privileges (non-admin monitor fallback active)".to_string());
    }
    if st != ERROR_SUCCESS {
        return Err(format!("StartTraceW failed (Win32 error {st})"));
    }

    for &(guid, keywords, event_ids) in PROVIDERS {
        enable_provider_with_id_filter(session_handle, &guid, keywords, event_ids);
    }

    unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
        // Never allow a Rust panic to unwind across the Win32 `extern "system"` callback boundary.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if record.is_null() {
                return;
            }
            let rec = unsafe { &*record };
            let event_id = rec.EventHeader.EventDescriptor.Id;
            let pid = rec.EventHeader.ProcessId;
            let prov_d1 = rec.EventHeader.ProviderId.data1;

            if rec.UserData.is_null() || rec.UserDataLength < 8 {
                return;
            }
            let bytes = unsafe {
                std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
            };

            let emit = |alert: BehaviorAlert| {
                if let Some(slot) = ETW_CB.get()
                    && let Some(cb) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        cb(alert);
                    }
            };

            // 1. Microsoft-Windows-Kernel-Audit-API-Calls Event 5 (OpenProcess): binary [target_pid:u32][desired_access:u32].
            if prov_d1 == 0xE02A841C && event_id == 5 && bytes.len() >= 8 {
                let target_pid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let desired_access = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let mut lsass_pid = LSASS_PID.load(Ordering::Relaxed);
                if lsass_pid == 0
                    && let Ok(procs) = snapshot_processes()
                        && let Some(lsass) = procs
                            .iter()
                            .find(|p| p.exe_name.eq_ignore_ascii_case("lsass.exe"))
                        {
                            lsass_pid = lsass.pid;
                            LSASS_PID.store(lsass_pid, Ordering::Relaxed);
                        }
                if let Some(alert) =
                    evaluate_lsass_open_event(pid, target_pid, lsass_pid, desired_access)
                {
                    emit(alert);
                }
                return;
            }

            // 2. Microsoft-Windows-Kernel-File: record issuing PID -> filename for ransomware/watcher attribution.
            if prov_d1 == 0xEDD08927 {
                if let Some(name) = extract_utf16_path_hint(bytes) {
                    record_recent_file_pid(&name, pid);
                }
                return;
            }

            // 3. Microsoft-Windows-Kernel-Process Event 1 (ProcessStart): catches sub-50ms LOLBins
            //    that exit faster than polling-based Toolhelp snapshots.
            if prov_d1 == 0x22FB2CD6 && event_id == 1 {
                if let Some(text) = extract_tdh_event_text(rec)
                    && let Some(alert) = evaluate_kernel_process_start_tdh(pid, &text)
                {
                    emit(alert);
                }
                return;
            }

            let provider_tag = match prov_d1 {
                0xA0C1853B => "powershell",
                0x1418EF04 => "wmi",
                0xEF1CC15B => "bits",
                0xE13C0D23 => "dotnet",
                0x1C95126E => "dns_client",
                0x1DB28F2E => "backup",
                0x85A62A0D => "audit_cve",
                0xFC65DDD8 => "eventlog",
                0xDE7B24EA => "taskscheduler",
                _ => return,
            };

            if !matches!(
                (provider_tag, event_id),
                ("powershell", 4103 | 4104)
                    | ("wmi", 11 | 23 | 5857 | 5858 | 5860 | 5861)
                    | ("bits", 3 | 16403)
                    | ("dotnet", 143 | 151 | 152 | 155)
                    | ("dns_client", 3008 | 3020)
                    | ("backup", 5 | 14 | 19 | 517 | 524)
                    | ("audit_cve", 1)
                    | ("eventlog", 104)
                    | ("taskscheduler", 106 | 140)
            ) {
                return;
            }

            // Prefer schema-aware TDH property extraction (`tdh.dll`), falling back to raw UTF-16 scan.
            let text = extract_tdh_event_text(rec).unwrap_or_else(|| {
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .filter(|&w| w == b'\n' as u16 || w == b'\r' as u16 || (0x20..0x7F).contains(&w))
                    .collect();
                String::from_utf16_lossy(&u16s)
            });
            if let Some(alert) = evaluate_etw_event(provider_tag, event_id, pid, &text) {
                emit(alert);
            }
        }));
    }

    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    let mut name_mut = name_w;
    logfile.LoggerName = name_mut.as_mut_ptr();
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(event_callback);

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        stop_etw_session(SESSION_NAME, 0);
        return Err("OpenTraceW failed".to_string());
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let raw_handle = trace_handle.Value;
    let thread = thread::Builder::new()
        .name("rubber-etw-consumer".to_string())
        .spawn(move || {
            let _ = crate::hardening::harden_current_thread_dacl();
            let h = windows_sys::Win32::System::Diagnostics::Etw::PROCESSTRACE_HANDLE {
                Value: raw_handle,
            };
            unsafe {
                let _ = ProcessTrace(&h, 1, null_mut(), null_mut());
            }
        })
        .map_err(|e| format!("Failed to spawn ETW consumer: {e}"))?;

    let kernel_proc_session = start_kernel_process_system_logger();

    Ok(EtwSensorHandle {
        stop_flag,
        session_name: SESSION_NAME.to_string(),
        trace_handle: raw_handle,
        thread: Some(thread),
        kernel_proc_session,
    })
}

/// Starts a companion `EVENT_TRACE_SYSTEM_LOGGER_MODE` ETW session subscribed to
/// `SystemProcessProviderGuid` (`{151F55DC-467D-471F-83B5-5F889D46FF66}`), which delivers
/// kernel-captured `ImageFileName` + full UTF-16LE `CommandLine` on every `ProcessStart`
/// (Opcode 1) even for sub-millisecond LOLBins that exit before user-mode queries can open them.
#[cfg(windows)]
fn start_kernel_process_system_logger() -> Option<(String, u64, JoinHandle<()>)> {
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };

    const KP_SESSION_NAME: &str = "RubberAV_ETW_KernelProc";
    const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
    const SYSTEM_PROCESS_PROVIDER_GUID: GUID =
        GUID::from_u128(0x151F55DC_467D_471F_83B5_5F889D46FF66);
    const SYSTEM_PROCESS_KW_GENERAL: u64 = 0x1;

    let name_w = to_wide_str(KP_SESSION_NAME);
    let prop_size = size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2 + 64;
    let mut prop_buf = vec![0u8; prop_size];

    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = prop_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1;
    props.FlushTimer = 1;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    props.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;

    let mut session_handle: CONTROLTRACE_HANDLE = unsafe { zeroed() };
    let mut st = unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), props) };
    if st == ERROR_ALREADY_EXISTS {
        stop_etw_session(KP_SESSION_NAME, 0);
        st = unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), props) };
    }
    if st != ERROR_SUCCESS {
        return None;
    }

    let en = unsafe {
        EnableTraceEx2(
            session_handle,
            &SYSTEM_PROCESS_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION as u8,
            SYSTEM_PROCESS_KW_GENERAL,
            0,
            0,
            null(),
        )
    };
    if en != ERROR_SUCCESS {
        stop_etw_session(KP_SESSION_NAME, 0);
        return None;
    }

    unsafe extern "system" fn kernel_proc_callback(record: *mut EVENT_RECORD) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if record.is_null() {
                return;
            }
            let rec = unsafe { &*record };
            // Process_TypeGroup1 (`{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}`), Opcode 1 = ProcessStart.
            if rec.EventHeader.ProviderId.data1 != 0x3D6FA8D0
                || rec.EventHeader.EventDescriptor.Opcode != 1
            {
                return;
            }
            let pid = rec.EventHeader.ProcessId;
            if let Some(text) = extract_tdh_event_text(rec)
                && let Some(alert) = evaluate_kernel_process_start_tdh(pid, &text)
                && let Some(slot) = ETW_CB.get()
                && let Some(cb) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            {
                cb(alert);
            }
        }));
    }

    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    let mut name_mut = name_w;
    logfile.LoggerName = name_mut.as_mut_ptr();
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(kernel_proc_callback);

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        stop_etw_session(KP_SESSION_NAME, 0);
        return None;
    }

    let raw_handle = trace_handle.Value;
    let Ok(thread) = thread::Builder::new()
        .name("rubber-etw-kproc".to_string())
        .spawn(move || {
            let _ = crate::hardening::harden_current_thread_dacl();
            let h = windows_sys::Win32::System::Diagnostics::Etw::PROCESSTRACE_HANDLE {
                Value: raw_handle,
            };
            unsafe {
                let _ = ProcessTrace(&h, 1, null_mut(), null_mut());
            }
        })
    else {
        stop_etw_session(KP_SESSION_NAME, raw_handle);
        return None;
    };

    Some((KP_SESSION_NAME.to_string(), raw_handle, thread))
}

#[cfg(not(windows))]
pub fn start_etw_sensor<F>(_on_alert: F) -> Result<EtwSensorHandle, String>
where
    F: Fn(BehaviorAlert) + Send + Sync + 'static,
{
    Err("ETW sensor requires Windows".to_string())
}

#[cfg(windows)]
fn stop_etw_session(session_name: &str, trace_handle: u64) {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_PROPERTIES, PROCESSTRACE_HANDLE,
    };

    if trace_handle != 0 && trace_handle != u64::MAX {
        unsafe {
            CloseTrace(PROCESSTRACE_HANDLE {
                Value: trace_handle,
            });
        }
    }
    let name_w = to_wide_str(session_name);
    let prop_size = size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2 + 64;
    let mut prop_buf = vec![0u8; prop_size];
    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = prop_size as u32;
    props.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    let zero_h: CONTROLTRACE_HANDLE = unsafe { zeroed() };
    unsafe {
        ControlTraceW(zero_h, name_w.as_ptr(), props, EVENT_TRACE_CONTROL_STOP);
    }
}

pub fn default_tasks_dir() -> PathBuf {
    PathBuf::from(r"C:\Windows\System32\Tasks")
}

/// Inspects a newly registered TaskScheduler XML file referenced by `TaskName=\...` in Event 106/140.
fn inspect_registered_task_from_etw(pid: u32, text_payload: &str) -> Option<BehaviorAlert> {
    let task_name = text_payload.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        k.trim().eq_ignore_ascii_case("TaskName").then(|| v.trim())
    })?;
    let rel = task_name.trim_start_matches('\\');
    if rel.is_empty() || rel.contains("..") || rel.contains(':') {
        return None;
    }
    let task_path = default_tasks_dir().join(rel);
    if crate::util::ensure_safe_local_mutation_path(&task_path).is_err() {
        return None;
    }
    let raw = crate::util::read_file_capped(&task_path, 512 * 1024, true).ok()?;
    let xml = decode_task_xml_bytes(&raw);
    for action in parse_scheduled_task_xml(&xml) {
        let alert = evaluate_persistence_entry(&PersistenceEntry {
            key_path: format!("TaskScheduler\\{rel}"),
            value_name: rel.to_string(),
            value_data: action,
        });
        if alert.severity == Severity::Malicious {
            return Some(BehaviorAlert {
                source: "etw_taskscheduler",
                pid: Some(pid),
                ..alert
            });
        }
    }
    None
}

fn parse_tdh_u32(val: &str) -> Option<u32> {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Parses `Microsoft-Windows-Kernel-Process` Event 1 OR `SystemProcessProviderGuid` MOF
/// `Process_TypeGroup1` (Opcode 1) TDH key=value fields and evaluates the newly spawned process
/// immediately (catches sub-50ms LOLBins with kernel-captured `CommandLine` even after exit).
#[cfg(windows)]
fn evaluate_kernel_process_start_tdh(header_pid: u32, tdh_text: &str) -> Option<BehaviorAlert> {
    let mut child_pid = header_pid;
    let mut parent_pid = 0u32;
    let mut image_raw = String::new();
    let mut cmd_tdh = String::new();
    for line in tdh_text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let val = v.trim();
        match k.trim() {
            "ProcessID" | "ProcessId" => {
                if let Some(p) = parse_tdh_u32(val) { child_pid = p; }
            }
            "ParentProcessID" | "ParentId" => {
                if let Some(p) = parse_tdh_u32(val) { parent_pid = p; }
            }
            "ImageName" | "ImageFileName" => image_raw = val.to_string(),
            "CommandLine" => cmd_tdh = val.to_string(),
            _ => {}
        }
    }
    if child_pid <= 4 || child_pid == std::process::id() {
        return None;
    }
    let (queried_img, queried_cmd) = if cmd_tdh.is_empty() {
        crate::behavior::query_process_details(child_pid)
    } else {
        (None, None)
    };
    let image_path = queried_img.or_else(|| (!image_raw.is_empty()).then(|| PathBuf::from(&image_raw)));
    let exe_name = image_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .or_else(|| image_raw.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).map(str::to_string))
        .unwrap_or_default();
    if exe_name.is_empty() {
        return None;
    }
    let command_line = if !cmd_tdh.is_empty() { Some(cmd_tdh) } else { queried_cmd };
    let parent_name = (parent_pid > 4)
        .then(|| crate::behavior::query_process_details(parent_pid).0)
        .flatten()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));

    let mut alert = evaluate_process(&ProcessInfo {
        pid: child_pid,
        parent_pid,
        exe_name,
        parent_name,
        image_path,
        command_line,
    })?;
    alert.source = "etw_process";
    Some(alert)
}

#[cfg(windows)]
fn enable_provider_with_id_filter(
    session_handle: windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE,
    guid: &windows_sys::core::GUID,
    keywords: u64,
    event_ids: &[u16],
) {
    use std::mem::{size_of, zeroed};
    use std::ptr::null;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EnableTraceEx2, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID, TRACE_LEVEL_INFORMATION,
    };

    if event_ids.is_empty() {
        let _ = unsafe {
            EnableTraceEx2(
                session_handle,
                guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                keywords,
                0,
                0,
                null(),
            )
        };
        return;
    }

    // Build EVENT_FILTER_EVENT_ID buffer: [FilterIn=1u8, Reserved=0u8, Count:u16, Events:[u16; N]].
    let mut filter_buf = Vec::with_capacity(4 + event_ids.len() * 2);
    filter_buf.push(1u8); // FilterIn = TRUE (allow only listed Event IDs inside ETW logger)
    filter_buf.push(0u8);
    filter_buf.extend_from_slice(&(event_ids.len() as u16).to_le_bytes());
    for &id in event_ids {
        filter_buf.extend_from_slice(&id.to_le_bytes());
    }

    let mut desc = EVENT_FILTER_DESCRIPTOR {
        Ptr: filter_buf.as_ptr() as u64,
        Size: filter_buf.len() as u32,
        Type: EVENT_FILTER_TYPE_EVENT_ID,
    };
    let mut params: ENABLE_TRACE_PARAMETERS = unsafe { zeroed() };
    params.Version = 2; // ENABLE_TRACE_PARAMETERS_VERSION_2
    params.EnableFilterDesc = &mut desc;
    params.FilterDescCount = 1;

    let st = unsafe {
        EnableTraceEx2(
            session_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            &params,
        )
    };
    // If the OS/provider rejects event-ID kernel filtering, fall back cleanly to unfiltered enable.
    if st != windows_sys::Win32::Foundation::ERROR_SUCCESS {
        let _ = unsafe {
            EnableTraceEx2(
                session_handle,
                guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                keywords,
                0,
                0,
                null(),
            )
        };
    }
    let _ = size_of::<EVENT_FILTER_DESCRIPTOR>();
}

/// Formats a single scalar TDH property buffer (`tdh.dll`) into a readable string.
pub fn format_tdh_property_value(in_type: u16, raw: &[u8]) -> Option<String> {
    match in_type {
        // TDH_INTYPE_UNICODESTRING (1)
        1 => {
            let u16s: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&w| w != 0)
                .collect();
            let s = String::from_utf16_lossy(&u16s).trim().to_string();
            (!s.is_empty()).then_some(s)
        }
        // TDH_INTYPE_ANSISTRING (2)
        2 => {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let s = String::from_utf8_lossy(&raw[..end]).trim().to_string();
            (!s.is_empty()).then_some(s)
        }
        // TDH_INTYPE_INT32 (7) / UINT32 (8) / HEXINT32 (20)
        7 | 8 | 20 if raw.len() >= 4 => {
            let v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            Some(if in_type == 20 { format!("0x{v:x}") } else { v.to_string() })
        }
        // TDH_INTYPE_INT64 (9) / UINT64 (10) / HEXINT64 (21)
        9 | 10 | 21 if raw.len() >= 8 => {
            let v = u64::from_le_bytes(raw[..8].try_into().ok()?);
            Some(if in_type == 21 { format!("0x{v:x}") } else { v.to_string() })
        }
        _ => None,
    }
}

/// Decodes typed manifest properties from a live `EVENT_RECORD` using `tdh.dll`
/// (`TdhGetEventInformation` + `TdhGetProperty`), returning clean `Name=Value` text.
#[cfg(windows)]
fn extract_tdh_event_text(
    record: &windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD,
) -> Option<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, PROPERTY_DATA_DESCRIPTOR,
        PropertyStruct, TRACE_EVENT_INFO,
    };

    const MAX_INFO_BYTES: usize = 64 * 1024;
    const MAX_PROP_BYTES: usize = 32 * 1024;

    let mut buf_size = 0u32;
    let st = unsafe { TdhGetEventInformation(record, 0, null(), null_mut(), &mut buf_size) };
    if st != ERROR_INSUFFICIENT_BUFFER || buf_size == 0 || (buf_size as usize) > MAX_INFO_BYTES {
        return None;
    }

    let mut info_buf = vec![0u8; buf_size as usize];
    let info_ptr = info_buf.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if unsafe { TdhGetEventInformation(record, 0, null(), info_ptr, &mut buf_size) } != ERROR_SUCCESS
    {
        return None;
    }

    let info = unsafe { &*info_ptr };
    let prop_count = (info.TopLevelPropertyCount as usize).min(32);
    if prop_count == 0 {
        return None;
    }

    let mut out = String::new();
    let mut prop_buf = Vec::new();
    for idx in 0..prop_count {
        let epi = unsafe { &*info.EventPropertyInfoArray.as_ptr().add(idx) };
        if (epi.Flags & PropertyStruct) != 0 {
            continue;
        }
        let name_off = epi.NameOffset as usize;
        if name_off == 0 || name_off >= info_buf.len() {
            continue;
        }
        let name_u16s: Vec<u16> = info_buf[name_off..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&w| w != 0)
            .collect();
        if name_u16s.is_empty() {
            continue;
        }
        let prop_name = String::from_utf16_lossy(&name_u16s);
        let in_type = unsafe { epi.Anonymous1.nonStructType.InType };

        let desc = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: unsafe { info_buf.as_ptr().add(name_off) } as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        };
        let mut prop_sz = 0u32;
        if unsafe { TdhGetPropertySize(record, 0, null(), 1, &desc, &mut prop_sz) } != ERROR_SUCCESS
            || prop_sz == 0
            || (prop_sz as usize) > MAX_PROP_BYTES
        {
            continue;
        }
        prop_buf.resize(prop_sz as usize, 0);
        if unsafe {
            TdhGetProperty(record, 0, null(), 1, &desc, prop_sz, prop_buf.as_mut_ptr())
        } != ERROR_SUCCESS
        {
            continue;
        }
        if let Some(val) = format_tdh_property_value(in_type, &prop_buf[..prop_sz as usize]) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&prop_name);
            out.push('=');
            out.push_str(&val);
        }
    }

    (!out.is_empty()).then_some(out)
}

#[cfg(windows)]
fn extract_utf16_path_hint(bytes: &[u8]) -> Option<String> {
    let u16s: Vec<u16> = bytes
        .as_chunks::<2>().0.iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    // Locate a `\Device\` or `:\` path substring inside the ETW binary payload.
    let s = String::from_utf16_lossy(&u16s);
    let candidate = s
        .split('\0')
        .find(|part| part.contains('\\') && part.len() >= 6 && part.len() <= 512)?;
    let trimmed = candidate.trim();
    if let Some(idx) = trimmed.rfind('\\') {
        let base = &trimmed[idx + 1..];
        if !base.is_empty() {
            return Some(base.to_string());
        }
    }
    None
}

/// Status of Microsoft Sysinternals Sysmon (user-installed; Rubber never bundles Sysmon).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysmonStatus {
    Running,
    InstalledStopped,
    NotInstalled,
}

impl SysmonStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SysmonStatus::Running => "running",
            SysmonStatus::InstalledStopped => "installed (stopped)",
            SysmonStatus::NotInstalled => "not installed",
        }
    }
}

/// Detects whether the user has Sysinternals Sysmon (`Sysmon64` or `Sysmon`) installed via SCM (non-admin).
#[cfg(windows)]
pub fn detect_sysmon_status() -> SysmonStatus {
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return SysmonStatus::NotInstalled;
    }
    let mut result = SysmonStatus::NotInstalled;
    for svc_name in ["Sysmon64", "Sysmon"] {
        let w = to_wide_str(svc_name);
        let h = unsafe { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS) };
        if !h.is_null() {
            let mut st: SERVICE_STATUS = unsafe { zeroed() };
            let ok = unsafe { QueryServiceStatus(h, &mut st) };
            unsafe { CloseServiceHandle(h) };
            if ok != 0 && st.dwCurrentState == SERVICE_RUNNING {
                result = SysmonStatus::Running;
            } else {
                result = SysmonStatus::InstalledStopped;
            }
            break;
        }
    }
    unsafe { CloseServiceHandle(scm) };
    result
}

#[cfg(not(windows))]
pub fn detect_sysmon_status() -> SysmonStatus {
    SysmonStatus::NotInstalled
}

/// Generates an opinionated Sysmon XML config (schema 4.90) using Event ID 27 (`FileBlockExecutable`)
/// to block script/Office hosts from dropping PE files into user-writable drop zones, plus LSASS & hollowing telemetry.
pub fn generate_sysmon_config_xml() -> &'static str {
    r#"<Sysmon schemaversion="4.90">
  <HashAlgorithms>sha256,imphash</HashAlgorithms>
  <EventFiltering>
    <!-- Event ID 27: Ring-0 pre-write PE blocking via Microsoft-signed SysmonDrv -->
    <RuleGroup name="RubberCoPilot_FileBlockExecutable" groupRelation="or">
      <FileBlockExecutable onmatch="include">
        <Rule name="Block_ScriptHost_PE_Drop_Temp" groupRelation="and">
          <Image condition="end with">powershell.exe</Image>
          <TargetFilename condition="contains">\AppData\Local\Temp\</TargetFilename>
        </Rule>
        <Rule name="Block_Mshta_PE_Drop" groupRelation="and">
          <Image condition="end with">mshta.exe</Image>
          <TargetFilename condition="contains">\Users\</TargetFilename>
        </Rule>
        <Rule name="Block_WScript_PE_Drop" groupRelation="and">
          <Image condition="end with">wscript.exe</Image>
          <TargetFilename condition="contains">\Users\</TargetFilename>
        </Rule>
        <Rule name="Block_Office_PE_Drop" groupRelation="and">
          <Image condition="end with">WINWORD.EXE</Image>
          <TargetFilename condition="contains">\Users\</TargetFilename>
        </Rule>
      </FileBlockExecutable>
    </RuleGroup>
    <!-- Event ID 10: LSASS credential dump access visibility -->
    <RuleGroup name="RubberCoPilot_LsassAccess" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
      </ProcessAccess>
    </RuleGroup>
    <!-- Event ID 25: Process hollowing & herpaderping visibility -->
    <RuleGroup name="RubberCoPilot_ProcessTampering" groupRelation="or">
      <ProcessTampering onmatch="include">
        <Type condition="is">Image is replaced</Type>
        <Type condition="is">Image is locked for access</Type>
      </ProcessTampering>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"#
}

/// Checks whether Windows LSASS Protected Process Light (`RunAsPPL`) is enabled in the registry (non-admin read).
#[cfg(windows)]
pub fn query_lsass_run_as_ppl() -> bool {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_DWORD,
    };

    let sub = to_wide_str(r"SYSTEM\CurrentControlSet\Control\Lsa");
    let val_name = to_wide_str("RunAsPPL");
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
        || hkey.is_null()
    {
        return false;
    }
    let mut ty = 0u32;
    let mut data = 0u32;
    let mut sz = 4u32;
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null(),
            &mut ty,
            (&mut data as *mut u32) as *mut u8,
            &mut sz,
        )
    };
    unsafe { RegCloseKey(hkey) };
    ok == ERROR_SUCCESS && ty == REG_DWORD && data >= 1
}

#[cfg(not(windows))]
pub fn query_lsass_run_as_ppl() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdh_scalar_formatting_handles_strings_and_ints() {
        let wide: Vec<u8> = "Win32_Process\0"
            .encode_utf16()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(format_tdh_property_value(1, &wide).as_deref(), Some("Win32_Process"));
        assert_eq!(format_tdh_property_value(2, b"wbadmin\0").as_deref(), Some("wbadmin"));
        assert_eq!(format_tdh_property_value(8, &4104u32.to_le_bytes()).as_deref(), Some("4104"));
        assert_eq!(format_tdh_property_value(20, &0x10u32.to_le_bytes()).as_deref(), Some("0x10"));
        assert_eq!(format_tdh_property_value(1, &[0, 0]), None);
    }

    #[test]
    fn new_driverless_etw_providers_fire_cleanly() {
        let cve = evaluate_etw_event("audit_cve", 1, 1337, "CVEID=CVE-2024-0001").unwrap();
        assert_eq!(cve.findings[0].rule_id, "ETW.WINDOWS_CVE_EXPLOIT");
        assert_eq!(cve.severity, Severity::Malicious);

        let log_clr = evaluate_etw_event("eventlog", 104, 2222, "Channel=Security").unwrap();
        assert_eq!(log_clr.findings[0].rule_id, "ETW.EVENTLOG_CLEARED");

        let bak = evaluate_etw_event("backup", 524, 3333, "Operation=delete backup catalog").unwrap();
        assert_eq!(bak.findings[0].rule_id, "ETW.BACKUP_TAMPER");
        assert!(evaluate_etw_event("backup", 524, 3333, "Status=scheduled ok").is_none());

        let task = evaluate_etw_event(
            "taskscheduler",
            106,
            4444,
            "TaskName=\\Updater Action=powershell.exe -w hidden",
        )
        .unwrap();
        assert_eq!(task.findings[0].rule_id, "ETW.TASK_PERSISTENCE");
        assert!(evaluate_etw_event("taskscheduler", 106, 4444, "TaskName=\\Microsoft\\Maintenance").is_none());

        let wmi = evaluate_etw_event(
            "wmi",
            23,
            5555,
            "Operation=Start IWbemServices::ExecMethod - Win32_Process::Create powershell.exe",
        )
        .unwrap();
        assert_eq!(wmi.findings[0].rule_id, "ETW.WMI_METHOD_EXEC");

        let dotnet = evaluate_etw_event(
            "dotnet",
            152,
            6666,
            "AssemblyFlags=0x2 FullyQualifiedAssemblyName=DynamicLoader AmsiScanBuffer",
        )
        .unwrap();
        assert_eq!(dotnet.findings[0].rule_id, "ETW.DOTNET_REFLECTIVE_LOAD");

        let dotnet_m = evaluate_etw_event("dotnet", 143, 6666, "MethodName=AmsiScanBuffer").unwrap();
        assert_eq!(dotnet_m.findings[0].rule_id, "ETW.DOTNET_METHOD_TAMPER");

        #[cfg(windows)]
        {
            let kp = evaluate_kernel_process_start_tdh(
                0,
                "ProcessId=0x1a2b\nParentId=0x400\nImageFileName=forfiles.exe\nCommandLine=forfiles.exe /p C:\\Windows\\System32 /m notepad.exe /c \"cmd /c echo test\"",
            )
            .expect("kernel system-logger ProcessStart must catch short-lived forfiles");
            assert_eq!(kp.pid, Some(0x1a2b));
            assert_eq!(kp.source, "etw_process");
            assert!(kp.findings.iter().any(|f| f.rule_id == "BEH.LOLBIN_FORFILES"));

            let st = evaluate_kernel_process_start_tdh(
                0,
                "ProcessId=9912\nParentId=1024\nImageFileName=schtasks.exe\nCommandLine=schtasks /create /tn Upd /tr \"powershell.exe -w hidden -c echo hi\" /sc ONCE /st 23:59",
            )
            .expect("kernel system-logger ProcessStart must catch schtasks /create");
            assert!(st.findings.iter().any(|f| f.rule_id == "BEH.SCHTASKS_PERSIST"));
        }
    }
}
