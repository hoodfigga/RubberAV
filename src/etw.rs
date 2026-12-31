//! Real-Time Windows ETW Sensor (Kernel-Process + PowerShell ScriptBlock Event 4104, optional Admin mode)
//! and Windows Scheduled Task XML Persistence Auditor (works without Admin on readable tasks).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use crate::behavior::{evaluate_persistence_entry, snapshot_processes, BehaviorAlert, PersistenceEntry};
use crate::network::evaluate_domain;
use crate::script::analyze_script_content;
use crate::verdict::{Category, Finding, Severity};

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

    while let Some(rel_start) = lower[pos..].find("<exec>") {
        let exec_start = pos + rel_start;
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
        pos = exec_end;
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
            } else if ft.is_file() {
                if let Ok(raw) = fs::read(&p) {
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
    }

    ScheduledTaskAudit {
        total_tasks_parsed: parsed,
        alerts,
    }
}

/// Decodes Windows Scheduled Task XML (which is commonly UTF-16LE with BOM or UTF-8).
fn decode_task_xml_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Rolling bounded cache mapping normalized file paths (or basenames) from `Microsoft-Windows-Kernel-File`
/// ETW events to the issuing `(pid, epoch_secs)`—solving `ReadDirectoryChangesW`'s missing-PID gap.
static FILE_PID_CACHE: OnceLock<Mutex<HashMap<String, (u32, u64)>>> = OnceLock::new();

pub fn record_recent_file_pid(path_or_name: &str, pid: u32) {
    if pid <= 4 || path_or_name.is_empty() {
        return;
    }
    let key = path_or_name.to_ascii_lowercase();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let map = FILE_PID_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    if guard.len() > 4096 {
        guard.retain(|_, &mut (_, ts)| now.saturating_sub(ts) <= 30);
    }
    guard.insert(key, (pid, now));
}

/// Looks up the most recent issuing PID recorded for `path` (exact or basename match within `max_age_secs`).
pub fn lookup_recent_file_pid(path: &Path, max_age_secs: u64) -> Option<u32> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let map = FILE_PID_CACHE.get()?;
    let guard = map.lock().unwrap();
    let full = path.to_string_lossy().to_ascii_lowercase();
    if let Some(&(pid, ts)) = guard.get(&full) {
        if now.saturating_sub(ts) <= max_age_secs {
            return Some(pid);
        }
    }
    if let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) {
        if let Some(&(pid, ts)) = guard.get(&name) {
            if now.saturating_sub(ts) <= max_age_secs {
                return Some(pid);
            }
        }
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
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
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

/// Evaluates normalized driverless ETW events (WMI persistence 5861, BITS 3/16403,
/// in-memory .NET assembly load 151, DNS-Client 3008/3020, or PowerShell ScriptBlock 4104).
pub fn evaluate_etw_event(
    provider: &str,
    event_id: u16,
    pid: u32,
    text_payload: &str,
) -> Option<BehaviorAlert> {
    let lower = text_payload.to_ascii_lowercase();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let preview: String = text_payload.chars().take(180).collect();

    match (provider, event_id) {
        ("powershell", 4104 | 4103) => evaluate_powershell_scriptblock(pid, text_payload),
        ("wmi", 5861) => {
            let has_consumer = lower.contains("commandlineeventconsumer")
                || lower.contains("activescripteventconsumer")
                || lower.contains("powershell")
                || lower.contains("mshta");
            let score = if has_consumer { 85 } else { 55 };
            Some(BehaviorAlert {
                timestamp: ts,
                source: "etw_wmi",
                pid: Some(pid),
                subject: format!("WMI EventSubscription Persistence (pid={pid})"),
                detail_line: preview,
                score,
                severity: Severity::from_score(score),
                findings: vec![Finding::new(
                    "ETW.WMI_PERMANENT_SUBSCRIPTION",
                    Category::Behavior,
                    score,
                    "WMI permanent FilterToConsumerBinding created (fileless persistence)",
                )
                .with_mitre("T1546.003")],
                terminated: false,
            })
        }
        ("bits", 3 | 16403) => {
            let risky = lower.contains(".exe")
                || lower.contains(".dll")
                || lower.contains(".ps1")
                || lower.contains(".hta")
                || lower.contains("\\temp\\")
                || lower.contains("\\users\\public\\");
            if !risky {
                return None;
            }
            Some(BehaviorAlert {
                timestamp: ts,
                source: "etw_bits",
                pid: Some(pid),
                subject: format!("Suspicious BITS Transfer Job (pid={pid})"),
                detail_line: preview,
                score: 65,
                severity: Severity::Suspicious,
                findings: vec![Finding::new(
                    "ETW.BITS_EXECUTABLE_TRANSFER",
                    Category::Behavior,
                    65,
                    "BITS client queued executable/script payload into high-risk directory",
                )
                .with_mitre("T1197")],
                terminated: false,
            })
        }
        ("dotnet", 151) => {
            // In-memory .NET Assembly.Load(byte[]) often has empty path or known offensive assembly names.
            let suspicious_asm = [
                "rubeus",
                "seatbelt",
                "sharphound",
                "sharpkatz",
                "safetykatz",
                "mimikatz",
                "donut",
                "covenant",
            ]
            .iter()
            .any(|k| lower.contains(k));
            if !suspicious_asm {
                return None;
            }
            Some(BehaviorAlert {
                timestamp: ts,
                source: "etw_dotnet",
                pid: Some(pid),
                subject: format!("Suspicious .NET In-Memory Assembly Load (pid={pid})"),
                detail_line: preview,
                score: 85,
                severity: Severity::Malicious,
                findings: vec![Finding::new(
                    "ETW.DOTNET_OFFENSIVE_ASSEMBLY",
                    Category::Behavior,
                    85,
                    "Known offensive C# assembly loaded into .NET runtime",
                )
                .with_mitre("T1620")],
                terminated: false,
            })
        }
        ("dns_client", 3008 | 3020) => {
            // Extract first domain-like token from DNS-Client ETW query record and run DGA scoring.
            let candidate = text_payload
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                .find(|tok| tok.contains('.') && tok.len() >= 6 && tok.len() <= 253)?;
            let dom_alert = evaluate_domain(candidate, &[])?;
            Some(BehaviorAlert {
                timestamp: ts,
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
    let score: u32 = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100);
    let severity = Severity::from_score(score);
    let preview: String = script_text.chars().take(180).collect();

    Some(BehaviorAlert {
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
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
}

impl EtwSensorHandle {
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            stop_etw_session(&self.session_name, self.trace_handle);
            self.trace_handle = 0;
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
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };

    const SESSION_NAME: &str = "RubberAV_ETW_Realtime";
    // Microsoft-Windows-PowerShell {A0C1853B-5C40-4B15-8766-3CF1C58F985A}
    const PS_GUID: GUID = GUID {
        data1: 0xA0C1853B,
        data2: 0x5C40,
        data3: 0x4B15,
        data4: [0x87, 0x66, 0x3C, 0xF1, 0xC5, 0x8F, 0x98, 0x5A],
    };
    // Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
    const KERNEL_PROC_GUID: GUID = GUID {
        data1: 0x22FB2CD6,
        data2: 0x0E7B,
        data3: 0x422B,
        data4: [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
    };
    // Microsoft-Windows-WMI-Activity {1418EF04-B0B4-4623-BF7E-D74AB47BBDAA}
    const WMI_GUID: GUID = GUID {
        data1: 0x1418EF04,
        data2: 0xB0B4,
        data3: 0x4623,
        data4: [0xBF, 0x7E, 0xD7, 0x4A, 0xB4, 0x7B, 0xBD, 0xAA],
    };
    // Microsoft-Windows-Bits-Client {EF1CC15B-46C1-414E-BB95-E76B077BD51E}
    const BITS_GUID: GUID = GUID {
        data1: 0xEF1CC15B,
        data2: 0x46C1,
        data3: 0x414E,
        data4: [0xBB, 0x95, 0xE7, 0x6B, 0x07, 0x7B, 0xD5, 0x1E],
    };
    // Microsoft-Windows-DotNETRuntime {E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}
    const DOTNET_GUID: GUID = GUID {
        data1: 0xE13C0D23,
        data2: 0xCCBC,
        data3: 0x4E12,
        data4: [0x93, 0x1B, 0xD9, 0xCC, 0x2E, 0xEE, 0x27, 0xE4],
    };
    // Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289}
    const KERNEL_FILE_GUID: GUID = GUID {
        data1: 0xEDD08927,
        data2: 0x9CC4,
        data3: 0x4E65,
        data4: [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
    };
    // Microsoft-Windows-Kernel-Audit-API-Calls {E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}
    const KERNEL_AUDIT_GUID: GUID = GUID {
        data1: 0xE02A841C,
        data2: 0x75A3,
        data3: 0x4FA7,
        data4: [0xAF, 0xC8, 0xAE, 0x09, 0xCF, 0x9B, 0x7F, 0x23],
    };
    // Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
    const DNS_CLIENT_GUID: GUID = GUID {
        data1: 0x1C95126E,
        data2: 0x7EEA,
        data3: 0x49A9,
        data4: [0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D],
    };

    static LSASS_PID: AtomicU32 = AtomicU32::new(0);
    if let Ok(procs) = snapshot_processes() {
        if let Some(lsass) = procs
            .iter()
            .find(|p| p.exe_name.eq_ignore_ascii_case("lsass.exe"))
        {
            LSASS_PID.store(lsass.pid, Ordering::Relaxed);
        }
    }

    static ETW_CB: OnceLock<std::sync::Mutex<Option<Arc<dyn Fn(BehaviorAlert) + Send + Sync>>>> =
        OnceLock::new();
    let cb_slot = ETW_CB.get_or_init(|| std::sync::Mutex::new(None));
    *cb_slot.lock().unwrap() = Some(Arc::new(on_alert));

    let name_w: Vec<u16> = SESSION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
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

    // Enable driverless ETW providers (PowerShell, Kernel-Process, WMI, BITS, .NET, Kernel-File, Kernel-Audit, DNS-Client).
    for &(guid, keywords) in &[
        (PS_GUID, 0x0000_0000_0000_0001u64),
        (KERNEL_PROC_GUID, 0x50u64),       // Process (0x10) + Image Load (0x40)
        (WMI_GUID, 0xFFFF_FFFF_FFFF_FFFFu64),
        (BITS_GUID, 0xFFFF_FFFF_FFFF_FFFFu64),
        (DOTNET_GUID, 0x0000_0000_0000_0008u64), // LoaderKeyword (Assembly Load)
        (KERNEL_FILE_GUID, 0x0000_0000_0000_0A90u64), // Name(0x10) + Create(0x80) + Rename(0x200) + Delete(0x800)
        (KERNEL_AUDIT_GUID, 0xFFFF_FFFF_FFFF_FFFFu64),
        (DNS_CLIENT_GUID, 0xFFFF_FFFF_FFFF_FFFFu64),
    ] {
        let _ = unsafe {
            EnableTraceEx2(
                session_handle,
                &guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                keywords,
                0,
                0,
                null(),
            )
        };
    }

    unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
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

        // 1. Microsoft-Windows-Kernel-Audit-API-Calls Event 5 (OpenProcess): binary [target_pid:u32][desired_access:u32].
        if prov_d1 == 0xE02A841C && event_id == 5 && bytes.len() >= 8 {
            let target_pid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let desired_access = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let lsass_pid = LSASS_PID.load(Ordering::Relaxed);
            if let Some(alert) =
                evaluate_lsass_open_event(pid, target_pid, lsass_pid, desired_access)
            {
                if let Some(slot) = ETW_CB.get() {
                    if let Some(cb) = slot.lock().unwrap().as_ref() {
                        cb(alert);
                    }
                }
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

        let provider_tag = match prov_d1 {
            0xA0C1853B => "powershell",
            0x1418EF04 => "wmi",
            0xEF1CC15B => "bits",
            0xE13C0D23 => "dotnet",
            0x1C95126E => "dns_client",
            _ => return,
        };

        if !matches!(
            (provider_tag, event_id),
            ("powershell", 4103 | 4104)
                | ("wmi", 5861)
                | ("bits", 3 | 16403)
                | ("dotnet", 151)
                | ("dns_client", 3008 | 3020)
        ) {
            return;
        }

        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .filter(|&w| w == b'\n' as u16 || w == b'\r' as u16 || (0x20..0x7F).contains(&w))
            .collect();
        let text = String::from_utf16_lossy(&u16s);
        if let Some(alert) = evaluate_etw_event(provider_tag, event_id, pid, &text) {
            if let Some(slot) = ETW_CB.get() {
                if let Some(cb) = slot.lock().unwrap().as_ref() {
                    cb(alert);
                }
            }
        }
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
            let mut h = windows_sys::Win32::System::Diagnostics::Etw::PROCESSTRACE_HANDLE {
                Value: raw_handle,
            };
            unsafe {
                let _ = ProcessTrace(&mut h, 1, null_mut(), null_mut());
            }
        })
        .map_err(|e| format!("Failed to spawn ETW consumer: {e}"))?;

    Ok(EtwSensorHandle {
        stop_flag,
        session_name: SESSION_NAME.to_string(),
        trace_handle: raw_handle,
        thread: Some(thread),
    })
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
    let name_w: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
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

#[cfg(windows)]
fn extract_utf16_path_hint(bytes: &[u8]) -> Option<String> {
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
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
        let w: Vec<u16> = svc_name.encode_utf16().chain(std::iter::once(0)).collect();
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

    let sub: Vec<u16> = r"SYSTEM\CurrentControlSet\Control\Lsa"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = "RunAsPPL"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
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
