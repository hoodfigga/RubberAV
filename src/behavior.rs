//! Process, Command-Line & Registry Persistence Behavioral Monitor.
//! Uses non-admin Windows APIs (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`,
//! `NtQueryInformationProcess(ProcessCommandLineInformation)`, and zero-polling
//! `RegNotifyChangeKeyValue`) to detect fileless LOLBins, suspicious parent->child lineages,
//! encoded PowerShell, credential dumping, shadow-copy destruction, and autorun persistence.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::script::extract_decoded_base64;
use crate::verdict::{json_escape, Category, Finding, Severity};

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
    pub parent_name: Option<String>,
    pub image_path: Option<PathBuf>,
    pub command_line: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistenceEntry {
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
}

#[derive(Debug, Clone)]
pub struct BehaviorAlert {
    pub timestamp: u64,
    pub source: &'static str, // "process" | "registry_persistence"
    pub pid: Option<u32>,
    pub subject: String,
    pub detail_line: String,
    pub score: u32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
    pub terminated: bool,
}

impl BehaviorAlert {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(280);
        out.push('{');
        out.push_str(&format!(
            "\"timestamp\":{},\"source\":\"{}\",\"pid\":{},\"subject\":\"{}\",\"detail_line\":\"{}\",\"score\":{},\"severity\":\"{}\",\"terminated\":{},\"findings\":[",
            self.timestamp,
            self.source,
            self.pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "null".to_string()),
            json_escape(&self.subject),
            json_escape(&self.detail_line),
            self.score,
            self.severity.as_str(),
            self.terminated,
        ));
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"rule_id\":\"{}\",\"category\":\"{}\",\"score\":{},\"mitre\":{},\"detail\":\"{}\"}}",
                json_escape(&f.rule_id),
                f.category.as_str(),
                f.score,
                f.mitre
                    .as_deref()
                    .map(|m| format!("\"{}\"", json_escape(m)))
                    .unwrap_or_else(|| "null".to_string()),
                json_escape(&f.detail),
            ));
        }
        out.push_str("]}");
        out
    }
}

#[derive(Debug, Clone)]
pub struct BehaviorConfig {
    /// Snapshot interval for new-process detection (default 200ms).
    pub poll_interval: Duration,
    /// Watch HKCU Run / RunOnce registry keys with zero-polling `RegNotifyChangeKeyValue`.
    pub watch_registry: bool,
    /// If true, terminate non-critical processes that score `Severity::Malicious` (>= 70).
    pub auto_terminate: bool,
    /// Also score already-running processes once on startup (default false to avoid noise on boot).
    pub audit_existing: bool,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(200),
            watch_registry: true,
            auto_terminate: false,
            audit_existing: false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BehaviorStats {
    pub processes_observed: u64,
    pub registry_changes: u64,
    pub alerts_emitted: u64,
    pub processes_terminated: u64,
}

/// Pure, deterministic behavioral rule evaluator for a single process snapshot + parent lineage.
pub fn evaluate_process(proc_info: &ProcessInfo) -> Option<BehaviorAlert> {
    let mut findings = Vec::new();
    let exe = proc_info.exe_name.to_ascii_lowercase();
    let parent = proc_info
        .parent_name
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let cmd = proc_info.command_line.as_deref().unwrap_or("");
    let cmd_lower = cmd.to_ascii_lowercase();

    // 1. Suspicious parent -> child process lineage.
    const OFFICE_PARENTS: &[&str] = &[
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "acrord32.exe",
        "acrobat.exe",
        "foxitpdfreader.exe",
    ];
    const SHELL_OR_LOLBIN_CHILDREN: &[&str] = &[
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
    ];
    const BROWSER_PARENTS: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
    ];
    const BROWSER_SUSPECT_CHILDREN: &[&str] = &[
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "regsvr32.exe",
    ];
    const WMI_PARENTS: &[&str] = &["wmiprvse.exe", "scrcons.exe"];

    if OFFICE_PARENTS.contains(&parent.as_str()) && SHELL_OR_LOLBIN_CHILDREN.contains(&exe.as_str())
    {
        findings.push(
            Finding::new(
                "BEH.OFFICE_SPAWN_SHELL",
                Category::Behavior,
                65,
                format!("Document/office host '{parent}' spawned shell/LOLBin '{exe}'"),
            )
            .with_mitre("T1566.001"),
        );
    } else if BROWSER_PARENTS.contains(&parent.as_str())
        && BROWSER_SUSPECT_CHILDREN.contains(&exe.as_str())
    {
        findings.push(
            Finding::new(
                "BEH.BROWSER_SPAWN_LOLBIN",
                Category::Behavior,
                55,
                format!("Browser '{parent}' spawned script host / LOLBin '{exe}'"),
            )
            .with_mitre("T1204.002"),
        );
    } else if WMI_PARENTS.contains(&parent.as_str())
        && matches!(
            exe.as_str(),
            "cmd.exe" | "powershell.exe" | "pwsh.exe" | "mshta.exe" | "wscript.exe"
        )
    {
        findings.push(
            Finding::new(
                "BEH.WMI_SPAWN_SHELL",
                Category::Behavior,
                55,
                format!("WMI host '{parent}' spawned '{exe}'"),
            )
            .with_mitre("T1047"),
        );
    }

    // 2. Command-line deobfuscation (cmd.exe carets/quote-splicing) & chained LOLBin rules.
    if !cmd_lower.is_empty() {
        let (normalized, obf_score) = normalize_cmd_obfuscation(cmd);
        let eval_lower = normalized.to_ascii_lowercase();
        if obf_score > 0 {
            findings.push(
                Finding::new(
                    "BEH.CMDLINE_OBFUSCATION",
                    Category::Behavior,
                    obf_score,
                    "Command line uses shell obfuscation (caret insertion, quote splicing, or env-var slicing)",
                )
                .with_mitre("T1027.010"),
            );
        }
        evaluate_command_line(&exe, &normalized, &eval_lower, "", &mut findings);

        // Decode PowerShell/script Base64 command-line payloads and re-evaluate!
        if matches!(exe.as_str(), "powershell.exe" | "pwsh.exe" | "cmd.exe")
            || eval_lower.contains("-enc")
            || eval_lower.contains("frombase64string")
        {
            for decoded in extract_decoded_base64(&normalized) {
                let dec_lower = decoded.to_ascii_lowercase();
                let before = findings.len();
                evaluate_command_line(&exe, &decoded, &dec_lower, "[decoded-b64] ", &mut findings);
                if findings.len() > before {
                    findings.push(
                        Finding::new(
                            "BEH.ENCODED_CMDLINE_PAYLOAD",
                            Category::Behavior,
                            25,
                            "Malicious command concealed inside Base64-encoded command line",
                        )
                        .with_mitre("T1027"),
                    );
                    break;
                }
            }
        }
    }

    // 3. Execution from high-risk user-writable drop directory (boosts combined risk).
    if let Some(ref img) = proc_info.image_path {
        let lower_img = img.to_string_lossy().to_ascii_lowercase();
        const DROP_ZONES: &[&str] = &[
            "\\users\\public\\",
            "\\start menu\\programs\\startup\\",
            "\\downloads\\",
        ];
        if DROP_ZONES.iter().any(|z| lower_img.contains(z)) && !findings.is_empty() {
            findings.push(Finding::new(
                "BEH.DROPZONE_PROCESS",
                Category::Behavior,
                20,
                format!("Process executing from high-risk user drop path '{}'", img.display()),
            ));
        }
    }

    if findings.is_empty() {
        return None;
    }

    let score: u32 = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100);
    let severity = Severity::from_score(score);

    Some(BehaviorAlert {
        timestamp: now_epoch_secs(),
        source: "process",
        pid: Some(proc_info.pid),
        subject: format!(
            "{} (pid={}, parent={} [{}])",
            proc_info.exe_name,
            proc_info.pid,
            proc_info.parent_name.as_deref().unwrap_or("?"),
            proc_info.parent_pid
        ),
        detail_line: cmd.to_string(),
        score,
        severity,
        findings,
        terminated: false,
    })
}

/// Evaluates a new or modified Windows Registry persistence entry (e.g. `HKCU\...\Run`).
pub fn evaluate_persistence_entry(entry: &PersistenceEntry) -> BehaviorAlert {
    let mut findings = Vec::new();
    let lower = entry.value_data.to_ascii_lowercase();

    findings.push(Finding::new(
        "BEH.PERSISTENCE_RUN_KEY",
        Category::Behavior,
        30,
        format!(
            "Autorun persistence entry '{}' added/modified in {}",
            entry.value_name, entry.key_path
        ),
    ));

    let risky_path = [
        "\\temp\\",
        "\\tmp\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\appdata\\roaming\\",
    ]
    .iter()
    .any(|z| lower.contains(z));
    if risky_path {
        findings.push(Finding::new(
            "BEH.PERSISTENCE_DROP_PATH",
            Category::Behavior,
            30,
            "Autorun entry launches binary/script from user-writable drop path",
        ));
    }

    let script_host = [
        "powershell",
        "pwsh",
        "mshta",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "cmd /c",
        "cmd.exe /c",
    ]
    .iter()
    .any(|h| lower.contains(h));
    if script_host {
        findings.push(Finding::new(
            "BEH.PERSISTENCE_LOLBIN",
            Category::Behavior,
            35,
            "Autorun entry invokes script host or LOLBin at logon",
        ));
    }

    evaluate_command_line("", &entry.value_data, &lower, "[autorun] ", &mut findings);
    for decoded in extract_decoded_base64(&entry.value_data) {
        let dec_lower = decoded.to_ascii_lowercase();
        let before = findings.len();
        evaluate_command_line("", &decoded, &dec_lower, "[autorun-b64] ", &mut findings);
        if findings.len() > before {
            findings.push(Finding::new(
                "BEH.ENCODED_PERSISTENCE",
                Category::Behavior,
                25,
                "Autorun entry conceals commands in Base64",
            ));
            break;
        }
    }

    let score: u32 = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100);
    let severity = Severity::from_score(score);

    BehaviorAlert {
        timestamp: now_epoch_secs(),
        source: "registry_persistence",
        pid: None,
        subject: format!("{}\\{}", entry.key_path, entry.value_name),
        detail_line: entry.value_data.clone(),
        score,
        severity,
        findings,
        terminated: false,
    }
}

/// Strips `cmd.exe` caret escapes (`p^o^w^e^r^s^h^e^l^l`) and quote-splicing (`c"e"r"t"u"t"i"l`),
/// returning `(normalized_cmdline, obfuscation_score)`.
pub fn normalize_cmd_obfuscation(cmd: &str) -> (String, u32) {
    let caret_count = cmd.bytes().filter(|&b| b == b'^').count();
    let env_slice = cmd.contains(":~") && cmd.contains('%');

    let mut deobf = String::with_capacity(cmd.len());
    let chars: Vec<char> = cmd.chars().collect();
    let mut spliced_quotes = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '^' && i + 1 < chars.len() {
            deobf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        // Detect quote-splicing inside a single word token (e.g. `c"e"r"t"u"t"i"l`).
        if ch == '"'
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_alphanumeric()
            && chars[i + 1].is_ascii_alphanumeric()
        {
            spliced_quotes += 1;
            i += 1;
            continue;
        }
        deobf.push(ch);
        i += 1;
    }

    let mut score = 0u32;
    if caret_count >= 5 || spliced_quotes >= 3 {
        score += 30;
    }
    if env_slice {
        score += 35;
    }
    (deobf, score.min(55))
}

/// Tracks cumulative behavioral suspicion across parent -> child -> grandchild process lineages
/// (inspired by `AtcRequestActionsForGroupsOfProcess`).
#[derive(Default)]
pub struct ProcessTreeScorer {
    parent_by_pid: HashMap<u32, u32>,
    score_by_root: HashMap<u32, (u32, usize)>,
}

impl ProcessTreeScorer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a process lineage edge and accumulates `local_score` onto its root ancestor.
    /// Returns `Some((root_pid, group_score, chain_steps))` when a multi-step lineage escalates >= 70.
    pub fn record(&mut self, pid: u32, parent_pid: u32, local_score: u32) -> Option<(u32, u32, usize)> {
        if self.parent_by_pid.len() > 8192 {
            self.parent_by_pid.clear();
            self.score_by_root.clear();
        }
        if parent_pid > 4 && parent_pid != pid {
            self.parent_by_pid.insert(pid, parent_pid);
        }
        if local_score == 0 {
            return None;
        }

        // Walk up to 8 ancestors to find the lineage root.
        let mut root = pid;
        for _ in 0..8 {
            match self.parent_by_pid.get(&root) {
                Some(&p) if p > 4 && p != root => root = p,
                _ => break,
            }
        }

        let entry = self.score_by_root.entry(root).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(local_score).min(100);
        entry.1 += 1;
        if entry.1 >= 2 && entry.0 >= 70 {
            Some((root, entry.0, entry.1))
        } else {
            None
        }
    }
}

fn evaluate_command_line(
    exe_lower: &str,
    _raw: &str,
    lower: &str,
    prefix: &str,
    out: &mut Vec<Finding>,
) {
    // 1. Ransomware shadow-copy / recovery destruction.
    let shadow_kill = (lower.contains("vssadmin") && lower.contains("delete") && lower.contains("shadow"))
        || (lower.contains("shadowcopy") && lower.contains("delete"))
        || (lower.contains("bcdedit") && lower.contains("recoveryenabled") && lower.contains("no"))
        || (lower.contains("wbadmin") && lower.contains("delete") && lower.contains("catalog"));
    if shadow_kill {
        out.push(
            Finding::new(
                "BEH.SHADOWCOPY_DESTROY",
                Category::Behavior,
                80,
                format!("{prefix}Command destroys Volume Shadow Copies or disables Windows recovery"),
            )
            .with_mitre("T1490"),
        );
    }

    // 2. LSASS credential dumping via comsvcs.dll MiniDump or procdump.
    let lsass_dump = (lower.contains("comsvcs") && lower.contains("minidump"))
        || (lower.contains("procdump") && lower.contains("lsass"));
    if lsass_dump {
        out.push(
            Finding::new(
                "BEH.CRED_LSASS_DUMP",
                Category::Behavior,
                90,
                format!("{prefix}Command attempts LSASS credential memory dump"),
            )
            .with_mitre("T1003.001"),
        );
    }

    // 3. LOLBin download & proxy execution.
    if (exe_lower == "certutil.exe" || lower.contains("certutil"))
        && (lower.contains("-urlcache") || lower.contains("/urlcache"))
    {
        out.push(
            Finding::new(
                "BEH.LOLBIN_CERTUTIL",
                Category::Behavior,
                65,
                format!("{prefix}certutil -urlcache remote payload download"),
            )
            .with_mitre("T1105"),
        );
    }

    if (exe_lower == "mshta.exe" || lower.contains("mshta"))
        && (lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("javascript:")
            || lower.contains("vbscript:"))
    {
        out.push(
            Finding::new(
                "BEH.LOLBIN_MSHTA",
                Category::Behavior,
                70,
                format!("{prefix}mshta executing remote URL or inline script"),
            )
            .with_mitre("T1218.005"),
        );
    }

    if (exe_lower == "regsvr32.exe" || lower.contains("regsvr32"))
        && lower.contains("scrobj.dll")
        && (lower.contains("http://") || lower.contains("https://"))
    {
        out.push(
            Finding::new(
                "BEH.LOLBIN_REGSVR32",
                Category::Behavior,
                75,
                format!("{prefix}regsvr32 Squiblydoo remote scriptlet execution"),
            )
            .with_mitre("T1218.010"),
        );
    }

    if (exe_lower == "rundll32.exe" || lower.contains("rundll32"))
        && (lower.contains("javascript:") || lower.contains("mshtml,runhtmlapplication"))
    {
        out.push(
            Finding::new(
                "BEH.LOLBIN_RUNDLL32_JS",
                Category::Behavior,
                75,
                format!("{prefix}rundll32 inline JavaScript / RunHTMLApplication execution"),
            )
            .with_mitre("T1218.011"),
        );
    }

    if (exe_lower == "bitsadmin.exe" || lower.contains("bitsadmin"))
        && lower.contains("/transfer")
        && (lower.contains("http://") || lower.contains("https://"))
    {
        out.push(
            Finding::new(
                "BEH.LOLBIN_BITSADMIN",
                Category::Behavior,
                60,
                format!("{prefix}bitsadmin /transfer remote file download"),
            )
            .with_mitre("T1197"),
        );
    }

    // 4. PowerShell download cradle.
    let has_ps_exec = lower.contains("iex")
        || lower.contains("invoke-expression")
        || lower.contains("start-process");
    let has_ps_dl = lower.contains("downloadstring")
        || lower.contains("downloadfile")
        || lower.contains("net.webclient")
        || lower.contains("invoke-webrequest");
    if has_ps_exec && has_ps_dl {
        out.push(Finding::new(
            "BEH.PS_DOWNLOAD_CRADLE",
            Category::Behavior,
            65,
            format!("{prefix}PowerShell download-and-execute cradle in command line"),
        ));
    }

    // 5. Security / Defender tampering.
    let av_tamper = (lower.contains("set-mppreference") && lower.contains("disablerealtimemonitoring"))
        || (lower.contains("add-mppreference") && lower.contains("exclusionpath"))
        || (lower.contains("amsiutils") && lower.contains("amsiinitfailed"));
    if av_tamper {
        out.push(Finding::new(
            "BEH.AV_TAMPER_CMD",
            Category::Behavior,
            75,
            format!("{prefix}Command attempts to disable AV protection or bypass AMSI"),
        ));
    }

    // 6. Stacked PowerShell stealth / bypass flags.
    let stealth_flags = [
        "-enc",
        "-encodedcommand",
        "-w hidden",
        "-windowstyle hidden",
        "-ep bypass",
        "-executionpolicy bypass",
        "-nop",
        "-noprofile",
    ]
    .iter()
    .filter(|f| lower.contains(**f))
    .count();
    if stealth_flags >= 3 {
        out.push(Finding::new(
            "BEH.PS_STEALTH_FLAGS",
            Category::Behavior,
            40,
            format!("{prefix}Command stacks {stealth_flags} PowerShell stealth/bypass flags"),
        ));
    }
}

/// Protected OS process names that Rubber must NEVER suspend or terminate.
pub fn is_protected_process(pid: u32, exe_name: &str) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let lower = exe_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsaiso.exe"
            | "svchost.exe"
            | "explorer.exe"
            | "dwm.exe"
            | "fontdrvhost.exe"
            | "sihost.exe"
            | "rubber.exe"
    )
}

/// Enumerates all currently running Windows processes with parent names, image paths, and cmdlines.
#[cfg(windows)]
pub fn snapshot_processes() -> Result<Vec<ProcessInfo>, String> {
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Err("CreateToolhelp32Snapshot failed".to_string());
    }

    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut raw_procs: Vec<(u32, u32, String)> = Vec::with_capacity(256);
    let mut names_by_pid: HashMap<u32, String> = HashMap::with_capacity(256);

    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = OsString::from_wide(&entry.szExeFile[..end])
            .to_string_lossy()
            .into_owned();
        names_by_pid.insert(entry.th32ProcessID, name.clone());
        raw_procs.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };

    let mut result = Vec::with_capacity(raw_procs.len());
    for (pid, ppid, exe_name) in raw_procs {
        let parent_name = names_by_pid.get(&ppid).cloned();
        let (image_path, command_line) = query_process_details(pid);
        result.push(ProcessInfo {
            pid,
            parent_pid: ppid,
            exe_name,
            parent_name,
            image_path,
            command_line,
        });
    }
    Ok(result)
}

#[cfg(not(windows))]
pub fn snapshot_processes() -> Result<Vec<ProcessInfo>, String> {
    Ok(Vec::new())
}

/// Queries full image path and command line using ONLY `PROCESS_QUERY_LIMITED_INFORMATION`.
#[cfg(windows)]
fn query_process_details(pid: u32) -> (Option<PathBuf>, Option<String>) {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    if pid <= 4 {
        return (None, None);
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return (None, None);
    }

    // 1. Full image path.
    let mut path_buf = vec![0u16; 1024];
    let mut path_len = path_buf.len() as u32;
    let image_path = if unsafe {
        QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len)
    } != 0
    {
        Some(PathBuf::from(OsString::from_wide(
            &path_buf[..path_len as usize],
        )))
    } else {
        None
    };

    // 2. ProcessCommandLineInformation (class 60, Windows 8.1+, works with limited handle!).
    const PROCESS_COMMAND_LINE_INFO: u32 = 60;
    let mut needed = 0u32;
    let _ = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFO,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    let command_line = if needed > 0 && needed <= 64 * 1024 {
        let mut buf = vec![0u8; needed as usize];
        let mut actual = 0u32;
        let st = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFO,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut actual,
            )
        };
        if st >= 0 && (actual as usize) >= std::mem::size_of::<UnicodeString>() {
            let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
            let chars = (us.length as usize) / 2;
            if !us.buffer.is_null() && chars > 0 {
                let base = buf.as_ptr() as usize;
                let ptr = us.buffer as usize;
                let end = ptr.saturating_add(chars * 2);
                if ptr >= base && end <= base + buf.len() {
                    let slice = unsafe { std::slice::from_raw_parts(us.buffer, chars) };
                    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    unsafe { CloseHandle(handle) };
    (image_path, command_line)
}

/// Suspends a non-critical user-mode process (used by Step 7 Ransomware Guard before rollback).
#[cfg(windows)]
pub fn suspend_process(pid: u32, exe_name: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
    }

    if is_protected_process(pid, exe_name) {
        return Err(format!("Refusing to suspend protected process '{exe_name}' (pid={pid})"));
    }
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if handle.is_null() {
        return Err(format!("OpenProcess(SUSPEND) failed for pid={pid}"));
    }
    let st = unsafe { NtSuspendProcess(handle) };
    unsafe { CloseHandle(handle) };
    if st < 0 {
        Err(format!("NtSuspendProcess failed for pid={pid} (status=0x{:08x})", st as u32))
    } else {
        Ok(())
    }
}

/// Terminates a non-critical user-mode process safely.
#[cfg(windows)]
pub fn terminate_process(pid: u32, exe_name: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    if is_protected_process(pid, exe_name) {
        return Err(format!("Refusing to terminate protected process '{exe_name}' (pid={pid})"));
    }
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Err(format!("OpenProcess(TERMINATE) failed for pid={pid}"));
    }
    let ok = unsafe { TerminateProcess(handle, 1) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        Err(format!("TerminateProcess failed for pid={pid}"))
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn terminate_process(_pid: u32, _exe_name: &str) -> Result<(), String> {
    Err("Windows required".to_string())
}

/// Enumerates string values inside a `HKCU` subkey (e.g. `Software\Microsoft\Windows\CurrentVersion\Run`).
#[cfg(windows)]
pub fn read_hkcu_run_values(subkey: &str) -> HashMap<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };

    let mut out = HashMap::new();
    let wide_sub: Vec<u16> = std::ffi::OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = null_mut();
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) };
    if st != ERROR_SUCCESS || hkey.is_null() {
        return out;
    }

    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type = 0u32;
        let res = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res == ERROR_SUCCESS && (val_type == REG_SZ || val_type == REG_EXPAND_SZ) {
            let name = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .into_owned();
            let u16s: Vec<u16> = data_buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            let val = OsString::from_wide(&u16s).to_string_lossy().into_owned();
            out.insert(name, val);
        }
        idx += 1;
    }

    unsafe { RegCloseKey(hkey) };
    out
}

#[cfg(not(windows))]
pub fn read_hkcu_run_values(_subkey: &str) -> HashMap<String, String> {
    HashMap::new()
}

pub const HKCU_RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
];

pub struct BehaviorMonitorHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: usize,
    proc_thread: Option<JoinHandle<BehaviorStats>>,
    reg_threads: Vec<JoinHandle<u64>>,
}

impl BehaviorMonitorHandle {
    pub fn stop(mut self) -> BehaviorStats {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::Threading::SetEvent;
            if self.stop_event != 0 {
                SetEvent(self.stop_event as HANDLE);
            }
        }

        let mut stats = self
            .proc_thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default();

        for t in self.reg_threads.drain(..) {
            if let Ok(changes) = t.join() {
                stats.registry_changes += changes;
            }
        }

        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            if self.stop_event != 0 {
                CloseHandle(self.stop_event as HANDLE);
                self.stop_event = 0;
            }
        }

        stats
    }
}

impl Drop for BehaviorMonitorHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::Threading::SetEvent;
            if self.stop_event != 0 {
                SetEvent(self.stop_event as HANDLE);
            }
        }
        if let Some(t) = self.proc_thread.take() {
            let _ = t.join();
        }
        for t in self.reg_threads.drain(..) {
            let _ = t.join();
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            if self.stop_event != 0 {
                CloseHandle(self.stop_event as HANDLE);
                self.stop_event = 0;
            }
        }
    }
}

pub struct BehaviorMonitor;

impl BehaviorMonitor {
    pub fn start<F>(cfg: BehaviorConfig, on_alert: F) -> Result<BehaviorMonitorHandle, String>
    where
        F: Fn(BehaviorAlert) + Send + Sync + 'static,
    {
        let on_alert = Arc::new(on_alert);
        let stop_flag = Arc::new(AtomicBool::new(false));

        #[cfg(windows)]
        let stop_event: usize = unsafe {
            use std::ptr::null;
            use windows_sys::Win32::System::Threading::CreateEventW;
            let h = CreateEventW(null(), 1, 0, null());
            if h.is_null() {
                return Err("CreateEventW failed for behavior monitor".to_string());
            }
            h as usize
        };

        // Spawn process & command-line monitor thread and wait until initial baseline is captured.
        let stop_proc = Arc::clone(&stop_flag);
        let cb_proc = Arc::clone(&on_alert);
        let poll = cfg.poll_interval;
        let auto_term = cfg.auto_terminate;
        let audit_existing = cfg.audit_existing;
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();

        let proc_thread = thread::Builder::new()
            .name("rubber-proc-monitor".to_string())
            .spawn(move || {
                run_process_monitor(stop_proc, poll, auto_term, audit_existing, cb_proc, ready_tx)
            })
            .map_err(|e| format!("Failed to spawn process monitor: {e}"))?;
        let _ = ready_rx.recv();

        // Spawn zero-polling registry persistence watchers (`HKCU\...\Run` and `RunOnce`).
        let mut reg_threads = Vec::new();
        #[cfg(windows)]
        if cfg.watch_registry {
            for &subkey in HKCU_RUN_KEYS {
                let stop_r = Arc::clone(&stop_flag);
                let cb_r = Arc::clone(&on_alert);
                let sub = subkey.to_string();
                let handle = thread::Builder::new()
                    .name("rubber-reg-watch".to_string())
                    .spawn(move || watch_hkcu_run_key(&sub, stop_event, stop_r, cb_r))
                    .map_err(|e| format!("Failed to spawn registry monitor: {e}"))?;
                reg_threads.push(handle);
            }
        }

        Ok(BehaviorMonitorHandle {
            stop_flag,
            #[cfg(windows)]
            stop_event,
            proc_thread: Some(proc_thread),
            reg_threads,
        })
    }
}

fn run_process_monitor<F>(
    stop_flag: Arc<AtomicBool>,
    poll_interval: Duration,
    auto_terminate: bool,
    audit_existing: bool,
    on_alert: Arc<F>,
    ready_tx: std::sync::mpsc::Sender<()>,
) -> BehaviorStats
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    let mut stats = BehaviorStats::default();
    let mut seen_pids: HashSet<u32> = HashSet::new();
    let mut tree = ProcessTreeScorer::new();

    // Capture initial baseline of running PIDs before signaling caller ready.
    if let Ok(initial) = snapshot_processes() {
        for p in initial {
            seen_pids.insert(p.pid);
            let _ = tree.record(p.pid, p.parent_pid, 0);
            if audit_existing {
                stats.processes_observed += 1;
                if let Some(mut alert) = evaluate_process(&p) {
                    if auto_terminate && alert.severity == Severity::Malicious {
                        if terminate_process(p.pid, &p.exe_name).is_ok() {
                            alert.terminated = true;
                            stats.processes_terminated += 1;
                        }
                    }
                    stats.alerts_emitted += 1;
                    on_alert(alert);
                }
            }
        }
    }
    let _ = ready_tx.send(());

    while !stop_flag.load(Ordering::Relaxed) {
        thread::sleep(poll_interval);
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let Ok(procs) = snapshot_processes() else {
            continue;
        };
        let mut live_pids = HashSet::with_capacity(procs.len());
        for p in procs {
            live_pids.insert(p.pid);
            if seen_pids.insert(p.pid) {
                stats.processes_observed += 1;
                if let Some(mut alert) = evaluate_process(&p) {
                    if let Some((root_pid, group_score, steps)) =
                        tree.record(p.pid, p.parent_pid, alert.score)
                    {
                        if group_score > alert.score {
                            alert.score = group_score;
                            alert.severity = Severity::from_score(group_score);
                            alert.findings.push(
                                Finding::new(
                                    "BEH.PROCESS_TREE_ESCALATION",
                                    Category::Behavior,
                                    25,
                                    format!(
                                        "Process lineage rooted at pid={root_pid} accumulated {steps} suspicious stages (group_score={group_score})"
                                    ),
                                )
                                .with_mitre("T1059"),
                            );
                        }
                    }
                    if auto_terminate && alert.severity == Severity::Malicious {
                        if terminate_process(p.pid, &p.exe_name).is_ok() {
                            alert.terminated = true;
                            stats.processes_terminated += 1;
                        }
                    }
                    stats.alerts_emitted += 1;
                    on_alert(alert);
                } else {
                    let _ = tree.record(p.pid, p.parent_pid, 0);
                }
            }
        }
        // Prune exited PIDs so recycled PIDs are inspected fresh and memory stays bounded.
        seen_pids.retain(|pid| live_pids.contains(pid));
    }

    stats
}

#[cfg(windows)]
fn watch_hkcu_run_key<F>(
    subkey: &str,
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_NOTIFY,
        KEY_READ, REG_NOTIFY_CHANGE_LAST_SET,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let wide_sub: Vec<u16> = std::ffi::OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey: HKEY = null_mut();
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_sub.as_ptr(),
            0,
            KEY_READ | KEY_NOTIFY,
            &mut hkey,
        )
    };
    if st != ERROR_SUCCESS || hkey.is_null() {
        return 0;
    }

    let reg_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if reg_event.is_null() {
        unsafe { RegCloseKey(hkey) };
        return 0;
    }

    let mut baseline = read_hkcu_run_values(subkey);
    let mut changes = 0u64;
    let key_display = format!("HKCU\\{subkey}");

    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(reg_event) };
        let res = unsafe {
            RegNotifyChangeKeyValue(hkey, 0, REG_NOTIFY_CHANGE_LAST_SET, reg_event, 1)
        };
        if res != ERROR_SUCCESS {
            break;
        }

        let handles: [HANDLE; 2] = [reg_event, stop_event as HANDLE];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 + 1 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if wait != WAIT_OBJECT_0 {
            break;
        }

        let current = read_hkcu_run_values(subkey);
        for (name, val) in &current {
            if baseline.get(name) != Some(val) {
                changes += 1;
                let alert = evaluate_persistence_entry(&PersistenceEntry {
                    key_path: key_display.clone(),
                    value_name: name.clone(),
                    value_data: val.clone(),
                });
                on_alert(alert);
            }
        }
        baseline = current;
    }

    unsafe {
        CloseHandle(reg_event);
        RegCloseKey(hkey);
    }
    changes
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
