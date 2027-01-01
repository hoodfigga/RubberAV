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
use std::time::Duration;

use crate::ml::score_lolbin_anomaly;
use crate::script::extract_decoded_base64;
use crate::util::{findings_to_json, now_epoch_secs, score_findings};
#[cfg(windows)]
use crate::util::{to_wide_str, wide_cstr_to_string};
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
        format!(
            "{{\"timestamp\":{},\"source\":\"{}\",\"pid\":{},\"subject\":\"{}\",\"detail_line\":\"{}\",\"score\":{},\"severity\":\"{}\",\"terminated\":{},\"findings\":{}}}",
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
            findings_to_json(&self.findings, true),
        )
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

        // Stage-1 Pure-Rust LOLBin Autoencoder on live script-host / LOLBin command lines.
        if SHELL_OR_LOLBIN_CHILDREN.contains(&exe.as_str())
            && let Some(ae_finding) = score_lolbin_anomaly(cmd)
        {
            findings.push(ae_finding);
        }

        // Decode PowerShell/script Base64 command-line payloads (including short `-e`/`-ec`/`-en`) and re-evaluate!
        if matches!(exe.as_str(), "powershell.exe" | "pwsh.exe" | "cmd.exe")
            || eval_lower.contains("-enc")
            || eval_lower.contains(" -ec ")
            || eval_lower.contains(" -en ")
            || eval_lower.contains(" -e ")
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

    let score = score_findings(&findings);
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

    let score = score_findings(&findings);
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

/// Strips `cmd.exe` caret escapes (`p^o^w^e^r^s^h^e^l^l`), PowerShell backticks (``i`e`x``),
/// and quote-splicing (`c"e"r"t"u"t"i"l`), returning `(normalized_cmdline, obfuscation_score)`.
pub fn normalize_cmd_obfuscation(cmd: &str) -> (String, u32) {
    let caret_count = cmd.bytes().filter(|&b| b == b'^').count();
    let backtick_count = cmd.bytes().filter(|&b| b == b'`').count();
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
        if ch == '`' && i + 1 < chars.len() && !matches!(chars[i + 1], '\r' | '\n') {
            i += 1;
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
    if caret_count >= 5 || backtick_count >= 4 || spliced_quotes >= 3 {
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
    let mut push = |id: &str, score: u32, detail: &str, mitre: Option<&str>| {
        let mut f = Finding::new(id, Category::Behavior, score, format!("{prefix}{detail}"));
        if let Some(m) = mitre {
            f = f.with_mitre(m);
        }
        out.push(f);
    };

    // 1. Ransomware shadow-copy / recovery destruction.
    let shadow_kill = (lower.contains("vssadmin") && lower.contains("delete") && lower.contains("shadow"))
        || (lower.contains("shadowcopy") && lower.contains("delete"))
        || (lower.contains("bcdedit") && lower.contains("recoveryenabled") && lower.contains("no"))
        || (lower.contains("wbadmin") && lower.contains("delete") && lower.contains("catalog"));
    if shadow_kill {
        push("BEH.SHADOWCOPY_DESTROY", 80, "Command destroys Volume Shadow Copies or disables Windows recovery", Some("T1490"));
    }

    // 2. LSASS / SAM / NTDS credential dumping via comsvcs.dll, procdump, reg save, or ntdsutil.
    if (lower.contains("comsvcs") && lower.contains("minidump"))
        || (lower.contains("procdump") && lower.contains("lsass"))
    {
        push("BEH.CRED_LSASS_DUMP", 90, "Command attempts LSASS credential memory dump", Some("T1003.001"));
    }
    if ((exe_lower == "reg.exe" || lower.contains("reg ") || lower.contains("reg.exe"))
        && lower.contains(" save ")
        && ["\\sam", "\\security", "\\system"].iter().any(|h| lower.contains(h)))
        || (lower.contains("ntdsutil") && (lower.contains("ifm") || lower.contains("create full")))
        || (lower.contains("esentutl") && lower.contains("ntds.dit"))
    {
        push("BEH.CRED_HIVE_DUMP", 85, "Command dumps SAM/SECURITY/SYSTEM/NTDS credential hive", Some("T1003.002"));
    }

    // 3. LOLBin download & proxy execution.
    if (exe_lower == "certutil.exe" || lower.contains("certutil"))
        && ["-urlcache", "/urlcache", "-decode", "/decode"].iter().any(|k| lower.contains(k))
    {
        push("BEH.LOLBIN_CERTUTIL", 65, "certutil -urlcache / -decode payload staging", Some("T1105"));
    }
    if (exe_lower == "mshta.exe" || lower.contains("mshta"))
        && ["http://", "https://", "javascript:", "vbscript:"].iter().any(|k| lower.contains(k))
    {
        push("BEH.LOLBIN_MSHTA", 70, "mshta executing remote URL or inline script", Some("T1218.005"));
    }
    if (exe_lower == "regsvr32.exe" || lower.contains("regsvr32"))
        && lower.contains("scrobj.dll")
        && (lower.contains("http://") || lower.contains("https://"))
    {
        push("BEH.LOLBIN_REGSVR32", 75, "regsvr32 Squiblydoo remote scriptlet execution", Some("T1218.010"));
    }
    if (exe_lower == "rundll32.exe" || lower.contains("rundll32"))
        && (lower.contains("javascript:") || lower.contains("mshtml,runhtmlapplication"))
    {
        push("BEH.LOLBIN_RUNDLL32_JS", 75, "rundll32 inline JavaScript / RunHTMLApplication execution", Some("T1218.011"));
    }
    if matches!(exe_lower, "regsvr32.exe" | "rundll32.exe")
        && ["\\users\\public\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\roaming\\"]
            .iter()
            .any(|z| lower.contains(z))
    {
        push("BEH.LOLBIN_DROPZONE_DLL", 70, "regsvr32/rundll32 loading DLL/payload from user-writable drop zone", Some("T1218.010"));
    }
    if (exe_lower == "bitsadmin.exe" || lower.contains("bitsadmin"))
        && lower.contains("/transfer")
        && (lower.contains("http://") || lower.contains("https://"))
    {
        push("BEH.LOLBIN_BITSADMIN", 60, "bitsadmin /transfer remote file download", Some("T1197"));
    }

    // 4. PowerShell download cradle (includes ClickFix `irm`/`iwr https://... | iex`).
    let has_ps_exec = ["iex", "invoke-expression", "start-process", "saps"].iter().any(|k| lower.contains(k));
    let has_ps_dl = ["downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "invoke-restmethod"]
        .iter()
        .any(|k| lower.contains(k))
        || ((lower.contains("irm ") || lower.contains("iwr "))
            && (lower.contains("http://") || lower.contains("https://")));
    if has_ps_exec && has_ps_dl {
        push("BEH.PS_DOWNLOAD_CRADLE", 65, "PowerShell download-and-execute cradle in command line", Some("T1059.001"));
    }

    // 4b. Native curl.exe downloading executable/script into drop zone or chaining execution.
    if (exe_lower == "curl.exe" || lower.contains("curl.exe") || lower.contains("curl "))
        && (lower.contains("http://") || lower.contains("https://"))
    {
        let chained_exec = lower.contains("&&")
            || lower.contains(" | ")
            || lower.contains("|cmd")
            || lower.contains("|powershell")
            || lower.contains("|iex");
        let drops_exec = [
            ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr", ".msi",
        ]
        .iter()
        .any(|e| lower.contains(e))
            && ["\\temp\\", "\\users\\public\\", "\\appdata\\", "\\downloads\\"]
                .iter()
                .any(|z| lower.contains(z));
        if chained_exec || drops_exec {
            push("BEH.LOLBIN_CURL_STAGE", 70, "curl.exe staging executable/script into drop zone or chaining execution", Some("T1105"));
        }
    }

    // 5. Security / Defender / Firewall / RubberAV tampering & event-log clearing.
    let av_tamper = (lower.contains("set-mppreference") && lower.contains("disablerealtimemonitoring"))
        || (lower.contains("add-mppreference") && lower.contains("exclusionpath"))
        || (lower.contains("set-netfirewallprofile") && lower.contains("false"))
        || lower.contains("clear-eventlog")
        || (lower.contains("amsiutils") && lower.contains("failed") && lower.contains("amsiinit"))
        || ((lower.contains("sc ") || lower.contains("sc.exe"))
            && (lower.contains(" stop ") || lower.contains(" delete ") || lower.contains(" disabled"))
            && lower.contains("rubberav"))
        || (lower.contains("taskkill") && lower.contains("rubber.exe"))
        || (lower.contains("wevtutil") && (lower.contains(" cl ") || lower.contains(" clear-log ")));
    if av_tamper {
        push("BEH.AV_TAMPER_CMD", 75, "Command attempts to disable AV protection, clear event logs, or bypass AMSI", Some("T1562.001"));
    }

    // 5b. Windows Firewall disabling or allow-rule for drop-zone/shell binary (`netsh advfirewall`).
    if (exe_lower == "netsh.exe" || lower.contains("netsh")) && lower.contains("advfirewall") {
        let disables_fw = lower.contains("state off");
        let risky_allow = lower.contains("add rule")
            && lower.contains("action=allow")
            && [
                "\\users\\public\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\",
                "powershell", "cmd.exe", "nc.exe", "ncat",
            ]
            .iter()
            .any(|k| lower.contains(k));
        if disables_fw || risky_allow {
            push("BEH.FIREWALL_TAMPER", 70, "netsh advfirewall disables firewall or allows drop-zone/shell executable", Some("T1562.004"));
        }
    }

    // 6. High-risk scheduled task, remote MSI, proxy LOLBins, reg/sc persistence CLI.
    if (exe_lower == "schtasks.exe" || lower.contains("schtasks"))
        && (lower.contains("/create") || lower.contains("-create"))
        && [
            "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
            "certutil", "\\temp\\", "\\users\\public\\", "\\appdata\\",
        ]
        .iter()
        .any(|k| lower.contains(k))
    {
        push("BEH.SCHTASKS_PERSIST", 70, "schtasks /create registers task invoking script host or drop-zone payload", Some("T1053.005"));
    }
    if (exe_lower == "msiexec.exe" || lower.contains("msiexec"))
        && (lower.contains("/i") || lower.contains("/q"))
        && (lower.contains("http://") || lower.contains("https://"))
    {
        push("BEH.LOLBIN_MSIEXEC_REMOTE", 70, "msiexec executing remote HTTP/HTTPS MSI package", Some("T1218.007"));
    }
    if (exe_lower == "forfiles.exe" || lower.contains("forfiles"))
        && lower.contains("/c")
        && ["powershell", "cmd", "mshta", "wscript", "rundll32"].iter().any(|k| lower.contains(k))
    {
        push("BEH.LOLBIN_FORFILES", 65, "forfiles /c indirect command execution proxy", Some("T1202"));
    }
    if (exe_lower == "reg.exe" || lower.contains("reg ") || lower.contains("reg.exe"))
        && lower.contains(" add ")
        && [
            "\\currentversion\\run",
            "image file execution options",
            "userinitmprlogonscript",
            "\\currentversion\\winlogon",
            "appinit_dlls",
        ]
        .iter()
        .any(|k| lower.contains(k))
    {
        push("BEH.REG_PERSIST_CLI", 70, "reg.exe add writes high-risk registry persistence key", Some("T1547.001"));
    }
    if (exe_lower == "sc.exe" || lower.contains("sc ") || lower.contains("sc.exe"))
        && (lower.contains(" create ") || lower.contains(" config "))
        && lower.contains("binpath")
        && [
            "cmd", "powershell", "pwsh", "mshta", "wscript", "rundll32", "regsvr32",
            "\\temp\\", "\\users\\public\\", "\\downloads\\", "\\appdata\\",
        ]
        .iter()
        .any(|k| lower.contains(k))
    {
        push("BEH.SC_CREATE_PERSIST", 75, "sc.exe registers/modifies service with script host or drop-zone binPath", Some("T1543.003"));
    }

    if (exe_lower == "pcalua.exe" || lower.contains("pcalua"))
        && lower.contains(" -a")
        && ["cmd", "powershell", "mshta", "wscript", "\\temp\\", "\\users\\public\\"]
            .iter()
            .any(|k| lower.contains(k))
    {
        push("BEH.LOLBIN_PROXY_EXEC", 65, "pcalua.exe Program Compatibility Assistant indirect command proxy", Some("T1202"));
    }
    if (exe_lower == "certreq.exe" || lower.contains("certreq"))
        && lower.contains("-post")
        && (lower.contains("http://") || lower.contains("https://"))
    {
        push("BEH.LOLBIN_PROXY_EXEC", 65, "certreq -Post HTTP exfiltration/staging LOLBin", Some("T1105"));
    }
    if (exe_lower == "cscript.exe" || exe_lower == "wscript.exe" || lower.contains("cscript") || lower.contains("wscript"))
        && (lower.contains("//e:") || lower.contains(" /e:"))
    {
        push("BEH.LOLBIN_WSCRIPT_ENGINE_FORCE", 70, "wscript/cscript //E: forces script-engine execution on arbitrary extension", Some("T1059.007"));
    }
    if (exe_lower == "conhost.exe" || lower.contains("conhost"))
        && lower.contains("--headless")
        && ["cmd", "powershell", "pwsh", "mshta", "wscript", "rundll32", "regsvr32", "certutil"]
            .iter()
            .any(|k| lower.contains(k))
    {
        push("BEH.LOLBIN_CONHOST_HEADLESS", 70, "conhost --headless conceals shell/LOLBin console execution", Some("T1202"));
    }
    if lower.contains("frombase64string(") && (lower.contains("iex") || lower.contains("invoke-expression")) {
        push("BEH.PS_B64_INMEMORY_EXEC", 55, "Inline FromBase64String decoded directly into PowerShell execution", Some("T1027"));
    }
    if (lower.contains("add-type") || lower.contains("dllimport"))
        && ["virtualalloc", "virtualprotect", "writeprocessmemory", "createthread", "createremotethread"]
            .iter()
            .filter(|k| lower.contains(**k))
            .count()
            >= 2
    {
        push("BEH.FILELESS_PINVOKE_INJECTOR", 75, "PowerShell command invokes fileless P/Invoke Win32 memory-injection APIs", Some("T1055"));
    }

    // 7. Stacked PowerShell stealth / bypass flags (unified token-based prefix parser).
    let (stealth_flags, _) = crate::script::count_ps_stealth_flags(lower);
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
    use std::mem::{size_of, zeroed};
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
        let name = wide_cstr_to_string(&entry.szExeFile);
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
pub(crate) fn query_process_details(pid: u32) -> (Option<PathBuf>, Option<String>) {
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
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
    read_registry_run_values(HKEY_CURRENT_USER, subkey)
}

#[cfg(windows)]
fn read_registry_run_values(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
) -> HashMap<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let mut out = HashMap::new();
    let wide_sub = to_wide_str(subkey);

    let mut hkey: HKEY = null_mut();
    let st = unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) };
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
                .as_chunks::<2>().0.iter()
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

/// Enumerates loaded interactive user SID hives under `HKEY_USERS` (`S-1-5-21-*`, non-`_Classes`)
/// so the `LOCAL SYSTEM` Windows Service monitors every logged-in user's `HKCU\...\Run` keys.
#[cfg(windows)]
fn loaded_user_sid_hives() -> Vec<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegEnumKeyExW, HKEY_USERS};

    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut buf = [0u16; 256];
    loop {
        let mut len = buf.len() as u32;
        let st = unsafe {
            RegEnumKeyExW(HKEY_USERS, idx, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
        };
        if st == ERROR_NO_MORE_ITEMS {
            break;
        }
        if st == ERROR_SUCCESS {
            let name = OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned();
            if name.starts_with("S-1-5-21-") && !name.ends_with("_Classes") {
                out.push(name);
            }
        }
        idx += 1;
    }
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
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> BehaviorStats {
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
        let _ = self.shutdown_inner();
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
                let _ = crate::hardening::harden_current_thread_dacl();
                run_process_monitor(stop_proc, poll, auto_term, audit_existing, cb_proc, ready_tx)
            })
            .map_err(|e| format!("Failed to spawn process monitor: {e}"))?;
        let _ = ready_rx.recv();

        // Spawn zero-polling registry persistence watchers across HKCU, HKLM, all loaded
        // interactive HKEY_USERS\<SID> hives (Run/RunOnce + Environment\UserInitMprLogonScript),
        // and HKLM IFEO Debugger subkeys.
        let mut reg_threads = Vec::new();
        #[cfg(windows)]
        if cfg.watch_registry {
            use windows_sys::Win32::System::Registry::{
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
            };
            let mut targets: Vec<(usize, String, String, Option<&'static str>)> = Vec::new();
            for &subkey in HKCU_RUN_KEYS {
                targets.push((HKEY_CURRENT_USER as usize, format!("HKCU\\{subkey}"), subkey.to_string(), None));
                targets.push((HKEY_LOCAL_MACHINE as usize, format!("HKLM\\{subkey}"), subkey.to_string(), None));
            }
            targets.push((
                HKEY_CURRENT_USER as usize,
                "HKCU\\Environment".to_string(),
                "Environment".to_string(),
                Some("UserInitMprLogonScript"),
            ));
            let initial_sids = loaded_user_sid_hives();
            for sid in &initial_sids {
                for &subkey in HKCU_RUN_KEYS {
                    let full_sub = format!("{sid}\\{subkey}");
                    targets.push((HKEY_USERS as usize, format!("HKU\\{full_sub}"), full_sub, None));
                }
                let env_sub = format!("{sid}\\Environment");
                targets.push((
                    HKEY_USERS as usize,
                    format!("HKU\\{env_sub}"),
                    env_sub,
                    Some("UserInitMprLogonScript"),
                ));
            }
            for (root_raw, label, sub, val_filter) in targets {
                let stop_r = Arc::clone(&stop_flag);
                let cb_r = Arc::clone(&on_alert);
                let handle = thread::Builder::new()
                    .name("rubber-reg-watch".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_registry_run_key(root_raw, &label, &sub, val_filter, false, stop_event, stop_r, cb_r)
                    })
                    .map_err(|e| format!("Failed to spawn registry monitor: {e}"))?;
                reg_threads.push(handle);
            }

            // Watch HKCU + all loaded HKU\<SID>_Classes for COM InprocServer32/LocalServer32 hijacking.
            for (root_raw, label, sub) in initial_sids
                .iter()
                .map(|sid| (HKEY_USERS as usize, format!("HKU\\{sid}_Classes"), format!("{sid}_Classes")))
                .chain(std::iter::once((
                    HKEY_CURRENT_USER as usize,
                    "HKCU\\Software\\Classes".to_string(),
                    r"Software\Classes".to_string(),
                )))
            {
                let stop_c = Arc::clone(&stop_flag);
                let cb_c = Arc::clone(&on_alert);
                if let Ok(handle) = thread::Builder::new()
                    .name("rubber-com-watch".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_com_clsid_hijack(root_raw, &label, &sub, stop_event, stop_c, cb_c)
                    })
                {
                    reg_threads.push(handle);
                }
            }

            // Watch HKEY_USERS root for newly loaded user hives (late logins / RDP / Fast User Switch)
            // and dynamically attach Run, RunOnce, Environment, and Classes\CLSID watchers.
            {
                let stop_h = Arc::clone(&stop_flag);
                let cb_h = Arc::clone(&on_alert);
                let seen_sids: HashSet<String> = initial_sids.into_iter().collect();
                if let Ok(handle) = thread::Builder::new()
                    .name("rubber-hku-hotplug".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_hkey_users_hotplug(seen_sids, stop_event, stop_h, cb_h)
                    })
                {
                    reg_threads.push(handle);
                }
            }

            // Watch HKLM Image File Execution Options recursively for Debugger/MonitorProcess hijacks.
            {
                let stop_i = Arc::clone(&stop_flag);
                let cb_i = Arc::clone(&on_alert);
                if let Ok(handle) = thread::Builder::new()
                    .name("rubber-ifeo-watch".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_ifeo_debugger_key(stop_event, stop_i, cb_i)
                    })
                {
                    reg_threads.push(handle);
                }
            }

            // Watch `C:\Windows\System32\Tasks` directly via zero-polling `ReadDirectoryChangesW`
            // so scheduled task XML persistence is caught even when TaskScheduler/Operational is disabled.
            let tasks_dir = crate::etw::default_tasks_dir();
            if tasks_dir.is_dir() {
                let stop_t = Arc::clone(&stop_flag);
                let cb_t = Arc::clone(&on_alert);
                if let Ok(handle) = thread::Builder::new()
                    .name("rubber-tasks-watch".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_scheduled_tasks_dir(&tasks_dir, stop_event, stop_t, cb_t)
                    })
                {
                    reg_threads.push(handle);
                }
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
                    if auto_terminate && alert.severity == Severity::Malicious
                        && terminate_process(p.pid, &p.exe_name).is_ok() {
                            alert.terminated = true;
                            stats.processes_terminated += 1;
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
                        && group_score > alert.score {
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
                    if auto_terminate && alert.severity == Severity::Malicious
                        && terminate_process(p.pid, &p.exe_name).is_ok() {
                            alert.terminated = true;
                            stats.processes_terminated += 1;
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
#[allow(clippy::too_many_arguments)]
fn watch_registry_run_key<F>(
    root_raw: usize,
    key_display: &str,
    subkey: &str,
    value_filter: Option<&str>,
    audit_existing_malicious: bool,
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, KEY_NOTIFY, KEY_READ,
        REG_NOTIFY_CHANGE_LAST_SET,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let root = root_raw as HKEY;
    let wide_sub = to_wide_str(subkey);
    let mut hkey: HKEY = null_mut();
    let mut created_later = false;
    let st = unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ | KEY_NOTIFY, &mut hkey) };
    if st != ERROR_SUCCESS || hkey.is_null() {
        // Fresh profiles (e.g. newly loaded user hives) often lack `Run` until first written:
        // wait on the parent key for subkey creation so we catch the initial persistence write.
        let Some((parent_sub, _)) = subkey.rsplit_once('\\') else { return 0 };
        let wide_par = to_wide_str(parent_sub);
        let mut phkey: HKEY = null_mut();
        if unsafe { RegOpenKeyExW(root, wide_par.as_ptr(), 0, KEY_READ | KEY_NOTIFY, &mut phkey) }
            != ERROR_SUCCESS
            || phkey.is_null()
        {
            return 0;
        }
        let par_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if par_ev.is_null() {
            unsafe { RegCloseKey(phkey) };
            return 0;
        }
        use windows_sys::Win32::System::Registry::REG_NOTIFY_CHANGE_NAME;
        while !stop_flag.load(Ordering::Relaxed) {
            if unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ | KEY_NOTIFY, &mut hkey) }
                == ERROR_SUCCESS
                && !hkey.is_null()
            {
                created_later = true;
                break;
            }
            unsafe { ResetEvent(par_ev) };
            if unsafe { RegNotifyChangeKeyValue(phkey, 0, REG_NOTIFY_CHANGE_NAME, par_ev, 1) }
                != ERROR_SUCCESS
            {
                break;
            }
            let handles: [HANDLE; 2] = [par_ev, stop_event as HANDLE];
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait != WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
                break;
            }
        }
        unsafe {
            CloseHandle(par_ev);
            RegCloseKey(phkey);
        }
        if hkey.is_null() {
            return 0;
        }
    }

    let reg_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if reg_event.is_null() {
        unsafe { RegCloseKey(hkey) };
        return 0;
    }

    let mut baseline = if created_later {
        HashMap::new()
    } else {
        read_registry_run_values(root, subkey)
    };
    let mut changes = 0u64;
    if created_later || audit_existing_malicious {
        let current = read_registry_run_values(root, subkey);
        for (name, val) in &current {
            if value_filter.is_some_and(|req| !name.eq_ignore_ascii_case(req)) {
                continue;
            }
            let alert = evaluate_persistence_entry(&PersistenceEntry {
                key_path: key_display.to_string(),
                value_name: name.clone(),
                value_data: val.clone(),
            });
            if created_later || alert.severity == Severity::Malicious {
                changes += 1;
                on_alert(alert);
            }
        }
        baseline = current;
    }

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

        let current = read_registry_run_values(root, subkey);
        for (name, val) in &current {
            if let Some(req) = value_filter
                && !name.eq_ignore_ascii_case(req)
            {
                continue;
            }
            if baseline.get(name) != Some(val) {
                changes += 1;
                let alert = evaluate_persistence_entry(&PersistenceEntry {
                    key_path: key_display.to_string(),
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

#[cfg(windows)]
fn read_ifeo_debuggers(ifeo_subkey: &str) -> HashMap<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let mut out = HashMap::new();
    let wide_sub = to_wide_str(ifeo_subkey);
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) }
        != ERROR_SUCCESS
        || hkey.is_null()
    {
        return out;
    }
    let mut idx = 0u32;
    let mut buf = [0u16; 256];
    loop {
        let mut len = buf.len() as u32;
        let st = unsafe {
            RegEnumKeyExW(hkey, idx, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
        };
        if st == ERROR_NO_MORE_ITEMS {
            break;
        }
        if st == ERROR_SUCCESS {
            let sub_name = OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned();
            let full_sub = format!("{ifeo_subkey}\\{sub_name}");
            let vals = read_registry_run_values(HKEY_LOCAL_MACHINE, &full_sub);
            for (k, v) in vals {
                if k.eq_ignore_ascii_case("Debugger") || k.eq_ignore_ascii_case("MonitorProcess") {
                    out.insert(format!("{sub_name}\\{k}"), v);
                }
            }
        }
        idx += 1;
    }
    unsafe { RegCloseKey(hkey) };
    out
}

#[cfg(windows)]
fn watch_ifeo_debugger_key<F>(
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
        KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    const IFEO_SUB: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let wide_sub = to_wide_str(IFEO_SUB);
    let mut hkey: HKEY = null_mut();
    if unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_sub.as_ptr(), 0, KEY_READ | KEY_NOTIFY, &mut hkey)
    } != ERROR_SUCCESS
        || hkey.is_null()
    {
        return 0;
    }
    let reg_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if reg_event.is_null() {
        unsafe { RegCloseKey(hkey) };
        return 0;
    }

    let mut baseline = read_ifeo_debuggers(IFEO_SUB);
    let mut changes = 0u64;
    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(reg_event) };
        if unsafe {
            RegNotifyChangeKeyValue(
                hkey,
                1,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                reg_event,
                1,
            )
        } != ERROR_SUCCESS
        {
            break;
        }
        let handles: [HANDLE; 2] = [reg_event, stop_event as HANDLE];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait != WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let current = read_ifeo_debuggers(IFEO_SUB);
        for (name, val) in &current {
            if baseline.get(name) != Some(val) {
                changes += 1;
                let mut alert = evaluate_persistence_entry(&PersistenceEntry {
                    key_path: format!("HKLM\\{IFEO_SUB}"),
                    value_name: name.clone(),
                    value_data: val.clone(),
                });
                alert.findings.push(
                    Finding::new(
                        "BEH.PERSISTENCE_IFEO_DEBUGGER",
                        Category::Behavior,
                        45,
                        format!("IFEO Debugger hijack registered at '{name}'"),
                    )
                    .with_mitre("T1546.012"),
                );
                alert.score = score_findings(&alert.findings);
                alert.severity = Severity::from_score(alert.score);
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

#[cfg(windows)]
fn read_com_clsid_servers(
    root: windows_sys::Win32::System::Registry::HKEY,
    classes_subkey: &str,
) -> HashMap<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, KEY_READ,
    };

    let mut out = HashMap::new();
    let clsid_sub = format!("{classes_subkey}\\CLSID");
    let wide_clsid = to_wide_str(&clsid_sub);
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(root, wide_clsid.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS
        || hkey.is_null()
    {
        return out;
    }
    let mut idx = 0u32;
    let mut buf = [0u16; 256];
    while idx < 512 {
        let mut len = buf.len() as u32;
        let st = unsafe {
            RegEnumKeyExW(hkey, idx, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
        };
        if st == ERROR_NO_MORE_ITEMS {
            break;
        }
        if st == ERROR_SUCCESS {
            let guid = OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned();
            for srv in ["InprocServer32", "LocalServer32"] {
                let srv_sub = format!("{clsid_sub}\\{guid}\\{srv}");
                let vals = read_registry_run_values(root, &srv_sub);
                if let Some(def_val) = vals.get("")
                    && !def_val.trim().is_empty()
                {
                    out.insert(format!("{guid}\\{srv}"), def_val.clone());
                }
            }
        }
        idx += 1;
    }
    unsafe { RegCloseKey(hkey) };
    out
}

#[cfg(windows)]
fn watch_com_clsid_hijack<F>(
    root_raw: usize,
    key_display: &str,
    classes_subkey: &str,
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, KEY_NOTIFY, KEY_READ,
        REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let root = root_raw as HKEY;
    let wide_sub = to_wide_str(classes_subkey);
    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ | KEY_NOTIFY, &mut hkey) }
        != ERROR_SUCCESS
        || hkey.is_null()
    {
        return 0;
    }
    let reg_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if reg_event.is_null() {
        unsafe { RegCloseKey(hkey) };
        return 0;
    }

    let mut baseline = read_com_clsid_servers(root, classes_subkey);
    let mut changes = 0u64;
    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(reg_event) };
        if unsafe {
            RegNotifyChangeKeyValue(
                hkey,
                1,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                reg_event,
                1,
            )
        } != ERROR_SUCCESS
        {
            break;
        }
        let handles: [HANDLE; 2] = [reg_event, stop_event as HANDLE];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait != WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let current = read_com_clsid_servers(root, classes_subkey);
        for (name, val) in &current {
            if baseline.get(name) != Some(val) {
                let low = val.to_ascii_lowercase();
                let risky = [
                    "\\users\\public\\", "\\temp\\", "\\tmp\\", "\\downloads\\",
                    "\\appdata\\roaming\\", "powershell", "cmd.exe", "mshta",
                    "wscript", "cscript", "rundll32", "regsvr32", "scrobj.dll",
                ]
                .iter()
                .any(|k| low.contains(k));
                if risky {
                    changes += 1;
                    let findings = vec![
                        Finding::new(
                            "BEH.PERSISTENCE_COM_HIJACK",
                            Category::Behavior,
                            75,
                            format!("User-hive COM InprocServer32/LocalServer32 hijack '{name}' -> '{val}'"),
                        )
                        .with_mitre("T1546.015"),
                    ];
                    on_alert(BehaviorAlert {
                        timestamp: now_epoch_secs(),
                        source: "registry_persistence",
                        pid: None,
                        subject: format!("{key_display}\\CLSID\\{name}"),
                        detail_line: val.clone(),
                        score: 75,
                        severity: Severity::Malicious,
                        findings,
                        terminated: false,
                    });
                }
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

/// Watches `HKEY_USERS` for newly loaded user hives (`S-1-5-21-*`) after service startup and
/// dynamically attaches Run/RunOnce/Environment/COM-CLSID watchers for late-arriving profiles.
#[cfg(windows)]
fn watch_hkey_users_hotplug<F>(
    mut watched_sids: HashSet<String>,
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync + 'static,
{
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Registry::HKEY_USERS;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let mut children: Vec<JoinHandle<u64>> = Vec::new();
    while !stop_flag.load(Ordering::Relaxed) {
        let wait = unsafe { WaitForSingleObject(stop_event as HANDLE, 500) };
        if wait == WAIT_OBJECT_0 || stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let live = loaded_user_sid_hives();
        let live_set: HashSet<&str> = live.iter().map(String::as_str).collect();
        watched_sids.retain(|s| live_set.contains(s.as_str()));
        for sid in live {
            if !watched_sids.insert(sid.clone()) {
                continue;
            }
            for &subkey in HKCU_RUN_KEYS {
                let full_sub = format!("{sid}\\{subkey}");
                let label = format!("HKU\\{full_sub}");
                let s = Arc::clone(&stop_flag);
                let cb = Arc::clone(&on_alert);
                if let Ok(h) = thread::Builder::new()
                    .name("rubber-reg-dyn".to_string())
                    .spawn(move || {
                        let _ = crate::hardening::harden_current_thread_dacl();
                        watch_registry_run_key(HKEY_USERS as usize, &label, &full_sub, None, true, stop_event, s, cb)
                    })
                {
                    children.push(h);
                }
            }
            let env_sub = format!("{sid}\\Environment");
            let env_lbl = format!("HKU\\{env_sub}");
            let s = Arc::clone(&stop_flag);
            let cb = Arc::clone(&on_alert);
            if let Ok(h) = thread::Builder::new()
                .name("rubber-reg-dyn".to_string())
                .spawn(move || {
                    let _ = crate::hardening::harden_current_thread_dacl();
                    watch_registry_run_key(
                        HKEY_USERS as usize,
                        &env_lbl,
                        &env_sub,
                        Some("UserInitMprLogonScript"),
                        true,
                        stop_event,
                        s,
                        cb,
                    )
                })
            {
                children.push(h);
            }
            let cls_sub = format!("{sid}_Classes");
            let cls_lbl = format!("HKU\\{cls_sub}");
            let sc = Arc::clone(&stop_flag);
            let cbc = Arc::clone(&on_alert);
            if let Ok(h) = thread::Builder::new()
                .name("rubber-com-dyn".to_string())
                .spawn(move || {
                    let _ = crate::hardening::harden_current_thread_dacl();
                    watch_com_clsid_hijack(HKEY_USERS as usize, &cls_lbl, &cls_sub, stop_event, sc, cbc)
                })
            {
                children.push(h);
            }
        }
    }
    children.into_iter().filter_map(|h| h.join().ok()).sum()
}

#[cfg(windows)]
fn watch_scheduled_tasks_dir<F>(
    tasks_dir: &std::path::Path,
    stop_event: usize,
    stop_flag: Arc<AtomicBool>,
    on_alert: Arc<F>,
) -> u64
where
    F: Fn(BehaviorAlert) + Send + Sync,
{
    use std::ffi::OsString;
    use std::mem::zeroed;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_RENAMED_NEW_NAME, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let wide_dir = crate::util::to_wide_path(tasks_dir);
    let dir_handle = unsafe {
        CreateFileW(
            wide_dir.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
        return 0;
    }

    let io_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if io_event.is_null() {
        unsafe { CloseHandle(dir_handle) };
        return 0;
    }

    let mut buf = vec![0u8; 32 * 1024];
    let mut recent: HashMap<String, u64> = HashMap::new();
    let mut changes = 0u64;

    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(io_event) };
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = io_event;
        let mut bytes_ret = 0u32;

        let ok = unsafe {
            ReadDirectoryChangesW(
                dir_handle,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_CREATION,
                &mut bytes_ret,
                &mut ov,
                None,
            )
        };
        if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            break;
        }

        let handles: [HANDLE; 2] = [io_event, stop_event as HANDLE];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 + 1 || stop_flag.load(Ordering::Relaxed) {
            unsafe { CancelIoEx(dir_handle, &ov) };
            break;
        }
        if wait != WAIT_OBJECT_0 {
            unsafe { CancelIoEx(dir_handle, &ov) };
            break;
        }

        let mut transferred = 0u32;
        if unsafe { GetOverlappedResult(dir_handle, &ov, &mut transferred, 0) } == 0
            || transferred == 0
        {
            continue;
        }

        let mut offset = 0usize;
        let limit = (transferred as usize).min(buf.len());
        while offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= limit {
            let fni = unsafe { &*(buf.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION) };
            let name_bytes = fni.FileNameLength as usize;
            let name_start = offset + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
            if name_start + name_bytes <= limit
                && matches!(
                    fni.Action,
                    FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME
                )
            {
                let u16s: Vec<u16> = buf[name_start..name_start + name_bytes]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let rel = OsString::from_wide(&u16s).to_string_lossy().into_owned();
                let key = rel.to_ascii_lowercase();
                let now = now_epoch_secs();
                if recent.len() > 256 {
                    recent.retain(|_, &mut ts| now.saturating_sub(ts) <= 10);
                }
                if recent.get(&key).is_none_or(|&ts| now.saturating_sub(ts) >= 2) {
                    let full = tasks_dir.join(&rel);
                    let raw = std::fs::read(&full)
                        .ok()
                        .filter(|b| !b.is_empty())
                        .or_else(|| {
                            thread::sleep(Duration::from_millis(80));
                            std::fs::read(&full).ok().filter(|b| !b.is_empty())
                        });
                    if let Some(bytes) = raw {
                        let xml = crate::etw::decode_task_xml_bytes(&bytes);
                        let actions = crate::etw::parse_scheduled_task_xml(&xml);
                        if !actions.is_empty() {
                            recent.insert(key, now);
                        }
                        for action in actions {
                            let mut alert = evaluate_persistence_entry(&PersistenceEntry {
                                key_path: format!("ScheduledTask\\{rel}"),
                                value_name: rel.clone(),
                                value_data: action,
                            });
                            if alert.severity == Severity::Malicious {
                                alert.source = "tasks_watch";
                                changes += 1;
                                on_alert(alert);
                            }
                        }
                    }
                }
            }
            if fni.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(fni.NextEntryOffset as usize);
        }
    }

    unsafe {
        CloseHandle(io_event);
        CloseHandle(dir_handle);
    }
    changes
}

#[cfg(test)]
mod persist_cli_tests {
    use super::*;

    #[test]
    fn catches_reg_add_ifeo_and_sc_create_persistence_cli() {
        let reg_p = ProcessInfo {
            pid: 4100,
            parent_pid: 1000,
            exe_name: "reg.exe".into(),
            parent_name: Some("cmd.exe".into()),
            image_path: None,
            command_line: Some(
                r#"reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\app.exe" /v Debugger /d "cmd /c powershell -w hidden" /f"#.into(),
            ),
        };
        let a1 = evaluate_process(&reg_p).expect("reg.exe IFEO add must alert");
        assert!(a1.findings.iter().any(|f| f.rule_id == "BEH.REG_PERSIST_CLI"));

        let sc_p = ProcessInfo {
            pid: 4101,
            parent_pid: 1000,
            exe_name: "sc.exe".into(),
            parent_name: Some("cmd.exe".into()),
            image_path: None,
            command_line: Some(
                r#"sc.exe create EvilSvc binPath= "cmd.exe /c powershell.exe -nop -w hidden -c echo hi""#.into(),
            ),
        };
        let a2 = evaluate_process(&sc_p).expect("sc.exe create script-host binPath must alert");
        assert!(a2.findings.iter().any(|f| f.rule_id == "BEH.SC_CREATE_PERSIST"));

        let sam = ProcessInfo {
            pid: 4102, parent_pid: 1000, exe_name: "reg.exe".into(), parent_name: None, image_path: None,
            command_line: Some(r"reg.exe save HKLM\SAM C:\Windows\Temp\s.hiv /y".into()),
        };
        assert!(evaluate_process(&sam).unwrap().findings.iter().any(|f| f.rule_id == "BEH.CRED_HIVE_DUMP"));

        let fw = ProcessInfo {
            pid: 4103, parent_pid: 1000, exe_name: "netsh.exe".into(), parent_name: None, image_path: None,
            command_line: Some(r#"netsh advfirewall firewall add rule name=X dir=in action=allow program="C:\Users\Public\x.exe""#.into()),
        };
        assert!(evaluate_process(&fw).unwrap().findings.iter().any(|f| f.rule_id == "BEH.FIREWALL_TAMPER"));

        let ps_short = ProcessInfo {
            pid: 4104, parent_pid: 1000, exe_name: "powershell.exe".into(), parent_name: None, image_path: None,
            command_line: Some("powershell.exe -ep b -w 1 -e VwByAGkAdABlAA==".into()),
        };
        assert!(evaluate_process(&ps_short).unwrap().findings.iter().any(|f| f.rule_id == "BEH.PS_STEALTH_FLAGS"));
    }
}
