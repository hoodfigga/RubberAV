//! Pure User-Mode Process Memory & Thread Start-Address Scanner.
//! Inspects non-protected user processes via `VirtualQueryEx`, `ReadProcessMemory`, and
//! `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` to catch:
//! - Unbacked `MEM_PRIVATE` executable memory containing `MZ`+`PE` headers (reflective DLL injection)
//! - Rubber signature matches inside unbacked executable private memory (shellcode/in-memory loaders)
//! - Threads whose start address lies inside unbacked `MEM_PRIVATE` memory (remote thread injection)

use std::collections::HashSet;

use crate::behavior::{is_protected_process, snapshot_processes, ProcessInfo};
use crate::signatures::SignatureDb;
use crate::verdict::{json_escape, Category, Finding, Severity};

/// JIT-heavy browser/runtime hosts skipped during broad system sweeps unless explicitly targeted by PID.
const JIT_PROCESS_ALLOWLIST: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "code.exe",
    "electron.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "devenv.exe",
    "webview2.exe",
    "msedgewebview2.exe",
    "antigravity.exe",
];

#[derive(Debug, Clone)]
pub struct MemoryAlert {
    pub pid: u32,
    pub exe_name: String,
    pub score: u32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
    pub regions_scanned: usize,
}

impl MemoryAlert {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"pid\":{},\"exe\":\"{}\",\"score\":{},\"severity\":\"{}\",\"regions_scanned\":{},\"findings\":[",
            self.pid,
            json_escape(&self.exe_name),
            self.score,
            self.severity.as_str(),
            self.regions_scanned,
        );
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"rule_id\":\"{}\",\"score\":{},\"mitre\":{},\"detail\":\"{}\"}}",
                json_escape(&f.rule_id),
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

#[derive(Debug, Default, Clone)]
pub struct MemoryScanReport {
    pub processes_scanned: usize,
    pub processes_skipped: usize,
    pub regions_inspected: usize,
    pub alerts: Vec<MemoryAlert>,
}

/// Evaluates an extracted private executable memory buffer (shared by live scanner & unit tests).
pub fn evaluate_private_exec_region(
    base_addr: usize,
    protect_label: &str,
    buf: &[u8],
    signatures: &SignatureDb,
    out: &mut Vec<Finding>,
) {
    // 1. Embedded MZ + PE header inside unbacked MEM_PRIVATE executable memory (Reflective DLL / Hollowing).
    if buf.len() >= 0x40 && &buf[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([buf[0x3C], buf[0x3D], buf[0x3E], buf[0x3F]]) as usize;
        if pe_off + 4 <= buf.len() && &buf[pe_off..pe_off + 4] == b"PE\0\0" {
            out.push(
                Finding::new(
                    "MEM.UNBACKED_PE_INJECTION",
                    Category::MemoryHeuristic,
                    85,
                    format!(
                        "Unbacked MEM_PRIVATE executable region at 0x{base_addr:x} ({protect_label}) contains live PE image"
                    ),
                )
                .with_mitre("T1055.001"),
            );
        }
    }

    // 2. Signature match inside unbacked executable memory.
    let before = out.len();
    signatures.scan_bytes(buf, out);
    for f in &mut out[before..] {
        f.category = Category::MemoryHeuristic;
        f.detail = format!(
            "In-memory unbacked {protect_label} region 0x{base_addr:x}: {}",
            f.detail
        );
        if f.mitre.is_none() {
            f.mitre = Some("T1620".to_string());
        }
    }
}

/// Scans either a single target PID (if `target_pid` is `Some`) or all accessible non-JIT user processes.
pub fn scan_process_memory(
    target_pid: Option<u32>,
    include_jit: bool,
    signatures: &SignatureDb,
) -> Result<MemoryScanReport, String> {
    let procs = snapshot_processes()?;
    let mut report = MemoryScanReport::default();

    let targets: Vec<ProcessInfo> = match target_pid {
        Some(pid) => procs.into_iter().filter(|p| p.pid == pid).collect(),
        None => procs,
    };

    if target_pid.is_some() && targets.is_empty() {
        return Err(format!("Process PID {} not found", target_pid.unwrap()));
    }

    for p in targets {
        let lower = p.exe_name.to_ascii_lowercase();
        if target_pid.is_none()
            && (is_protected_process(p.pid, &p.exe_name)
                || (!include_jit && JIT_PROCESS_ALLOWLIST.contains(&lower.as_str())))
        {
            report.processes_skipped += 1;
            continue;
        }
        match scan_single_process(p.pid, &p.exe_name, signatures) {
            Some((regions, findings)) => {
                report.processes_scanned += 1;
                report.regions_inspected += regions;
                if !findings.is_empty() {
                    let score: u32 = findings
                        .iter()
                        .fold(0u32, |acc, f| acc.saturating_add(f.score))
                        .min(100);
                    report.alerts.push(MemoryAlert {
                        pid: p.pid,
                        exe_name: p.exe_name,
                        score,
                        severity: Severity::from_score(score),
                        findings,
                        regions_scanned: regions,
                    });
                }
            }
            None => {
                report.processes_skipped += 1;
            }
        }
    }

    Ok(report)
}

#[cfg(windows)]
fn scan_single_process(
    pid: u32,
    exe_name: &str,
    signatures: &SignatureDb,
) -> Option<(usize, Vec<Finding>)> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return None;
    }

    // Collect thread start addresses for this PID to correlate against unbacked private exec pages.
    let thread_starts = collect_thread_start_addresses(pid);

    let mut addr: usize = 0;
    let mut regions_inspected = 0usize;
    let mut findings = Vec::new();
    let mut unbacked_thread_flagged = false;
    const MAX_REGION_READ: usize = 512 * 1024; // Cap per-region read at 512 KiB for speed.
    const MAX_REGIONS_PER_PROC: usize = 512;

    let mut buf = vec![0u8; MAX_REGION_READ];

    while regions_inspected < MAX_REGIONS_PER_PROC {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let ret = unsafe {
            VirtualQueryEx(
                handle,
                addr as *const c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 || mbi.RegionSize == 0 {
            break;
        }
        let region_base = mbi.BaseAddress as usize;
        let region_end = region_base.saturating_add(mbi.RegionSize);
        if region_end <= addr {
            break;
        }
        addr = region_end;

        let prot = mbi.Protect;
        let is_exec = (prot
            & (PAGE_EXECUTE
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY))
            != 0;
        let is_guard = (prot & PAGE_GUARD) != 0;

        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && is_exec && !is_guard {
            regions_inspected += 1;
            let protect_label = if (prot & PAGE_EXECUTE_READWRITE) != 0 {
                "RWX"
            } else {
                "RX"
            };

            // Check if any thread's Win32 start address lands directly in this unbacked private region.
            if !unbacked_thread_flagged {
                if let Some(&start_addr) = thread_starts
                    .iter()
                    .find(|&&a| a >= region_base && a < region_end)
                {
                    unbacked_thread_flagged = true;
                    findings.push(
                        Finding::new(
                            "MEM.UNBACKED_THREAD_START",
                            Category::MemoryHeuristic,
                            65,
                            format!(
                                "Thread in '{exe_name}' (pid={pid}) starts in unbacked MEM_PRIVATE {protect_label} memory at 0x{start_addr:x}"
                            ),
                        )
                        .with_mitre("T1055.003"),
                    );
                }
            }

            let to_read = mbi.RegionSize.min(MAX_REGION_READ);
            let mut bytes_read = 0usize;
            let ok = unsafe {
                ReadProcessMemory(
                    handle,
                    mbi.BaseAddress,
                    buf.as_mut_ptr() as *mut c_void,
                    to_read,
                    &mut bytes_read,
                )
            };
            if ok != 0 && bytes_read >= 32 {
                evaluate_private_exec_region(
                    region_base,
                    protect_label,
                    &buf[..bytes_read],
                    signatures,
                    &mut findings,
                );
            }
        }
    }

    unsafe { CloseHandle(handle) };
    Some((regions_inspected, findings))
}

#[cfg(windows)]
fn collect_thread_start_addresses(target_pid: u32) -> HashSet<usize> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_QUERY_INFORMATION};

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationThread(
            thread_handle: HANDLE,
            thread_information_class: u32,
            thread_information: *mut c_void,
            thread_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
    let mut out = HashSet::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }

    let mut entry: THREADENTRY32 = unsafe { zeroed() };
    entry.dwSize = size_of::<THREADENTRY32>() as u32;
    let mut ok = unsafe { Thread32First(snap, &mut entry) };
    while ok != 0 {
        if entry.th32OwnerProcessID == target_pid {
            let th = unsafe { OpenThread(THREAD_QUERY_INFORMATION, 0, entry.th32ThreadID) };
            if !th.is_null() {
                let mut start_addr: usize = 0;
                let mut ret_len: u32 = 0;
                let st = unsafe {
                    NtQueryInformationThread(
                        th,
                        THREAD_QUERY_SET_WIN32_START_ADDRESS,
                        (&mut start_addr as *mut usize) as *mut c_void,
                        size_of::<usize>() as u32,
                        &mut ret_len,
                    )
                };
                if st == 0 && start_addr != 0 {
                    out.insert(start_addr);
                }
                unsafe { CloseHandle(th) };
            }
        }
        ok = unsafe { Thread32Next(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    out
}

#[cfg(not(windows))]
fn scan_single_process(
    _pid: u32,
    _exe_name: &str,
    _signatures: &SignatureDb,
) -> Option<(usize, Vec<Finding>)> {
    None
}
