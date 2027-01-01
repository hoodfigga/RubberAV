//! Pure User-Mode Process Memory, Patched-DLL, Hollowing & Thread Start-Address Scanner.
//! Inspects non-protected user processes via `VirtualQueryEx`, `ReadProcessMemory`,
//! `K32QueryWorkingSetEx`, and `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` to catch:
//! - Unbacked `MEM_PRIVATE` executable memory containing `MZ`+`PE` headers (reflective DLL injection)
//! - Rubber signature matches inside unbacked executable private memory (shellcode/in-memory loaders)
//! - Threads whose start address lies inside unbacked `MEM_PRIVATE` memory (remote thread injection)
//! - Copy-on-write patched pages (`Valid && !Shared`) in OS security DLL `.text` sections (`ntdll`, `amsi`, `advapi32`, `kernelbase`)
//! - Process hollowing (`MEM_IMAGE` replaced by `MEM_PRIVATE`), herpaderping (`.text` vs disk mismatch), and ghosting (deleted backing file)

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::behavior::{is_protected_process, snapshot_processes, ProcessInfo};
use crate::signatures::SignatureDb;
use crate::util::{findings_to_json, score_findings, wide_cstr_to_string};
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
        format!(
            "{{\"pid\":{},\"exe\":\"{}\",\"score\":{},\"severity\":\"{}\",\"regions_scanned\":{},\"findings\":{}}}",
            self.pid,
            json_escape(&self.exe_name),
            self.score,
            self.severity.as_str(),
            self.regions_scanned,
            findings_to_json(&self.findings, false),
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct MemoryScanReport {
    pub processes_scanned: usize,
    pub processes_skipped: usize,
    pub regions_inspected: usize,
    pub alerts: Vec<MemoryAlert>,
}

/// Counts pages marked resident (`Valid`, bit 0) but no longer shared (`Shared == 0`, bit 15)
/// in `PSAPI_WORKING_SET_EX_BLOCK` flags—indicating copy-on-write modification of a code page.
pub fn count_unshared_valid_pages(flags: &[usize]) -> usize {
    flags
        .iter()
        .filter(|&&f| (f & 0x1) != 0 && ((f >> 15) & 0x1) == 0)
        .count()
}

/// Evaluates an extracted private executable memory buffer (shared by live scanner & unit tests).
pub fn evaluate_private_exec_region(
    base_addr: usize,
    protect_label: &str,
    buf: &[u8],
    signatures: &SignatureDb,
    out: &mut Vec<Finding>,
) {
    // 1. Embedded MZ + PE header (or MZ-stomped / e_lfanew-stomped PE header like Cobalt Strike
    //    `pe_stomping`) inside unbacked executable memory.
    let mut pe_found = false;
    if buf.len() >= 0x40 && &buf[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([buf[0x3C], buf[0x3D], buf[0x3E], buf[0x3F]]) as usize;
        if pe_off.checked_add(4).is_some_and(|end| end <= buf.len())
            && &buf[pe_off..pe_off + 4] == b"PE\0\0"
        {
            pe_found = true;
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
    if !pe_found && has_stomped_pe_header(buf) {
        out.push(
            Finding::new(
                "MEM.STOMPED_PE_INJECTION",
                Category::MemoryHeuristic,
                85,
                format!(
                    "Unbacked executable region at 0x{base_addr:x} ({protect_label}) contains MZ-stomped PE/COFF image header"
                ),
            )
            .with_mitre("T1055.001"),
        );
    }

    // 1b. Position-independent shellcode API-resolution / direct-syscall primitives in unbacked exec memory.
    if let Some(kind) = detect_shellcode_primitive(buf) {
        out.push(
            Finding::new(
                "MEM.UNBACKED_SHELLCODE_STUB",
                Category::MemoryHeuristic,
                80,
                format!(
                    "Unbacked executable region at 0x{base_addr:x} ({protect_label}) contains position-independent shellcode primitive ({kind})"
                ),
            )
            .with_mitre("T1055"),
        );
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

    if let Some(pid) = target_pid
        && targets.is_empty() {
            return Err(format!("Process PID {pid} not found"));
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
        match scan_single_process(p.pid, &p.exe_name, p.image_path.as_deref(), signatures) {
            Some((regions, findings)) => {
                report.processes_scanned += 1;
                report.regions_inspected += regions;
                if !findings.is_empty() {
                    let score = score_findings(&findings);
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
    image_path: Option<&Path>,
    signatures: &SignatureDb,
) -> Option<(usize, Vec<Finding>)> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE,
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_GUARD,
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
    let mut queries = 0usize;
    let mut findings = Vec::new();
    let mut unbacked_thread_flagged = false;

    // 1. Inspect OS security DLLs for copy-on-write .text patches (AMSI/ETW bypasses, unhooking)
    //    and inspect the main executable image for hollowing/herpaderping/ghosting (never trusting PEB).
    inspect_modules_for_patching_and_hollowing(
        handle,
        pid,
        exe_name,
        image_path,
        &mut findings,
    );
    const MAX_REGION_READ: usize = 512 * 1024; // Cap per-region read at 512 KiB for speed.
    const MAX_REGIONS_PER_PROC: usize = 512;
    const MAX_QUERIES_PER_PROC: usize = 16_384;

    let mut buf = vec![0u8; MAX_REGION_READ];

    while regions_inspected < MAX_REGIONS_PER_PROC && queries < MAX_QUERIES_PER_PROC {
        queries += 1;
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
        let is_rwx = (prot & PAGE_EXECUTE_READWRITE) != 0;
        let is_guard = (prot & PAGE_GUARD) != 0;

        // Inspect unbacked MEM_PRIVATE exec regions AND RWX MEM_MAPPED sections (NtMapViewOfSection injection).
        let is_suspect_region = mbi.State == MEM_COMMIT
            && !is_guard
            && ((mbi.Type == MEM_PRIVATE && is_exec) || (mbi.Type == MEM_MAPPED && is_rwx));

        if is_suspect_region {
            regions_inspected += 1;
            let protect_label = if mbi.Type == MEM_MAPPED {
                "MAPPED-RWX"
            } else if is_rwx {
                "RWX"
            } else {
                "RX"
            };

            // Check if any thread's Win32 start address lands directly in this unbacked private region.
            if !unbacked_thread_flagged
                && let Some(&start_addr) = thread_starts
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

/// Checks critical OS DLL `.text` sections for copy-on-write modifications via `K32QueryWorkingSetEx`
/// and checks the main image base for hollowing (`MEM_IMAGE`), herpaderping (`.text` vs disk), and ghosting.
#[cfg(windows)]
fn inspect_modules_for_patching_and_hollowing(
    proc_handle: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
    exe_name: &str,
    disk_image_path: Option<&Path>,
    out: &mut Vec<Finding>,
) {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
        TH32CS_SNAPMODULE,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_IMAGE,
    };
    use windows_sys::Win32::System::ProcessStatus::K32QueryWorkingSetEx;

    #[repr(C)]
    struct WorkingSetExInfo {
        virtual_address: *mut c_void,
        flags: usize,
    }

    // Security-critical OS DLLs commonly targeted by AMSI/ETW patching and unhooking.
    const WATCHED_OS_DLLS: &[(&str, u32)] = &[
        ("amsi.dll", 75),
        ("ntdll.dll", 70),
        ("advapi32.dll", 55),
        ("kernelbase.dll", 55),
    ];

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return;
    }

    let exe_lower = exe_name.to_ascii_lowercase();
    let mut main_mod_base: Option<usize> = None;

    let mut me: MODULEENTRY32W = unsafe { zeroed() };
    me.dwSize = size_of::<MODULEENTRY32W>() as u32;
    let mut ok = unsafe { Module32FirstW(snap, &mut me) };
    while ok != 0 {
        let mod_name = wide_cstr_to_string(&me.szModule).to_ascii_lowercase();
        let mod_path = wide_cstr_to_string(&me.szExePath).to_ascii_lowercase();

        let base = me.modBaseAddr as usize;
        if main_mod_base.is_none() && mod_name == exe_lower {
            main_mod_base = Some(base);
        }

        // Check watched System32 AND SysWOW64 (32-bit WOW64) DLLs for copy-on-write .text patches.
        if (mod_path.contains("\\system32\\") || mod_path.contains("\\syswow64\\"))
            && let Some(&(_, score)) = WATCHED_OS_DLLS.iter().find(|&&(d, _)| d == mod_name)
                && let Some((text_rva, text_vsz)) = read_remote_text_section(proc_handle, base) {
                    let page_count = ((text_vsz as usize).saturating_add(4095) / 4096).min(512);
                    if page_count > 0
                        && let Some(text_va) = base.checked_add(text_rva as usize) {
                            let mut infos: Vec<WorkingSetExInfo> = (0..page_count)
                                .filter_map(|p| {
                                    text_va.checked_add(p.checked_mul(4096)?).map(|va| {
                                        WorkingSetExInfo {
                                            virtual_address: va as *mut c_void,
                                            flags: 0,
                                        }
                                    })
                                })
                                .collect();
                            let cb = (infos.len() * size_of::<WorkingSetExInfo>()) as u32;
                            let q_ok = unsafe {
                                K32QueryWorkingSetEx(
                                    proc_handle,
                                    infos.as_mut_ptr() as *mut c_void,
                                    cb,
                                )
                            };
                            if q_ok != 0 {
                                let flags: Vec<usize> = infos.iter().map(|i| i.flags).collect();
                                let cow_pages = count_unshared_valid_pages(&flags);
                                if cow_pages > 0 {
                                    out.push(
                                        Finding::new(
                                            "MEM.PATCHED_SYSTEM_DLL",
                                            Category::MemoryHeuristic,
                                            score,
                                            format!(
                                                "OS DLL '{mod_name}' in '{exe_name}' (pid={pid}) has {cow_pages} non-shared (copy-on-write) .text page(s), indicating in-memory patching (AMSI/ETW bypass or unhooking)"
                                            ),
                                        )
                                        .with_mitre("T1562.001"),
                                    );
                                }
                            }
                        }
                }

        ok = unsafe { Module32NextW(snap, &mut me) };
    }
    unsafe { CloseHandle(snap) };

    // 2. Corrected Process Hollowing / Herpaderping / Ghosting checks (using kernel QueryFullProcessImageNameW, never PEB).
    if let Some(base) = main_mod_base {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let vq = unsafe {
            VirtualQueryEx(
                proc_handle,
                base as *const c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if vq != 0 && mbi.Type != MEM_IMAGE {
            out.push(
                Finding::new(
                    "MEM.PROCESS_HOLLOWING",
                    Category::MemoryHeuristic,
                    85,
                    format!(
                        "Main module base 0x{base:x} of '{exe_name}' (pid={pid}) is not MEM_IMAGE (type=0x{:x}), indicating process hollowing",
                        mbi.Type
                    ),
                )
                .with_mitre("T1055.012"),
            );
            return;
        }

        if let Some(disk_path) = disk_image_path {
            match File::open(disk_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    out.push(
                        Finding::new(
                            "MEM.PROCESS_GHOSTING",
                            Category::MemoryHeuristic,
                            75,
                            format!(
                                "Backing image '{}' for '{exe_name}' (pid={pid}) is missing on disk (process ghosting / delete-pending execution)",
                                disk_path.display()
                            ),
                        )
                        .with_mitre("T1055.012"),
                    );
                }
                Ok(mut f) => {
                    let mut hdr = vec![0u8; 4096];
                    if let Ok(n) = f.read(&mut hdr)
                        && let Some((text_rva, raw_ptr, vsz, rsz)) = parse_pe_text_offsets(&hdr[..n])
                        {
                            let cmp_len = (vsz.min(rsz) as usize).min(4096);
                            if cmp_len >= 256 {
                                use std::io::{Seek, SeekFrom};
                                let mut disk_code = vec![0u8; cmp_len];
                                let mut mem_code = vec![0u8; cmp_len];
                                let mut read_mem = 0usize;
                                let Some(remote_text) = base.checked_add(text_rva as usize) else {
                                    return;
                                };
                                if f.seek(SeekFrom::Start(raw_ptr as u64)).is_ok()
                                    && f.read_exact(&mut disk_code).is_ok()
                                    && unsafe {
                                        ReadProcessMemory(
                                            proc_handle,
                                            remote_text as *const c_void,
                                            mem_code.as_mut_ptr() as *mut c_void,
                                            cmp_len,
                                            &mut read_mem,
                                        )
                                    } != 0
                                    && read_mem == cmp_len
                                {
                                    let diffs = disk_code
                                        .iter()
                                        .zip(mem_code.iter())
                                        .filter(|(a, b)| a != b)
                                        .count();
                                    // >25% divergence in .text code section indicates replacement/herpaderping, not normal relocations.
                                    if diffs * 4 > cmp_len {
                                        out.push(
                                            Finding::new(
                                                "MEM.TEXT_MISMATCH_HERPADERPING",
                                                Category::MemoryHeuristic,
                                                80,
                                                format!(
                                                    "In-memory .text of '{exe_name}' (pid={pid}) diverges {}/{} bytes from '{}'",
                                                    diffs,
                                                    cmp_len,
                                                    disk_path.display()
                                                ),
                                            )
                                            .with_mitre("T1055.012"),
                                        );
                                    }
                                }
                            }
                        }
                }
                Err(_) => {}
            }
        }
    }
}

#[cfg(windows)]
fn read_remote_text_section(
    proc_handle: windows_sys::Win32::Foundation::HANDLE,
    base: usize,
) -> Option<(u32, u32)> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

    let mut hdr = [0u8; 4096];
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            proc_handle,
            base as *const c_void,
            hdr.as_mut_ptr() as *mut c_void,
            hdr.len(),
            &mut got,
        )
    };
    if ok == 0 || got < 0x100 {
        return None;
    }
    let (rva, _raw_ptr, vsz, _rsz) = parse_pe_text_offsets(&hdr[..got])?;
    Some((rva, vsz))
}

fn parse_pe_text_offsets(hdr: &[u8]) -> Option<(u32, u32, u32, u32)> {
    if hdr.len() < 0x40 || &hdr[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(hdr[0x3C..0x40].try_into().ok()?) as usize;
    let opt_off = pe_off.checked_add(24)?;
    if opt_off > hdr.len() || &hdr[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(hdr[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(hdr[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let sec_off = opt_off.checked_add(opt_sz)?;
    for i in 0..num_sec.min(64) {
        let s = sec_off.checked_add(i.checked_mul(40)?)?;
        if s.checked_add(40).is_none_or(|end| end > hdr.len()) {
            break;
        }
        let name = &hdr[s..s + 8];
        if name.starts_with(b".text\0") || name == b".text\0\0\0" {
            let vsz = u32::from_le_bytes(hdr[s + 8..s + 12].try_into().ok()?);
            let rva = u32::from_le_bytes(hdr[s + 12..s + 16].try_into().ok()?);
            let rsz = u32::from_le_bytes(hdr[s + 16..s + 20].try_into().ok()?);
            let rptr = u32::from_le_bytes(hdr[s + 20..s + 24].try_into().ok()?);
            return Some((rva, rptr, vsz, rsz));
        }
    }
    None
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

/// Detects MZ-stomped OR bootstrap-prefixed (Donut/sRDI/UDRL) reflective PEs (`PE\0\0` + valid
/// COFF Machine/Sections/OptionalHeader magic) at ANY byte alignment within the region buffer (up to 512 KiB).
fn has_stomped_pe_header(buf: &[u8]) -> bool {
    if buf.len() < 28 {
        return false;
    }
    let max_off = buf.len() - 28;
    for off in 0..=max_off {
        if buf[off] == b'P' && &buf[off..off + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
            let num_sections = u16::from_le_bytes([buf[off + 6], buf[off + 7]]);
            let opt_sz = u16::from_le_bytes([buf[off + 20], buf[off + 21]]);
            let opt_magic = u16::from_le_bytes([buf[off + 24], buf[off + 25]]);
            if matches!(machine, 0x8664 | 0x014C | 0xAA64)
                && (1..=32).contains(&num_sections)
                && (0x60..=0x200).contains(&opt_sz)
                && matches!(opt_magic, 0x020B | 0x010B)
            {
                return true;
            }
        }
    }
    false
}

/// Detects universal position-independent Windows shellcode opcodes inside unbacked exec memory:
/// x64 PEB walk (`gs:[0x60]`), x86 PEB walk (`fs:[0x30]`), and direct/indirect x64 syscall stubs.
fn detect_shellcode_primitive(buf: &[u8]) -> Option<&'static str> {
    let scan = &buf[..buf.len().min(64 * 1024)];
    for i in 0..scan.len() {
        let rem = &scan[i..];
        // x64: `mov <reg>, gs:[0x60]` -> `65 48 8B <modrm: 04|0C|14|1C|24|2C|34|3C> 25 60 00 00 00`
        if rem.len() >= 9
            && rem[0] == 0x65
            && (rem[1] == 0x48 || rem[1] == 0x4C)
            && rem[2] == 0x8B
            && (rem[3] & 0xC7) == 0x04
            && rem[4] == 0x25
            && rem[5..9] == [0x60, 0x00, 0x00, 0x00]
        {
            return Some("x64 PEB walk gs:[0x60]");
        }
        // x64 register-relative: `mov <reg>, gs:[<reg>+0x60]` -> `65 48 8B <mod=01> 60`
        if rem.len() >= 5
            && rem[0] == 0x65
            && (rem[1] == 0x48 || rem[1] == 0x4C)
            && rem[2] == 0x8B
            && (rem[3] & 0xC0) == 0x40
            && rem[4] == 0x60
        {
            return Some("x64 PEB walk gs:[reg+0x60]");
        }
        // x86: `mov eax, fs:[0x30]` -> `64 A1 30 00 00 00`
        if rem.len() >= 6 && rem[..6] == [0x64, 0xA1, 0x30, 0x00, 0x00, 0x00] {
            return Some("x86 PEB walk fs:[0x30]");
        }
        // Direct or indirect x64 syscall stub (`mov r10, rcx; mov eax, ssn; syscall | jmp reg/[rip+...]`).
        if rem.len() >= 10 && rem[0..4] == [0x4C, 0x8B, 0xD1, 0xB8] && rem[6..8] == [0x00, 0x00] {
            let tail = &rem[8..rem.len().min(24)];
            if tail.windows(2).any(|w| w == [0x0F, 0x05]) {
                return Some("x64 direct syscall stub");
            }
            if tail.windows(3).any(|w| w[0] == 0x41 && w[1] == 0xFF && (0xE0..=0xE7).contains(&w[2]))
                || tail.windows(2).any(|w| w[0] == 0xFF && ((0xE0..=0xE7).contains(&w[1]) || w[1] == 0x25))
            {
                return Some("x64 indirect syscall trampoline");
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn scan_single_process(
    _pid: u32,
    _exe_name: &str,
    _image_path: Option<&Path>,
    _signatures: &SignatureDb,
) -> Option<(usize, Vec<Finding>)> {
    None
}

#[cfg(test)]
mod mem_tests {
    use super::*;

    #[test]
    fn catches_mz_stomped_reflective_pe_header() {
        let mut buf = vec![0u8; 512];
        // Zeroed MZ (pe_stomping), valid PE\0\0 + AMD64 + 1 section + PE32+ opt header.
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
        let mut findings = Vec::new();
        evaluate_private_exec_region(0x1000_0000, "RWX", &buf, &SignatureDb::built_in(), &mut findings);
        assert!(findings.iter().any(|f| f.rule_id == "MEM.STOMPED_PE_INJECTION"));

        let sc = [0x65u8, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, 0xC3];
        let mut f2 = Vec::new();
        evaluate_private_exec_region(0x2000_0000, "RWX", &sc, &SignatureDb::built_in(), &mut f2);
        assert!(f2.iter().any(|f| f.rule_id == "MEM.UNBACKED_SHELLCODE_STUB"));

        let ind = [0x4Cu8, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xE3];
        let mut f3 = Vec::new();
        evaluate_private_exec_region(0x3000_0000, "RX", &ind, &SignatureDb::built_in(), &mut f3);
        assert!(f3.iter().any(|f| f.rule_id == "MEM.UNBACKED_SHELLCODE_STUB"));
    }
}
