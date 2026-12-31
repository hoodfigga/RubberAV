use std::collections::HashSet;
use std::path::Path;

use crate::verdict::{Category, Finding};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const MAX_SECTIONS: usize = 96;
const MAX_IMPORT_DLLS: usize = 256;
const MAX_IMPORTS_PER_DLL: usize = 4096;

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_addr: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone)]
pub struct PeSummary {
    pub is_64bit: bool,
    pub has_signature_table: bool,
    pub entry_point_rva: u32,
    pub sections: Vec<PeSection>,
    pub imported_functions: HashSet<String>,
    pub total_imports: usize,
}

pub fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    let pe_off = read_u32(data, 0x3C).unwrap_or(0) as usize;
    pe_off + 4 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0"
}

pub fn analyze_pe(path: &Path, data: &[u8], out: &mut Vec<Finding>) -> Option<PeSummary> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32(data, 0x3C)? as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }

    let num_sections = read_u16(data, pe_off + 6)? as usize;
    let opt_size = read_u16(data, pe_off + 20)? as usize;
    let opt_off = pe_off + 24;

    if opt_size < 96 || opt_off + opt_size > data.len() {
        out.push(Finding::new(
            "PE.MALFORMED_HEADER",
            Category::PeHeuristic,
            25,
            "PE optional header is truncated or out of bounds",
        ));
        return None;
    }

    let magic = read_u16(data, opt_off)?;
    let is_64bit = match magic {
        0x10B => false,
        0x20B => true,
        _ => {
            out.push(Finding::new(
                "PE.INVALID_MAGIC",
                Category::PeHeuristic,
                25,
                format!("Unrecognized PE optional header magic 0x{magic:04x}"),
            ));
            return None;
        }
    };

    let entry_point_rva = read_u32(data, opt_off + 16).unwrap_or(0);
    let dd_off = opt_off + if is_64bit { 112 } else { 96 };
    let num_rva_and_sizes = read_u32(data, dd_off - 4).unwrap_or(0) as usize;

    let (imp_rva, _imp_sz) = if num_rva_and_sizes > 1 && dd_off + 16 <= data.len() {
        (
            read_u32(data, dd_off + 8).unwrap_or(0),
            read_u32(data, dd_off + 12).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let sec_cert_sz = if num_rva_and_sizes > 4 && dd_off + 40 <= data.len() {
        read_u32(data, dd_off + 36).unwrap_or(0)
    } else {
        0
    };
    let has_signature_table = sec_cert_sz > 0;

    if num_sections == 0 || num_sections > MAX_SECTIONS {
        out.push(Finding::new(
            "PE.ANOMALOUS_SECTION_COUNT",
            Category::PeHeuristic,
            25,
            format!("Abnormal PE section count: {num_sections}"),
        ));
    }

    let sec_table_off = opt_off + opt_size;
    let capped_sections = num_sections.min(MAX_SECTIONS);
    let mut sections = Vec::with_capacity(capped_sections);

    for i in 0..capped_sections {
        let s_off = sec_table_off + i * 40;
        if s_off + 40 > data.len() {
            out.push(Finding::new(
                "PE.TRUNCATED_SECTIONS",
                Category::PeHeuristic,
                25,
                "PE section table extends past end of file",
            ));
            break;
        }
        let raw_name = &data[s_off..s_off + 8];
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let virtual_size = read_u32(data, s_off + 8).unwrap_or(0);
        let virtual_addr = read_u32(data, s_off + 12).unwrap_or(0);
        let raw_size = read_u32(data, s_off + 16).unwrap_or(0);
        let raw_ptr = read_u32(data, s_off + 20).unwrap_or(0);
        let characteristics = read_u32(data, s_off + 36).unwrap_or(0);

        let entropy = if raw_size > 0 && (raw_ptr as usize) < data.len() {
            let start = raw_ptr as usize;
            let end = start.saturating_add(raw_size as usize).min(data.len());
            shannon_entropy(&data[start..end])
        } else {
            0.0
        };

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_addr,
            raw_size,
            raw_ptr,
            characteristics,
            entropy,
        });
    }

    // Parse Import Directory (bounds-checked, zero-copy).
    let mut imported_functions = HashSet::new();
    let mut total_imports = 0usize;
    if imp_rva != 0 {
        if let Some(mut off) = rva_to_offset(imp_rva, &sections) {
            for _ in 0..MAX_IMPORT_DLLS {
                if off + 20 > data.len() {
                    break;
                }
                let ilt_rva = read_u32(data, off).unwrap_or(0);
                let name_rva = read_u32(data, off + 12).unwrap_or(0);
                let iat_rva = read_u32(data, off + 16).unwrap_or(0);
                if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
                    break;
                }
                let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
                if let Some(mut t_off) = rva_to_offset(thunk_rva, &sections) {
                    let step = if is_64bit { 8 } else { 4 };
                    for _ in 0..MAX_IMPORTS_PER_DLL {
                        if t_off + step > data.len() {
                            break;
                        }
                        let val = if is_64bit {
                            read_u64(data, t_off).unwrap_or(0)
                        } else {
                            read_u32(data, t_off).unwrap_or(0) as u64
                        };
                        if val == 0 {
                            break;
                        }
                        let is_ordinal = if is_64bit {
                            (val & (1u64 << 63)) != 0
                        } else {
                            (val & (1u64 << 31)) != 0
                        };
                        total_imports += 1;
                        if !is_ordinal {
                            let hint_rva = (val & 0x7FFF_FFFF) as u32;
                            if let Some(h_off) = rva_to_offset(hint_rva, &sections) {
                                if h_off + 2 < data.len() {
                                    let fname = read_cstr(data, h_off + 2, 128);
                                    if !fname.is_empty() {
                                        imported_functions.insert(fname.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                        t_off += step;
                    }
                }
                off += 20;
            }
        }
    }

    // --- Heuristic Evaluation ---
    let mut max_code_or_large_entropy = 0.0f64;
    let mut packed_section_hit = false;
    let mut rwx_hit = false;

    const PACKER_NAMES: &[&str] = &[
        "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1",
        ".mpress", ".petite", ".enigma", ".packed",
    ];

    for sec in &sections {
        let lower = sec.name.to_ascii_lowercase();
        let is_exec = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_write = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        let is_read = (sec.characteristics & IMAGE_SCN_MEM_READ) != 0;

        if !packed_section_hit && PACKER_NAMES.iter().any(|p| lower.starts_with(p)) {
            packed_section_hit = true;
            out.push(Finding::new(
                "PE.PACKER_SECTION",
                Category::PeHeuristic,
                25,
                format!("Known packer section name '{}'", sec.name),
            ));
        }

        if !rwx_hit && is_read && is_write && is_exec {
            rwx_hit = true;
            out.push(Finding::new(
                "PE.RWX_SECTION",
                Category::PeHeuristic,
                30,
                format!(
                    "Section '{}' is simultaneously Readable, Writable, and Executable (RWX)",
                    sec.name
                ),
            ));
        }

        let is_resource_or_reloc = lower == ".rsrc" || lower == ".reloc";
        if (is_exec || (!is_resource_or_reloc && sec.raw_size >= 4096 && sec.virtual_addr == entry_point_rva))
            && sec.entropy > max_code_or_large_entropy
        {
            max_code_or_large_entropy = sec.entropy;
        }
    }

    if max_code_or_large_entropy >= 7.2 {
        out.push(Finding::new(
            "PE.HIGH_ENTROPY",
            Category::PeHeuristic,
            30,
            format!(
                "High section entropy ({max_code_or_large_entropy:.2} >= 7.20) indicating packing or encryption"
            ),
        ));
    } else if max_code_or_large_entropy >= 6.8 {
        out.push(Finding::new(
            "PE.ELEVATED_ENTROPY",
            Category::PeHeuristic,
            15,
            format!(
                "Elevated section entropy ({max_code_or_large_entropy:.2} >= 6.80)"
            ),
        ));
    }

    // Entry point sanity check.
    if entry_point_rva != 0 && !sections.is_empty() {
        let ep_sec = sections.iter().find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            entry_point_rva >= s.virtual_addr && entry_point_rva < s.virtual_addr.saturating_add(span)
        });
        if let Some(sec) = ep_sec {
            let is_exec = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            let is_write = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
            if !is_exec || is_write {
                out.push(Finding::new(
                    "PE.SUSPICIOUS_ENTRYPOINT",
                    Category::PeHeuristic,
                    20,
                    format!(
                        "Entry point 0x{entry_point_rva:x} resides in anomalous section '{}'",
                        sec.name
                    ),
                ));
            }
        }
    }

    // Suspicious Win32 API combinations (require multi-API combos to avoid FPs).
    let has_any = |names: &[&str]| names.iter().any(|n| imported_functions.contains(*n));

    let has_remote_alloc = has_any(&["virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory"]);
    let has_remote_write = has_any(&["writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"]);
    let has_remote_exec = has_any(&[
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "queueuserapc",
        "setthreadcontext",
    ]);
    if has_remote_alloc && has_remote_write && has_remote_exec {
        out.push(Finding::new(
            "PE.INJECTION_COMBO",
            Category::PeHeuristic,
            50,
            "Imports full cross-process injection chain (Alloc + WriteProcessMemory + RemoteThread/APC)",
        ));
    }

    let has_create_proc = has_any(&["createprocessa", "createprocessw", "createprocessinternalw"]);
    let has_unmap = has_any(&["ntunmapviewofsection", "zwunmapviewofsection"]);
    let has_ctx = has_any(&["setthreadcontext", "resumethread"]);
    if has_create_proc && has_unmap && has_ctx {
        out.push(Finding::new(
            "PE.HOLLOWING_COMBO",
            Category::PeHeuristic,
            50,
            "Imports process hollowing chain (CreateProcess + UnmapViewOfSection + Context/Resume)",
        ));
    }

    let has_keyhook = has_any(&["setwindowshookexa", "setwindowshookexw"]);
    let has_window = has_any(&["getforegroundwindow", "getwindowtexta", "getwindowtextw"]);
    if has_keyhook && has_window && total_imports < 120 {
        out.push(Finding::new(
            "PE.KEYLOGGER_COMBO",
            Category::PeHeuristic,
            30,
            "Imports global keyboard-hook + active-window capture APIs in compact binary",
        ));
    }

    // Exclude CRT-standard IsDebuggerPresent / OutputDebugStringA to avoid false positives on MSVC apps.
    let anti_debug_hits = [
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "ntsetinformationthread",
        "ntquerysysteminformation",
    ]
    .iter()
    .filter(|n| imported_functions.contains(**n))
    .count();
    if anti_debug_hits >= 2 {
        out.push(Finding::new(
            "PE.ANTI_DEBUG_COMBO",
            Category::PeHeuristic,
            20,
            format!("Imports {anti_debug_hits} non-CRT anti-debugging APIs"),
        ));
    }

    // Minimal IAT + high entropy is a strong stub-loader signal.
    if total_imports > 0 && total_imports <= 5 && max_code_or_large_entropy >= 7.0 {
        out.push(Finding::new(
            "PE.TINY_IAT_PACKED",
            Category::PeHeuristic,
            25,
            format!("Very small import table ({total_imports} APIs) paired with high entropy"),
        ));
    }

    // Unsigned PE sitting in a high-risk user-writable drop path.
    if !has_signature_table && is_high_risk_drop_path(path) {
        out.push(Finding::new(
            "PE.UNSIGNED_DROP_PATH",
            Category::PeHeuristic,
            20,
            "Unsigned PE binary located in high-risk user-writable drop directory",
        ));
    }

    Some(PeSummary {
        is_64bit,
        has_signature_table,
        entry_point_rva,
        sections,
        imported_functions,
        total_imports,
    })
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_high_risk_drop_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    const DROP_ZONES: &[&str] = &[
        "\\temp\\",
        "\\tmp\\",
        "\\downloads\\",
        "\\users\\public\\",
        "\\appdata\\roaming\\",
        "\\start menu\\programs\\startup\\",
    ];
    DROP_ZONES.iter().any(|z| lower.contains(z))
}

fn rva_to_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_addr && rva < sec.virtual_addr.saturating_add(span) {
            let delta = rva - sec.virtual_addr;
            if delta < sec.raw_size {
                return Some((sec.raw_ptr as usize).saturating_add(delta as usize));
            }
        }
    }
    None
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn read_cstr(data: &[u8], off: usize, max_len: usize) -> String {
    let end = data
        .get(off..data.len().min(off + max_len))
        .and_then(|s| s.iter().position(|&b| b == 0))
        .map(|p| off + p)
        .unwrap_or_else(|| data.len().min(off + max_len));
    String::from_utf8_lossy(&data[off..end]).into_owned()
}
