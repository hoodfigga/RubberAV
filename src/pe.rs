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
    pub imphash: Option<String>,
    pub overlay_size: usize,
}

pub fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    let pe_off = read_u32(data, 0x3C).unwrap_or(0) as usize;
    pe_off.checked_add(4).is_some_and(|end| end <= data.len()) && &data[pe_off..pe_off + 4] == b"PE\0\0"
}

pub fn analyze_pe(path: &Path, data: &[u8], out: &mut Vec<Finding>) -> Option<PeSummary> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32(data, 0x3C)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    if opt_off > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }

    let num_sections = read_u16(data, pe_off + 6)? as usize;
    let opt_size = read_u16(data, pe_off + 20)? as usize;

    if opt_size < 96 || opt_off.checked_add(opt_size).is_none_or(|end| end > data.len()) {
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

    let (sec_cert_off, sec_cert_sz) = if num_rva_and_sizes > 4 && dd_off + 40 <= data.len() {
        (
            read_u32(data, dd_off + 32).unwrap_or(0) as usize,
            read_u32(data, dd_off + 36).unwrap_or(0) as usize,
        )
    } else {
        (0, 0)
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

    let sec_table_off = opt_off.checked_add(opt_size)?;
    let capped_sections = num_sections.min(MAX_SECTIONS);
    let mut sections = Vec::with_capacity(capped_sections);

    for i in 0..capped_sections {
        let Some(s_off) = sec_table_off.checked_add(i * 40) else {
            break;
        };
        if s_off.checked_add(40).is_none_or(|end| end > data.len()) {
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

    // Parse Import Directory (bounds-checked, zero-copy) and build Mandiant imphash buffer with 1 allocation.
    let mut imported_functions = HashSet::new();
    let mut imphash_buf = String::new();
    let mut total_imports = 0usize;
    if imp_rva != 0
        && let Some(mut off) = rva_to_offset(imp_rva, &sections)
    {
        for _ in 0..MAX_IMPORT_DLLS {
            if off.checked_add(20).is_none_or(|end| end > data.len()) {
                break;
            }
            let ilt_rva = read_u32(data, off).unwrap_or(0);
            let name_rva = read_u32(data, off + 12).unwrap_or(0);
            let iat_rva = read_u32(data, off + 16).unwrap_or(0);
            if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
                break;
            }
            let dll_stem = rva_to_offset(name_rva, &sections)
                .map(|no| normalize_imphash_dll(&read_cstr(data, no, 128)))
                .unwrap_or_default();
            let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
            if let Some(mut t_off) = rva_to_offset(thunk_rva, &sections) {
                let step = if is_64bit { 8 } else { 4 };
                for _ in 0..MAX_IMPORTS_PER_DLL {
                    if t_off.checked_add(step).is_none_or(|end| end > data.len()) {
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
                    if is_ordinal {
                        if !dll_stem.is_empty() {
                            if !imphash_buf.is_empty() {
                                imphash_buf.push(',');
                            }
                            use std::fmt::Write;
                            let _ = write!(&mut imphash_buf, "{dll_stem}.ord{}", (val & 0xFFFF) as u16);
                        }
                    } else {
                        let hint_rva = (val & 0x7FFF_FFFF) as u32;
                        if let Some(h_off) = rva_to_offset(hint_rva, &sections)
                            && h_off + 2 < data.len()
                        {
                            let fname = read_cstr(data, h_off + 2, 128);
                            if !fname.is_empty() {
                                let low = fname.to_ascii_lowercase();
                                if !dll_stem.is_empty() {
                                    if !imphash_buf.is_empty() {
                                        imphash_buf.push(',');
                                    }
                                    imphash_buf.push_str(&dll_stem);
                                    imphash_buf.push('.');
                                    imphash_buf.push_str(&low);
                                }
                                imported_functions.insert(low);
                            }
                        }
                    }
                    t_off += step;
                }
            }
            off += 20;
        }
    }
    let imphash = (!imphash_buf.is_empty()).then(|| md5_hex(imphash_buf.as_bytes()));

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
            out.push(
                Finding::new(
                    "PE.PACKER_SECTION",
                    Category::PeHeuristic,
                    25,
                    format!("Known packer section name '{}'", sec.name),
                )
                .with_mitre("T1027.002"),
            );
        }

        if !rwx_hit && is_read && is_write && is_exec {
            rwx_hit = true;
            out.push(
                Finding::new(
                    "PE.RWX_SECTION",
                    Category::PeHeuristic,
                    30,
                    format!(
                        "Section '{}' is simultaneously Readable, Writable, and Executable (RWX)",
                        sec.name
                    ),
                )
                .with_mitre("T1027.002"),
            );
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
        out.push(
            Finding::new(
                "PE.INJECTION_COMBO",
                Category::PeHeuristic,
                50,
                "Imports full cross-process injection chain (Alloc + WriteProcessMemory + RemoteThread/APC)",
            )
            .with_mitre("T1055"),
        );
    }

    let has_create_proc = has_any(&["createprocessa", "createprocessw", "createprocessinternalw"]);
    let has_unmap = has_any(&["ntunmapviewofsection", "zwunmapviewofsection"]);
    let has_ctx = has_any(&["setthreadcontext", "resumethread"]);
    if has_create_proc && has_unmap && has_ctx {
        out.push(
            Finding::new(
                "PE.HOLLOWING_COMBO",
                Category::PeHeuristic,
                50,
                "Imports process hollowing chain (CreateProcess + UnmapViewOfSection + Context/Resume)",
            )
            .with_mitre("T1055.012"),
        );
    }

    let has_keyhook = has_any(&["setwindowshookexa", "setwindowshookexw"]);
    let has_window = has_any(&["getforegroundwindow", "getwindowtexta", "getwindowtextw"]);
    if has_keyhook && has_window && total_imports < 120 {
        out.push(
            Finding::new(
                "PE.KEYLOGGER_COMBO",
                Category::PeHeuristic,
                30,
                "Imports global keyboard-hook + active-window capture APIs in compact binary",
            )
            .with_mitre("T1056.001"),
        );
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

    // PE overlay inspection (bytes appended after last section, excluding Authenticode cert table).
    let max_sec_end = sections
        .iter()
        .map(|s| (s.raw_ptr as usize).saturating_add(s.raw_size as usize))
        .max()
        .unwrap_or(0);
    let effective_end = if sec_cert_sz > 0 && sec_cert_off >= max_sec_end && sec_cert_off <= data.len() {
        sec_cert_off
    } else {
        data.len()
    };
    let overlay_size = effective_end.saturating_sub(max_sec_end);
    if max_sec_end > 0 && overlay_size >= 1024 && !has_signature_table {
        let overlay = &data[max_sec_end..effective_end];
        let embedded_pe = overlay.len() >= 0x40 && looks_like_pe(overlay);
        if embedded_pe {
            out.push(
                Finding::new(
                    "PE.EMBEDDED_OVERLAY_PE",
                    Category::PeHeuristic,
                    40,
                    format!("Unsigned PE hides an embedded PE executable inside a {overlay_size}-byte overlay"),
                )
                .with_mitre("T1027.009"),
            );
        } else if overlay_size >= 64 * 1024 {
            let ov_ent = shannon_entropy(&overlay[..overlay.len().min(256 * 1024)]);
            if ov_ent >= 7.35 {
                out.push(
                    Finding::new(
                        "PE.HIGH_ENTROPY_OVERLAY",
                        Category::PeHeuristic,
                        25,
                        format!(
                            "Unsigned PE carries a large high-entropy overlay ({overlay_size} B, entropy={ov_ent:.2})"
                        ),
                    )
                    .with_mitre("T1027.009"),
                );
            }
        }
    }

    let summary = PeSummary {
        is_64bit,
        has_signature_table,
        entry_point_rva,
        sections,
        imported_functions,
        total_imports,
        imphash,
        overlay_size,
    };
    if let Some(ml_finding) = crate::ml::score_pe_anomaly(&summary, data.len()) {
        out.push(ml_finding);
    }
    Some(summary)
}

fn normalize_imphash_dll(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    for ext in [".dll", ".ocx", ".sys"] {
        if let Some(stem) = lower.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    lower
}

/// Minimal RFC 1321 MD5 used solely for Mandiant `imphash` family matching (zero extra crates).
pub fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (dst, word) in m.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *dst = u32::from_le_bytes(*word);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    crate::signatures::hex_encode(&digest)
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
    let slice: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn read_cstr(data: &[u8], off: usize, max_len: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let limit = data.len().min(off.saturating_add(max_len));
    let end = data
        .get(off..limit)
        .and_then(|s| s.iter().position(|&b| b == 0))
        .map(|p| off + p)
        .unwrap_or(limit);
    String::from_utf8_lossy(&data[off..end]).into_owned()
}
