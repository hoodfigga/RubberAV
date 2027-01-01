//! Pure-Rust content parsers for common initial-access delivery formats:
//! - Binary Windows Shortcut (`.lnk` / MS-SHLLINK)
//! - Office Open XML (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm`) macros, remote templates & DDE
//! - PDF structural active-action & embedded-payload heuristics
//! - HTML/HTA/SVG smuggling droppers

use std::path::Path;

use crate::archive::{decompress_zip_entry, parse_zip_directory};
use crate::util::hex_nibble;
use crate::verdict::{Category, FileKind, Finding};

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const HTML_EXTS: &[&str] = &["html", "htm", "hta", "svg", "xhtml"];

/// Returns `true` if `data` starts with the binary MS-SHLLINK `.lnk` header.
pub fn looks_like_lnk(data: &[u8]) -> bool {
    data.len() >= 76 && data[0..4] == [0x4C, 0x00, 0x00, 0x00] && data[4..20] == LNK_CLSID
}

pub fn looks_like_pdf(data: &[u8]) -> bool {
    data.len() >= 5 && (&data[..5] == b"%PDF-" || data[..data.len().min(1024)].windows(5).any(|w| w == b"%PDF-"))
}

pub fn is_html_extension(path: &Path) -> bool {
    ext_lower(path)
        .map(|e| HTML_EXTS.contains(&e.as_str()))
        .unwrap_or(false)
}

/// Inspects `.lnk`, `.url`, `.rtf`, PDF, and HTML/HTA/SVG smuggling files. Returns the detected `FileKind` if matched.
pub fn analyze_non_archive_document(
    path: &Path,
    data: &[u8],
    out: &mut Vec<Finding>,
) -> Option<FileKind> {
    if looks_like_lnk(data) {
        analyze_lnk(data, out);
        return Some(FileKind::Lnk);
    }
    if looks_like_url_shortcut(path, data) {
        analyze_url_shortcut(data, out);
        return Some(FileKind::Lnk);
    }
    if looks_like_rtf(data) {
        analyze_rtf(data, out);
        return Some(FileKind::Document);
    }
    if looks_like_pdf(data) {
        analyze_pdf(data, out);
        return Some(FileKind::Pdf);
    }
    if is_html_extension(path) {
        analyze_html_smuggling(data, out);
        return Some(FileKind::Html);
    }
    None
}

fn looks_like_rtf(data: &[u8]) -> bool {
    let head = &data[..data.len().min(16)];
    let trimmed = head.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &head[i..]).unwrap_or(&[]);
    trimmed.starts_with(b"{\\rt")
}

/// Inspects RTF (`{\rtf1`) documents for OLE exploit objects (`Equation.3`, `OLE2Link`,
/// `\objautlink`/`\objupdate`) and hex-encoded `\objdata` PE/URL/shell payloads.
pub fn analyze_rtf(data: &[u8], out: &mut Vec<Finding>) {
    let slice = &data[..data.len().min(2 * 1024 * 1024)];
    let lower = String::from_utf8_lossy(slice).to_ascii_lowercase();

    let has_obj = lower.contains("\\object") || lower.contains("\\objdata");
    if !has_obj {
        return;
    }
    let has_autolink = lower.contains("\\objautlink") || lower.contains("\\objupdate") || lower.contains("\\objlink");
    let has_exploit_class = ["equation.3", "ole2link", "0002ce02", "d27cdb6e"]
        .iter()
        .any(|k| lower.contains(k));

    // Decode hex nibble streams across up to 16 `\objdata ... }` blocks (defeats decoy-first-block bypass).
    let mut obj_decoded = Vec::new();
    let mut search_from = 0usize;
    let mut blocks = 0usize;
    while blocks < 16 && obj_decoded.len() < 128 * 1024 {
        let Some(rel) = lower[search_from..].find("\\objdata") else { break };
        let start = search_from + rel + 8;
        let mut nibbles = Vec::new();
        let mut end = start;
        for (i, &b) in slice[start..slice.len().min(start + 64 * 1024)].iter().enumerate() {
            end = start + i + 1;
            if b == b'}' {
                break;
            }
            if let Some(v) = hex_nibble(b) {
                nibbles.push(v);
            }
        }
        for pair in nibbles.as_chunks::<2>().0 {
            if obj_decoded.len() >= 128 * 1024 {
                break;
            }
            obj_decoded.push((pair[0] << 4) | pair[1]);
        }
        search_from = end.max(start + 1);
        blocks += 1;
    }
    let obj_text_low = String::from_utf8_lossy(&obj_decoded).to_ascii_lowercase();
    let has_embedded_pe = obj_decoded
        .windows(2)
        .enumerate()
        .any(|(i, w)| w == b"MZ" && crate::pe::looks_like_pe(&obj_decoded[i..]));
    let has_embedded_exec_or_url = has_embedded_pe
        || ["equation.3", "ole2link", "http://", "https://", "powershell", "cmd.exe", "mshta", "this program"]
            .iter()
            .any(|k| obj_text_low.contains(k));

    if has_exploit_class || (has_autolink && has_embedded_exec_or_url) {
        out.push(
            Finding::new(
                "RTF.EXPLOIT_OBJECT",
                Category::ScriptHeuristic,
                75,
                "RTF embeds high-risk OLE exploit/autolink object (Equation.3 / OLE2Link / remote payload)",
            )
            .with_mitre("T1203"),
        );
    } else if has_embedded_exec_or_url {
        out.push(
            Finding::new(
                "RTF.EMBEDDED_PAYLOAD",
                Category::ScriptHeuristic,
                70,
                "RTF \\objdata embeds executable (MZ) or remote/shell payload",
            )
            .with_mitre("T1204.002"),
        );
    }
}

fn looks_like_url_shortcut(path: &Path, data: &[u8]) -> bool {
    if ext_lower(path).is_some_and(|e| e == "url") {
        return true;
    }
    let head = String::from_utf8_lossy(&data[..data.len().min(64)]);
    head.trim_start().to_ascii_lowercase().starts_with("[internetshortcut]")
}

/// Inspects Windows `.url` Internet Shortcuts for remote SMB/UNC execution, zero-click NTLMv2
/// `IconFile=\\...` leaks, and dangerous URI scheme smuggling (`ms-msdt:`, `search-ms:`, etc.).
pub fn analyze_url_shortcut(data: &[u8], out: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(&data[..data.len().min(64 * 1024)]);
    let mut flagged_remote = false;
    let mut flagged_ntlm = false;
    let mut flagged_scheme = false;

    for raw_line in text.lines() {
        let Some((k, v)) = raw_line.split_once('=') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        let v_low = val.to_ascii_lowercase();

        if key == "url" {
            let dangerous_scheme = [
                "ms-msdt:", "search-ms:", "ms-officecmd:", "mhtml:", "javascript:", "vbscript:",
            ]
            .iter()
            .any(|s| v_low.starts_with(s));
            if dangerous_scheme && !flagged_scheme {
                flagged_scheme = true;
                out.push(
                    Finding::new(
                        "DOC.URL_DANGEROUS_SCHEME",
                        Category::ScriptHeuristic,
                        75,
                        format!("Internet Shortcut (.url) invokes high-risk URI handler '{val}'"),
                    )
                    .with_mitre("T1204.002"),
                );
            }
            let is_remote_file = v_low.starts_with("\\\\")
                || (v_low.starts_with("file://")
                    && !v_low.starts_with("file:///")
                    && !v_low.starts_with("file://localhost/"));
            let has_exec_ext = [
                ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".msi", ".lnk",
            ]
            .iter()
            .any(|e| v_low.contains(e));
            if (is_remote_file || (v_low.starts_with("file:") && has_exec_ext)) && !flagged_remote {
                flagged_remote = true;
                out.push(
                    Finding::new(
                        "DOC.URL_REMOTE_EXEC",
                        Category::ScriptHeuristic,
                        75,
                        format!("Internet Shortcut (.url) launches remote SMB/file executable '{val}'"),
                    )
                    .with_mitre("T1204.002"),
                );
            }
        } else if (key == "iconfile" || key == "workingdirectory")
            && (v_low.starts_with("\\\\") || v_low.starts_with("file://"))
            && !v_low.starts_with("file:///")
            && !flagged_ntlm
        {
            flagged_ntlm = true;
            out.push(
                Finding::new(
                    "DOC.URL_NTLM_LEAK",
                    Category::ScriptHeuristic,
                    70,
                    format!("Internet Shortcut (.url) references remote UNC '{key}={val}' (NTLMv2 credential leak / remote payload)"),
                )
                .with_mitre("T1187"),
            );
        }
    }
}

/// Parses a binary Windows `.lnk` (MS-SHLLINK) shortcut and flags weaponized phishing lures.
pub fn analyze_lnk(data: &[u8], out: &mut Vec<Finding>) {
    if !looks_like_lnk(data) {
        return;
    }
    let (Some(link_flags), Some(show_cmd)) =
        (crate::util::read_u32_le(data, 20), crate::util::read_u32_le(data, 60))
    else {
        return;
    };

    let has_idlist = (link_flags & 0x0001) != 0;
    let has_link_info = (link_flags & 0x0002) != 0;
    let has_name = (link_flags & 0x0004) != 0;
    let has_rel_path = (link_flags & 0x0008) != 0;
    let has_working_dir = (link_flags & 0x0010) != 0;
    let has_arguments = (link_flags & 0x0020) != 0;
    let has_icon_loc = (link_flags & 0x0040) != 0;
    let is_unicode = (link_flags & 0x0080) != 0;

    let mut off = 76usize;
    if has_idlist {
        if off.checked_add(2).is_none_or(|e| e > data.len()) {
            return;
        }
        let sz = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off = off.saturating_add(2).saturating_add(sz);
    }
    if has_link_info {
        let Some(sz) = crate::util::read_u32_le(data, off).map(|v| v as usize) else {
            return;
        };
        off = off.saturating_add(sz);
    }

    let mut read_counted = |present: bool| -> String {
        if !present || off.checked_add(2).is_none_or(|e| e > data.len()) {
            return String::new();
        }
        let chars = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if is_unicode {
            let end = off.saturating_add(chars.saturating_mul(2)).min(data.len());
            let s = crate::util::decode_utf16le(&data[off..end]);
            off = end;
            s
        } else {
            let end = off.saturating_add(chars).min(data.len());
            let s = String::from_utf8_lossy(&data[off..end]).into_owned();
            off = end;
            s
        }
    };

    let _name = read_counted(has_name);
    let rel_path = read_counted(has_rel_path);
    let work_dir = read_counted(has_working_dir);
    let args = read_counted(has_arguments);
    let icon = read_counted(has_icon_loc);

    let is_remote_unc = |s: &str| {
        let t = s.trim();
        t.starts_with(r"\\") && !t.starts_with(r"\\?\") && !t.starts_with(r"\\.\")
    };
    if is_remote_unc(&icon) || is_remote_unc(&rel_path) || is_remote_unc(&work_dir) {
        out.push(
            Finding::new(
                "LNK.REMOTE_UNC_NTLM_LEAK",
                Category::ScriptHeuristic,
                70,
                "Windows Shortcut (.lnk) references remote UNC path/IconLocation (zero-click NTLMv2 leak or SMB execution)",
            )
            .with_mitre("T1187"),
        );
    }

    let combined = format!("{rel_path} {work_dir} {args}");
    let lower = combined.to_ascii_lowercase();

    const LOLBINS: &[&str] = &[
        "powershell",
        "pwsh",
        "mshta",
        "cmd.exe",
        "cmd /c",
        "cmd /k",
        "wscript",
        "cscript",
        "conhost",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "forfiles",
        "curl.exe",
    ];
    let invokes_lolbin = LOLBINS.iter().any(|l| lower.contains(l));
    let hidden_window = show_cmd == 7; // SW_SHOWMINNOACTIVE
    let padded_args = args.contains("        ") && args.len() > 80;
    let remote_url = lower.contains("http://") || lower.contains("https://") || lower.contains("\\\\");

    if invokes_lolbin {
        let mut score = 50u32;
        let mut reasons = vec!["invokes script host / LOLBin"];
        if hidden_window {
            score += 20;
            reasons.push("minimized/hidden window");
        }
        if padded_args {
            score += 20;
            reasons.push("whitespace-padded arguments");
        }
        if remote_url {
            score += 20;
            reasons.push("remote URL or UNC target");
        }
        out.push(
            Finding::new(
                "LNK.WEAPONIZED_SHORTCUT",
                Category::ScriptHeuristic,
                score.min(90),
                format!("Weaponized .lnk shortcut ({})", reasons.join(", ")),
            )
            .with_mitre("T1204.002"),
        );
    } else if padded_args && hidden_window {
        out.push(
            Finding::new(
                "LNK.OBFUSCATED_ARGS",
                Category::ScriptHeuristic,
                45,
                "Shortcut conceals command-line arguments with whitespace padding and hidden window",
            )
            .with_mitre("T1547.009"),
        );
    }
}

/// Inspects Office Open XML (ZIP-backed `.docx`/`.docm`/`.xlsx`/`.xlsm`/`.pptx`) structure
/// for VBA auto-execution macros, external template injection, and Excel DDE/formula execution.
pub fn analyze_ooxml_bytes(data: &[u8], out: &mut Vec<Finding>) -> bool {
    let Some((_, entries)) = parse_zip_directory(data, 256) else {
        return false;
    };

    let mut is_ooxml = false;
    let mut has_vba = false;
    let mut vba_autoexec = false;
    let mut remote_template = false;
    let mut excel_dde = false;
    let mut total_bytes_read = 0usize;
    const MAX_OOXML_TOTAL_BYTES: usize = 8 * 1024 * 1024;

    for entry in &entries {
        if total_bytes_read >= MAX_OOXML_TOTAL_BYTES {
            break;
        }
        let name = entry.name.to_ascii_lowercase();
        if name == "[content_types].xml"
            || name.starts_with("word/")
            || name.starts_with("xl/")
            || name.starts_with("ppt/")
        {
            is_ooxml = true;
        }

        // Cap per-entry and cumulative XML/VBA extraction to prevent memory abuse.
        let remaining = (MAX_OOXML_TOTAL_BYTES - total_bytes_read) as u64;
        if name.ends_with("vbaproject.bin") {
            has_vba = true;
            let Some(buf) = decompress_zip_entry(data, entry, (2 * 1024 * 1024).min(remaining)) else {
                continue;
            };
            total_bytes_read += buf.len();
            let low = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            let auto_hit = [
                "autoopen",
                "auto_open",
                "document_open",
                "workbook_open",
                "autoexec",
            ]
            .iter()
            .any(|t| low.contains(t));
            let exec_hit = [
                "wscript.shell",
                "createobject",
                "powershell",
                "shell(",
                "urldownloadtofile",
                "cmd.exe",
            ]
            .iter()
            .any(|t| low.contains(t));
            if auto_hit && exec_hit {
                vba_autoexec = true;
            }
        } else if name.ends_with(".rels") {
            let Some(buf) = decompress_zip_entry(data, entry, (256 * 1024).min(remaining)) else {
                continue;
            };
            total_bytes_read += buf.len();
            let low = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            if low.contains("targetmode=\"external\"")
                && (low.contains("attachedtemplate") || low.contains("oleobject") || low.contains("mhtml:"))
                && (low.contains("http://") || low.contains("https://") || low.contains("file://"))
            {
                remote_template = true;
            }
        } else if name.ends_with(".xml") && (name.starts_with("word/") || name.starts_with("xl/")) {
            let Some(buf) = decompress_zip_entry(data, entry, (512 * 1024).min(remaining)) else {
                continue;
            };
            total_bytes_read += buf.len();
            let low = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            if low.contains("ddeauto")
                || (low.contains("cmd|") && low.contains("!a0"))
                || (low.contains("=exec(") && (low.contains("powershell") || low.contains("cmd")))
            {
                excel_dde = true;
            }
        }
    }

    if vba_autoexec {
        out.push(
            Finding::new(
                "DOC.VBA_AUTOEXEC_MACRO",
                Category::ScriptHeuristic,
                75,
                "Office document contains VBA macro combining auto-execution trigger with shell/download API",
            )
            .with_mitre("T1566.001"),
        );
    } else if has_vba {
        out.push(
            Finding::new(
                "DOC.CONTAINS_VBA_MACRO",
                Category::ScriptHeuristic,
                20,
                "Office document embeds compiled VBA macro stream (vbaProject.bin)",
            )
            .with_mitre("T1566.001"),
        );
    }
    if remote_template {
        out.push(
            Finding::new(
                "DOC.REMOTE_TEMPLATE_INJECTION",
                Category::ScriptHeuristic,
                75,
                "Office relationships XML loads an external remote template or OLE payload",
            )
            .with_mitre("T1221"),
        );
    }
    if excel_dde {
        out.push(
            Finding::new(
                "DOC.DDE_FORMULA_EXEC",
                Category::ScriptHeuristic,
                75,
                "Office XML embeds DDEAUTO / command-execution formula",
            )
            .with_mitre("T1559.002"),
        );
    }

    is_ooxml
}

/// Decodes PDF Name `#XX` hex escapes (e.g. `/Java#53cript` -> `/JavaScript`) to defeat PDF token obfuscation.
fn decode_pdf_name_hex(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_pdf_token(text: &str, tok: &str) -> bool {
    let mut pos = 0;
    while let Some(rel) = text[pos..].find(tok) {
        let after = pos + rel + tok.len();
        if text.as_bytes().get(after).is_none_or(|b| !b.is_ascii_alphabetic()) {
            return true;
        }
        pos = after;
    }
    false
}

/// Scans PDF structure (after decoding PDF `#XX` name hex escapes) for active JavaScript,
/// Launch, OpenAction, and embedded payload combos.
pub fn analyze_pdf(data: &[u8], out: &mut Vec<Finding>) {
    let slice = &data[..data.len().min(2 * 1024 * 1024)];
    let raw = String::from_utf8_lossy(slice);
    let text = if raw.contains('#') {
        decode_pdf_name_hex(&raw)
    } else {
        raw.into_owned()
    };
    let has_js = text.contains("/JavaScript") || has_pdf_token(&text, "/JS");
    let has_auto = text.contains("/OpenAction") || has_pdf_token(&text, "/AA");
    let has_launch = text.contains("/Launch");
    let has_embed = text.contains("/EmbeddedFile");

    if has_launch {
        out.push(
            Finding::new(
                "PDF.LAUNCH_ACTION",
                Category::ScriptHeuristic,
                70,
                "PDF contains /Launch action capable of executing external binaries",
            )
            .with_mitre("T1204.002"),
        );
    }
    if has_js && has_auto {
        out.push(
            Finding::new(
                "PDF.AUTO_JAVASCRIPT",
                Category::ScriptHeuristic,
                65,
                "PDF combines /JavaScript payload with automatic trigger (/OpenAction or /AA)",
            )
            .with_mitre("T1204.002"),
        );
    } else if has_js && has_embed {
        out.push(
            Finding::new(
                "PDF.JS_WITH_EMBEDDED_FILE",
                Category::ScriptHeuristic,
                55,
                "PDF combines /JavaScript with /EmbeddedFile attachment",
            )
            .with_mitre("T1027.009"),
        );
    }
}

/// Detects HTML/HTA/SVG smuggling droppers assembling payloads client-side via `atob`,
/// `fromCharCode`, or `fetch("data:...;base64,...")` + Blob/programmatic download.
pub fn analyze_html_smuggling(data: &[u8], out: &mut Vec<Finding>) {
    let slice = &data[..data.len().min(2 * 1024 * 1024)];
    let lower = String::from_utf8_lossy(slice).to_ascii_lowercase();

    let has_script = lower.contains("<script") || lower.contains("hta:application");
    let has_decode = lower.contains("atob(")
        || lower.contains("fromcharcode(")
        || (lower.contains("data:") && lower.contains(";base64,"));
    let has_blob = (lower.contains("new blob(")
        || lower.contains("uint8array")
        || lower.contains(".blob("))
        && (lower.contains("createobjecturl") || lower.contains("mssaveoropenblob"));
    let has_autodl = lower.contains(".download") || lower.contains(".click()");

    if has_script && has_decode && has_blob && has_autodl {
        out.push(
            Finding::new(
                "HTML.SMUGGLING_DROPPER",
                Category::ScriptHeuristic,
                70,
                "HTML/SVG script reconstructs a binary payload via Base64/data-URI + Blob + programmatic download",
            )
            .with_mitre("T1027.006"),
        );
    }
}

fn ext_lower(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
}

#[cfg(test)]
mod url_tests {
    use super::*;

    #[test]
    fn url_shortcut_flags_smb_ntlm_and_schemes_without_fp_on_bookmarks() {
        let mut bad = Vec::new();
        analyze_url_shortcut(
            b"[InternetShortcut]\r\nURL=file://198.51.100.9/share/a.exe\r\nIconFile=\\\\198.51.100.9\\share\\i.ico\r\n",
            &mut bad,
        );
        assert!(bad.iter().any(|f| f.rule_id == "DOC.URL_REMOTE_EXEC"));
        assert!(bad.iter().any(|f| f.rule_id == "DOC.URL_NTLM_LEAK"));

        let mut clean = Vec::new();
        analyze_url_shortcut(b"[InternetShortcut]\r\nURL=https://github.com/hoodfigga/RubberAV\r\n", &mut clean);
        assert!(clean.is_empty(), "benign https bookmark must not alert: {clean:?}");

        let mut rtf_bad = Vec::new();
        analyze_rtf(
            br"{\rtf1\ansi{\object\objautlink{\*\objclass Equation.3}{\*\objdata 4d5a687474703a2f2f3139382e35312e3130302e39}}}",
            &mut rtf_bad,
        );
        assert!(rtf_bad.iter().any(|f| f.rule_id == "RTF.EXPLOIT_OBJECT"));
        let mut rtf_clean = Vec::new();
        analyze_rtf(br"{\rtf1\ansi Hello benign RTF document.}", &mut rtf_clean);
        assert!(rtf_clean.is_empty());
    }
}
