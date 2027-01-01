//! Pure-Rust, zero-unsafe, read-only in-memory ZIP & GZIP inspection engine (`flate2` only).
//! Replaces external extraction crates to eliminate extraction/symlink/AES CVE classes while
//! enforcing strict recursion depth, entry count, uncompressed byte caps, zip-bomb ratio checks,
//! and dual-header ZIP Cloaking (`ARCHIVE.ZIP_CLOAKING`) detection.

use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::{DeflateDecoder, GzDecoder};

use crate::scanner::{ScanConfig, ScanEngine};
use crate::util::{read_u16_le, read_u32_le, read_u64_le};
use crate::verdict::{Category, Finding};

/// Locates the ZIP End of Central Directory (EOCD) record across the full 64 KiB ZIP comment window.
fn find_zip_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_eocd = data.len().saturating_sub(22 + 65535);
    (min_eocd..=data.len() - 22)
        .rev()
        .find(|&i| {
            &data[i..i + 4] == b"PK\x05\x06"
                && (read_u16(data, i + 20) as usize) == data.len() - (i + 22)
        })
        // Fallback for polyglot / trailing-overlay ZIPs that append junk after EOCD.
        .or_else(|| {
            (min_eocd..=data.len() - 22).rev().find(|&i| {
                &data[i..i + 4] == b"PK\x05\x06"
                    && (read_u32(data, i + 16) as usize)
                        .checked_add(read_u32(data, i + 12) as usize)
                        .is_some_and(|end| end <= i)
            })
        })
}

pub fn looks_like_zip(data: &[u8]) -> bool {
    if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
        return true;
    }
    // Also detect polyglot / prepended-header ZIPs (e.g. GIF89a + ZIP) across the full 64 KiB EOCD window.
    let Some(eocd) = find_zip_eocd(data) else {
        return false;
    };
    let cd_sz = read_u32(data, eocd + 12) as usize;
    let cd_off = read_u32(data, eocd + 16) as usize;
    cd_sz >= 46
        && eocd
            .checked_sub(cd_sz)
            .is_some_and(|actual_cd| {
                actual_cd >= cd_off
                    && actual_cd.checked_add(4).is_some_and(|end| end <= data.len())
                    && &data[actual_cd..actual_cd + 4] == b"PK\x01\x02"
            })
}

pub fn looks_like_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B
}

#[derive(Debug, Clone)]
pub(crate) struct ZipEntryInfo {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub data_start: usize,
    pub data_end: usize,
    pub is_dir: bool,
    pub cloaked_name_mismatch: bool,
}

/// Parses Central Directory + validates every Local File Header in memory (no filesystem extraction).
/// Returns `(total_declared_entries, parsed_entries_up_to_max)`.
pub(crate) fn parse_zip_directory(data: &[u8], max_entries: usize) -> Option<(usize, Vec<ZipEntryInfo>)> {
    let eocd_pos = find_zip_eocd(data)?;

    let mut total_entries = read_u16(data, eocd_pos + 10) as u64;
    let mut cd_size = read_u32(data, eocd_pos + 12) as u64;
    let mut cd_offset = read_u32(data, eocd_pos + 16) as u64;

    // Handle ZIP64 End of Central Directory Locator (`PK\x06\x07`) if present.
    if (total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_pos >= 20
        && &data[eocd_pos - 20..eocd_pos - 16] == b"PK\x06\x07"
    {
        let z64_off = read_u64(data, eocd_pos - 12) as usize;
        if z64_off.checked_add(56).is_some_and(|e| e <= data.len())
            && &data[z64_off..z64_off + 4] == b"PK\x06\x06"
        {
            total_entries = read_u64(data, z64_off + 32);
            cd_size = read_u64(data, z64_off + 40);
            cd_offset = read_u64(data, z64_off + 48);
        }
    }

    let cd_sz_usize = usize::try_from(cd_size).ok()?;
    let mut cd_start = usize::try_from(cd_offset).ok()?;
    let mut base_delta = 0usize;
    // Support prepended-prefix polyglot ZIPs (e.g. GIF/JPEG/SFX + ZIP) where actual CD is shifted by prefix length.
    if cd_start.checked_add(4).is_none_or(|e| e > data.len()) || &data[cd_start..cd_start + 4] != b"PK\x01\x02" {
        if let Some(actual_cd) = eocd_pos.checked_sub(cd_sz_usize)
            && actual_cd >= cd_start
            && actual_cd.checked_add(4).is_some_and(|e| e <= data.len())
            && &data[actual_cd..actual_cd + 4] == b"PK\x01\x02"
        {
            base_delta = actual_cd - cd_start;
            cd_start = actual_cd;
        } else {
            return None;
        }
    }
    let cd_end = cd_start.checked_add(cd_sz_usize)?.min(data.len());
    if cd_start >= data.len() {
        return None;
    }

    let limit = (total_entries as usize).min(max_entries);
    let mut entries = Vec::with_capacity(limit.min(256));
    let mut off = cd_start;

    while entries.len() < limit && off.checked_add(46).is_some_and(|e| e <= cd_end) {
        if &data[off..off + 4] != b"PK\x01\x02" {
            break;
        }
        let method = read_u16(data, off + 10);
        let mut comp_sz = read_u32(data, off + 20) as u64;
        let mut uncomp_sz = read_u32(data, off + 24) as u64;
        let name_len = read_u16(data, off + 28) as usize;
        let extra_len = read_u16(data, off + 30) as usize;
        let comment_len = read_u16(data, off + 32) as usize;
        let mut lfh_off = read_u32(data, off + 42) as u64;

        let name_start = off + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        let Some(extra_end) = name_end.checked_add(extra_len) else {
            break;
        };
        let Some(next_off) = extra_end.checked_add(comment_len) else {
            break;
        };
        if next_off > cd_end {
            break;
        }

        let cd_name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        if uncomp_sz == 0xFFFF_FFFF || comp_sz == 0xFFFF_FFFF || lfh_off == 0xFFFF_FFFF {
            parse_zip64_extra(
                &data[name_end..extra_end],
                &mut uncomp_sz,
                &mut comp_sz,
                &mut lfh_off,
            );
        }

        let lfh = usize::try_from(lfh_off).ok().and_then(|o| o.checked_add(base_delta));
        if let Some(l_off) = lfh
            && l_off.checked_add(30).is_some_and(|e| e <= data.len())
            && &data[l_off..l_off + 4] == b"PK\x03\x04"
        {
            let l_name_len = read_u16(data, l_off + 26) as usize;
            let l_extra_len = read_u16(data, l_off + 28) as usize;
            if let Some(l_name_end) = l_off.checked_add(30).and_then(|s| s.checked_add(l_name_len))
                && let Some(data_start) = l_name_end.checked_add(l_extra_len)
                && data_start <= data.len()
            {
                let lfh_name = String::from_utf8_lossy(&data[l_off + 30..l_name_end]);
                let cloaked = !lfh_name.is_empty() && lfh_name != cd_name;
                let comp_usize = usize::try_from(comp_sz).unwrap_or(usize::MAX);
                let data_end = data_start.saturating_add(comp_usize).min(data.len());
                let is_dir = cd_name.ends_with('/') || cd_name.ends_with('\\');
                entries.push(ZipEntryInfo {
                    name: cd_name,
                    method,
                    compressed_size: comp_sz,
                    uncompressed_size: uncomp_sz,
                    data_start,
                    data_end,
                    is_dir,
                    cloaked_name_mismatch: cloaked,
                });
            }
        }
        off = next_off;
    }

    Some((total_entries as usize, entries))
}

/// Decompresses a single ZIP entry (Stored=0 or Deflate=8) capped strictly at `read_cap + 1` bytes.
pub(crate) fn decompress_zip_entry(
    data: &[u8],
    entry: &ZipEntryInfo,
    read_cap: u64,
) -> Option<Vec<u8>> {
    let raw = data.get(entry.data_start..entry.data_end)?;
    let cap_plus = read_cap.saturating_add(1);
    match entry.method {
        0 => {
            let take = (raw.len() as u64).min(cap_plus) as usize;
            Some(raw[..take].to_vec())
        }
        8 => {
            let prealloc = (entry.uncompressed_size.min(read_cap) as usize).min(256 * 1024);
            let mut out = Vec::with_capacity(prealloc);
            let dec = DeflateDecoder::new(Cursor::new(raw));
            dec.take(cap_plus).read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

/// Guardrailed recursive ZIP inspection: strictly bounds depth, entries, bytes, and expansion ratio.
pub fn scan_zip_bytes(
    engine: &ScanEngine,
    container_label: &str,
    data: &[u8],
    depth: usize,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if depth >= cfg.max_archive_depth {
        out.push(Finding::new(
            "ARCHIVE.MAX_DEPTH",
            Category::ArchiveGuard,
            20,
            format!(
                "{container_label}: archive nesting exceeded max depth ({})",
                cfg.max_archive_depth
            ),
        ));
        return;
    }

    let Some((count, entries)) = parse_zip_directory(data, cfg.max_archive_entries) else {
        return;
    };

    if count > cfg.max_archive_entries {
        out.push(Finding::new(
            "ARCHIVE.EXCESSIVE_ENTRIES",
            Category::ArchiveGuard,
            35,
            format!(
                "{container_label}: archive contains {count} entries (limit {})",
                cfg.max_archive_entries
            ),
        ));
    }

    let mut total_unpacked: u64 = 0;

    for entry in &entries {
        if entry.cloaked_name_mismatch {
            out.push(
                Finding::new(
                    "ARCHIVE.ZIP_CLOAKING",
                    Category::ArchiveGuard,
                    60,
                    format!(
                        "{container_label}::{}: Local File Header filename disagrees with Central Directory (ZIP cloaking evasion)",
                        entry.name
                    ),
                )
                .with_mitre("T1027"),
            );
        }
        if entry.is_dir {
            continue;
        }

        let compressed = entry.compressed_size.max(1);
        let declared_uncompressed = entry.uncompressed_size;

        // Pre-check declared compression ratio for classic zip bombs before allocating.
        if declared_uncompressed >= 1024 * 1024 {
            let ratio = declared_uncompressed as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{}: zip bomb detected (declared ratio {ratio:.1}x, {declared_uncompressed} B from {compressed} B)",
                        entry.name
                    ),
                ));
                return;
            }
        }

        let remaining_total = cfg.max_archive_total_bytes.saturating_sub(total_unpacked);
        if remaining_total == 0 {
            out.push(Finding::new(
                "ARCHIVE.TOTAL_SIZE_LIMIT",
                Category::ArchiveGuard,
                30,
                format!(
                    "{container_label}: total uncompressed archive bytes exceeded limit ({})",
                    cfg.max_archive_total_bytes
                ),
            ));
            return;
        }

        let read_cap = cfg.max_archive_entry_bytes.min(remaining_total);
        let Some(mut buf) = decompress_zip_entry(data, entry, read_cap) else {
            continue;
        };

        let actual_len = buf.len() as u64;
        if actual_len > read_cap {
            let ratio = actual_len as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{}: runaway decompression bomb (ratio >= {ratio:.1}x)",
                        entry.name
                    ),
                ));
                return;
            }
            buf.truncate(read_cap as usize);
        }

        if actual_len >= 1024 * 1024 {
            let ratio = actual_len as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{}: actual expansion ratio {ratio:.1}x exceeds limit",
                        entry.name
                    ),
                ));
                return;
            }
        }

        total_unpacked = total_unpacked.saturating_add(buf.len() as u64);

        let member_label = format!("{container_label}::{}", entry.name);
        let mut inner_findings = Vec::new();
        engine.inspect_buffer(Path::new(&entry.name), &buf, depth + 1, cfg, &mut inner_findings);
        for mut f in inner_findings {
            f.detail = format!("[{member_label}] {}", f.detail);
            out.push(f);
        }
    }
}

/// Guardrailed GZIP inspection with streaming bomb protection.
pub fn scan_gzip_bytes(
    engine: &ScanEngine,
    container_label: &str,
    data: &[u8],
    depth: usize,
    cfg: &ScanConfig,
    out: &mut Vec<Finding>,
) {
    if depth >= cfg.max_archive_depth {
        out.push(Finding::new(
            "ARCHIVE.MAX_DEPTH",
            Category::ArchiveGuard,
            20,
            format!(
                "{container_label}: gzip nesting exceeded max depth ({})",
                cfg.max_archive_depth
            ),
        ));
        return;
    }

    let compressed = (data.len() as u64).max(1);
    let read_cap = cfg.max_archive_entry_bytes;
    let decoder = GzDecoder::new(Cursor::new(data));
    let mut buf = Vec::new();
    if decoder.take(read_cap.saturating_add(1)).read_to_end(&mut buf).is_err() {
        return;
    }

    let actual_len = buf.len() as u64;
    if actual_len >= 1024 * 1024 {
        let ratio = actual_len as f64 / compressed as f64;
        if ratio >= cfg.max_compression_ratio {
            out.push(Finding::new(
                "ARCHIVE.ZIP_BOMB",
                Category::ArchiveGuard,
                75,
                format!("{container_label}: gzip bomb detected (ratio >= {ratio:.1}x)"),
            ));
            return;
        }
    }
    if actual_len > read_cap {
        buf.truncate(read_cap as usize);
    }

    let inner_name = if container_label.len() > 3 && container_label[container_label.len() - 3..].eq_ignore_ascii_case(".gz") {
        &container_label[..container_label.len() - 3]
    } else {
        container_label
    };
    let mut inner_findings = Vec::new();
    engine.inspect_buffer(Path::new(inner_name), &buf, depth + 1, cfg, &mut inner_findings);
    for mut f in inner_findings {
        f.detail = format!("[{container_label}::gzip] {}", f.detail);
        out.push(f);
    }
}

fn parse_zip64_extra(extra: &[u8], uncomp: &mut u64, comp: &mut u64, lfh_off: &mut u64) {
    let mut i = 0usize;
    while i.checked_add(4).is_some_and(|e| e <= extra.len()) {
        let id = read_u16(extra, i);
        let sz = read_u16(extra, i + 2) as usize;
        let Some(end) = i.checked_add(4).and_then(|s| s.checked_add(sz)) else {
            break;
        };
        if end > extra.len() {
            break;
        }
        if id == 0x0001 {
            let mut p = i + 4;
            if *uncomp == 0xFFFF_FFFF && p + 8 <= end {
                *uncomp = read_u64(extra, p);
                p += 8;
            }
            if *comp == 0xFFFF_FFFF && p + 8 <= end {
                *comp = read_u64(extra, p);
                p += 8;
            }
            if *lfh_off == 0xFFFF_FFFF && p + 8 <= end {
                *lfh_off = read_u64(extra, p);
            }
            return;
        }
        i = end;
    }
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    read_u16_le(b, off).unwrap_or(0)
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    read_u32_le(b, off).unwrap_or(0)
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    read_u64_le(b, off).unwrap_or(0)
}
