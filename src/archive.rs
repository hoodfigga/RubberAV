use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use zip::ZipArchive;

use crate::scanner::{ScanConfig, ScanEngine};
use crate::verdict::{Category, Finding};

pub fn looks_like_zip(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"PK\x03\x04"
}

pub fn looks_like_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B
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

    let mut archive = match ZipArchive::new(Cursor::new(data)) {
        Ok(a) => a,
        Err(_) => return,
    };

    let count = archive.len();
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
    let limit_entries = count.min(cfg.max_archive_entries);

    for idx in 0..limit_entries {
        let entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.is_dir() {
            continue;
        }

        let entry_name = entry.name().to_string();
        let compressed = entry.compressed_size().max(1);
        let declared_uncompressed = entry.size();

        // Pre-check declared compression ratio for classic zip bombs before allocating.
        if declared_uncompressed >= 1024 * 1024 {
            let ratio = declared_uncompressed as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{entry_name}: zip bomb detected (declared ratio {ratio:.1}x, {declared_uncompressed} B from {compressed} B)"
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
        let mut buf = Vec::with_capacity((declared_uncompressed.min(read_cap) as usize).min(256 * 1024));
        let mut limited = entry.take(read_cap.saturating_add(1));
        if limited.read_to_end(&mut buf).is_err() {
            continue;
        }

        let actual_len = buf.len() as u64;
        if actual_len > read_cap {
            let ratio = actual_len as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{entry_name}: runaway decompression bomb (ratio >= {ratio:.1}x)"
                    ),
                ));
                return;
            }
            buf.truncate(read_cap as usize);
        }

        // Check actual expansion ratio even if header lied about uncompressed size.
        if actual_len >= 1024 * 1024 {
            let ratio = actual_len as f64 / compressed as f64;
            if ratio >= cfg.max_compression_ratio {
                out.push(Finding::new(
                    "ARCHIVE.ZIP_BOMB",
                    Category::ArchiveGuard,
                    75,
                    format!(
                        "{container_label}::{entry_name}: actual expansion ratio {ratio:.1}x exceeds limit"
                    ),
                ));
                return;
            }
        }

        total_unpacked = total_unpacked.saturating_add(buf.len() as u64);

        let member_label = format!("{container_label}::{entry_name}");
        let mut inner_findings = Vec::new();
        engine.inspect_buffer(Path::new(&entry_name), &buf, depth + 1, cfg, &mut inner_findings);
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

    let inner_name = container_label.trim_end_matches(".gz");
    let mut inner_findings = Vec::new();
    engine.inspect_buffer(Path::new(inner_name), &buf, depth + 1, cfg, &mut inner_findings);
    for mut f in inner_findings {
        f.detail = format!("[{container_label}::gzip] {}", f.detail);
        out.push(f);
    }
}
