//! Persistent Exclusions Manager backed by `redb`.
//! Supports exact SHA-256 hash exclusions (safest) and boundary-checked path prefix exclusions,
//! with guardrails blocking dangerous drive-root or wildcard exclusions.

use std::collections::HashSet;
use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};

use crate::signatures::hex_encode;
use crate::util::{ensure_safe_local_mutation_path, is_unc_or_device_path, path_matches_prefix};

const HASH_EXCLUSIONS: TableDefinition<&[u8; 32], &str> = TableDefinition::new("hash_exclusions");
const PATH_EXCLUSIONS: TableDefinition<&str, &str> = TableDefinition::new("path_exclusions");

#[derive(Debug, Clone)]
pub struct ExclusionList {
    pub hashes: Vec<(String, String)>,
    pub paths: Vec<(String, String)>,
}

/// Immutable, lock-free snapshot used by parallel scanner worker threads.
#[derive(Debug, Clone, Default)]
pub struct ExclusionSnapshot {
    hashes: HashSet<[u8; 32]>,
    paths: Vec<String>,
}

impl ExclusionSnapshot {
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.paths.is_empty()
    }

    pub fn is_hash_excluded(&self, sha256: &[u8; 32]) -> bool {
        self.hashes.contains(sha256)
    }

    pub fn is_path_excluded(&self, path: &Path) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let norm = normalize_path_str(&path.to_string_lossy());
        self.paths.iter().any(|prefix| path_matches_prefix(&norm, prefix))
    }
}

pub struct ExclusionStore {
    db: Database,
}

impl ExclusionStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        ensure_safe_local_mutation_path(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        let db = Database::create(path).map_err(|e| e.to_string())?;
        let tx = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = tx.open_table(HASH_EXCLUSIONS).map_err(|e| e.to_string())?;
            let _ = tx.open_table(PATH_EXCLUSIONS).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    pub fn add_hash(&self, sha256: [u8; 32], note: &str) -> Result<(), String> {
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(HASH_EXCLUSIONS).map_err(|e| e.to_string())?;
            tbl.insert(&sha256, note).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn add_hash_hex(&self, hex_sha256: &str, note: &str) -> Result<[u8; 32], String> {
        let digest = parse_sha256_hex(hex_sha256)?;
        self.add_hash(digest, note)?;
        Ok(digest)
    }

    pub fn remove_hash(&self, sha256: &[u8; 32]) -> Result<bool, String> {
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        let removed = {
            let mut tbl = tx.open_table(HASH_EXCLUSIONS).map_err(|e| e.to_string())?;
            tbl.remove(sha256).map_err(|e| e.to_string())?.is_some()
        };
        tx.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn add_path(&self, raw_path: &Path, note: &str) -> Result<String, String> {
        let norm = validate_and_normalize_exclusion_path(raw_path)?;
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(PATH_EXCLUSIONS).map_err(|e| e.to_string())?;
            tbl.insert(norm.as_str(), note).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(norm)
    }

    pub fn remove_path(&self, raw_path: &Path) -> Result<bool, String> {
        let norm = normalize_path_str(&raw_path.to_string_lossy());
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        let removed = {
            let mut tbl = tx.open_table(PATH_EXCLUSIONS).map_err(|e| e.to_string())?;
            tbl.remove(norm.as_str()).map_err(|e| e.to_string())?.is_some()
        };
        tx.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn list(&self) -> Result<ExclusionList, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let mut hashes = Vec::new();
        let mut paths = Vec::new();

        let h_tbl = tx.open_table(HASH_EXCLUSIONS).map_err(|e| e.to_string())?;
        for item in h_tbl.iter().map_err(|e| e.to_string())? {
            let (k, v) = item.map_err(|e| e.to_string())?;
            hashes.push((hex_encode(k.value()), v.value().to_string()));
        }

        let p_tbl = tx.open_table(PATH_EXCLUSIONS).map_err(|e| e.to_string())?;
        for item in p_tbl.iter().map_err(|e| e.to_string())? {
            let (k, v) = item.map_err(|e| e.to_string())?;
            paths.push((k.value().to_string(), v.value().to_string()));
        }

        Ok(ExclusionList { hashes, paths })
    }

    pub fn snapshot(&self) -> Result<ExclusionSnapshot, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let mut hashes = HashSet::new();
        let mut paths = Vec::new();

        let h_tbl = tx.open_table(HASH_EXCLUSIONS).map_err(|e| e.to_string())?;
        for item in h_tbl.iter().map_err(|e| e.to_string())? {
            let (k, _) = item.map_err(|e| e.to_string())?;
            hashes.insert(*k.value());
        }

        let p_tbl = tx.open_table(PATH_EXCLUSIONS).map_err(|e| e.to_string())?;
        for item in p_tbl.iter().map_err(|e| e.to_string())? {
            let (k, _) = item.map_err(|e| e.to_string())?;
            paths.push(k.value().to_string());
        }

        Ok(ExclusionSnapshot { hashes, paths })
    }
}

pub fn parse_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "SHA-256 hash must be 64 hex characters (got {})",
            trimmed.len()
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "Invalid hex character in SHA-256".to_string())?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "Invalid hex character in SHA-256".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Blocks wildcards, relative escapes, and drive-root exclusions (e.g. `C:\`, `*`).
fn validate_and_normalize_exclusion_path(path: &Path) -> Result<String, String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err("Exclusion path cannot be empty or contain control characters".to_string());
    }
    if trimmed.contains('*') || trimmed.contains('?') {
        return Err("Wildcard exclusions ('*', '?') are rejected for safety; exclude a specific path or SHA-256".to_string());
    }
    if is_unc_or_device_path(path) || trimmed.starts_with(r"\\?\") {
        return Err("UNC, device, and extended-prefix paths are rejected in exclusions".to_string());
    }
    let raw_after_drive = trimmed.get(2..).unwrap_or(trimmed);
    if raw_after_drive.contains(':') {
        return Err("Alternate data streams (':') are not allowed in exclusion paths".to_string());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let norm = normalize_path_str(&abs.to_string_lossy());
    if norm.split('\\').any(|seg| seg == "..") {
        return Err("Parent traversal ('..') is not allowed in exclusion paths".to_string());
    }

    // Reject drive roots like `c:` or `c:\` and UNC roots like `\\server\share`.
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        // Must contain a subdirectory beyond `X:\` (e.g. `c:\dev`).
        let after_drive = norm.get(2..).unwrap_or("").trim_start_matches('\\');
        if after_drive.is_empty() {
            return Err(format!(
                "Refusing overly broad drive-root exclusion '{norm}'"
            ));
        }
    } else if norm == "\\" || norm == "/" || norm.starts_with("\\\\") && norm.matches('\\').count() < 4 {
        return Err(format!("Refusing overly broad root exclusion '{norm}'"));
    }

    Ok(norm)
}

pub fn normalize_path_str(s: &str) -> String {
    let replaced = s.trim().replace('/', "\\");
    let stripped = replaced
        .strip_prefix(r"\\?\")
        .unwrap_or(&replaced)
        .trim_end_matches('\\');
    stripped.to_ascii_lowercase()
}
