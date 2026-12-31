//! Persistent ACID verdict & Authenticode trust cache backed by `redb`.
//! Mirrors the design of NTFS File-ID verdict caching (`vcache.db`) and
//! signed-binary hash caching (`vcerts.db`) without requiring C/SQLite toolchains.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadTransaction, ReadableTableMetadata, TableDefinition};

use crate::signatures::hex_encode;
use crate::trust::{FileIdentity, TrustStatus};
use crate::verdict::{Category, FileKind, Finding, Verdict};

/// Bump whenever detection rules or scoring logic change to invalidate stale cached verdicts.
pub const RULES_VERSION: u32 = 3;

/// Cached Authenticode trust entries expire after 7 days so revoked certs are re-checked.
const CERT_CACHE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

const VERDICTS_TABLE: TableDefinition<&[u8; 12], &[u8]> = TableDefinition::new("verdicts");
const CERT_TRUST_TABLE: TableDefinition<&[u8; 32], &[u8; 9]> = TableDefinition::new("cert_trust");

#[derive(Debug, Clone)]
pub struct CachedVerdictEntry {
    pub identity: FileIdentity,
    pub rules_version: u32,
    pub sha256: [u8; 32],
    pub file_kind: FileKind,
    pub trust: TrustStatus,
    pub score: u32,
    pub findings: Vec<Finding>,
}

pub struct ScanCache {
    db: Database,
}

pub struct CacheReader {
    tx: ReadTransaction,
}

impl ScanCache {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let db = Database::create(path).map_err(|e| e.to_string())?;
        // Ensure tables exist on first creation so read transactions always succeed.
        let write_tx = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = write_tx.open_table(VERDICTS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_tx.open_table(CERT_TRUST_TABLE).map_err(|e| e.to_string())?;
        }
        write_tx.commit().map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    pub fn begin_read(&self) -> Result<CacheReader, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        Ok(CacheReader { tx })
    }

    /// Commits a batch of verdict & cert-trust updates in a single ACID write transaction.
    pub fn commit_batch(
        &self,
        verdicts: &[CachedVerdictEntry],
        certs: &[([u8; 32], TrustStatus)],
    ) -> Result<(), String> {
        if verdicts.is_empty() && certs.is_empty() {
            return Ok(());
        }
        let now = now_epoch_secs();
        let write_tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            if !verdicts.is_empty() {
                let mut tbl = write_tx.open_table(VERDICTS_TABLE).map_err(|e| e.to_string())?;
                for entry in verdicts {
                    let key = entry.identity.key_bytes();
                    let blob = encode_verdict_entry(entry);
                    tbl.insert(&key, blob.as_slice()).map_err(|e| e.to_string())?;
                }
            }
            if !certs.is_empty() {
                let mut tbl = write_tx.open_table(CERT_TRUST_TABLE).map_err(|e| e.to_string())?;
                for &(sha, status) in certs {
                    let mut val = [0u8; 9];
                    val[0] = status as u8;
                    val[1..9].copy_from_slice(&now.to_le_bytes());
                    tbl.insert(&sha, &val).map_err(|e| e.to_string())?;
                }
            }
        }
        write_tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn stats(&self) -> Result<(u64, u64), String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let v_len = tx
            .open_table(VERDICTS_TABLE)
            .map(|t| t.len().unwrap_or(0))
            .unwrap_or(0);
        let c_len = tx
            .open_table(CERT_TRUST_TABLE)
            .map(|t| t.len().unwrap_or(0))
            .unwrap_or(0);
        Ok((v_len, c_len))
    }
}

impl CacheReader {
    /// Looks up a cached verdict by NTFS `(volume_serial, file_index)`.
    /// Returns `Some((Verdict, sha256))` only if `mtime_100ns`, `file_size`, and `expected_rules_version` match.
    pub fn lookup_verdict(
        &self,
        path: &Path,
        id: FileIdentity,
        expected_rules_version: u32,
        elapsed_us: u64,
    ) -> Option<(Verdict, [u8; 32])> {
        let tbl = self.tx.open_table(VERDICTS_TABLE).ok()?;
        let key = id.key_bytes();
        let guard = tbl.get(&key).ok()??;
        let entry = decode_verdict_entry(id, guard.value())?;
        if entry.rules_version != expected_rules_version
            || entry.identity.mtime_100ns != id.mtime_100ns
            || entry.identity.file_size != id.file_size
        {
            return None;
        }
        let sha = entry.sha256;
        let mut verdict = Verdict::from_findings_with_trust(
            path.to_path_buf(),
            id.file_size,
            hex_encode(&sha),
            entry.file_kind,
            entry.trust,
            true,
            entry.findings,
            elapsed_us,
        );
        verdict.score = entry.score;
        verdict.severity = crate::verdict::Severity::from_score(entry.score);
        Some((verdict, sha))
    }

    /// Looks up a cached Authenticode trust verdict by SHA-256 within TTL.
    pub fn lookup_cert_trust(&self, sha256: &[u8; 32]) -> Option<TrustStatus> {
        let tbl = self.tx.open_table(CERT_TRUST_TABLE).ok()?;
        let guard = tbl.get(sha256).ok()??;
        let val = guard.value();
        let ts = u64::from_le_bytes(val[1..9].try_into().ok()?);
        if now_epoch_secs().saturating_sub(ts) > CERT_CACHE_TTL_SECS {
            return None;
        }
        Some(TrustStatus::from_u8(val[0]))
    }
}

fn encode_verdict_entry(e: &CachedVerdictEntry) -> Vec<u8> {
    // Fixed header (59 bytes):
    // [rules_version:4][mtime:8][size:8][sha256:32][kind:1][trust:1][score:4][finding_count:1]
    let mut out = Vec::with_capacity(64 + e.findings.len() * 48);
    out.extend_from_slice(&e.rules_version.to_le_bytes());
    out.extend_from_slice(&e.identity.mtime_100ns.to_le_bytes());
    out.extend_from_slice(&e.identity.file_size.to_le_bytes());
    out.extend_from_slice(&e.sha256);
    out.push(kind_to_u8(e.file_kind));
    out.push(e.trust as u8);
    out.extend_from_slice(&e.score.to_le_bytes());
    let count = e.findings.len().min(32) as u8;
    out.push(count);

    for f in e.findings.iter().take(32) {
        let id_bytes = f.rule_id.as_bytes();
        let det_bytes = f.detail.as_bytes();
        let mitre_bytes = f.mitre.as_deref().unwrap_or("").as_bytes();
        out.push(cat_to_u8(f.category));
        out.extend_from_slice(&f.score.to_le_bytes());
        out.extend_from_slice(&(id_bytes.len().min(255) as u16).to_le_bytes());
        out.extend_from_slice(&id_bytes[..id_bytes.len().min(255)]);
        out.extend_from_slice(&(det_bytes.len().min(512) as u16).to_le_bytes());
        out.extend_from_slice(&det_bytes[..det_bytes.len().min(512)]);
        out.push(mitre_bytes.len().min(32) as u8);
        out.extend_from_slice(&mitre_bytes[..mitre_bytes.len().min(32)]);
    }
    out
}

fn decode_verdict_entry(id: FileIdentity, data: &[u8]) -> Option<CachedVerdictEntry> {
    if data.len() < 59 {
        return None;
    }
    let rules_version = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let mtime_100ns = u64::from_le_bytes(data[4..12].try_into().ok()?);
    let file_size = u64::from_le_bytes(data[12..20].try_into().ok()?);
    let sha256: [u8; 32] = data[20..52].try_into().ok()?;
    let file_kind = kind_from_u8(data[52]);
    let trust = TrustStatus::from_u8(data[53]);
    let score = u32::from_le_bytes(data[54..58].try_into().ok()?);
    let count = data[58] as usize;

    let mut off = 59;
    let mut findings = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 7 > data.len() {
            return None;
        }
        let category = cat_from_u8(data[off]);
        let f_score = u32::from_le_bytes(data[off + 1..off + 5].try_into().ok()?);
        let id_len = u16::from_le_bytes(data[off + 5..off + 7].try_into().ok()?) as usize;
        off += 7;
        if off + id_len + 2 > data.len() {
            return None;
        }
        let rule_id = String::from_utf8_lossy(&data[off..off + id_len]).into_owned();
        off += id_len;
        let det_len = u16::from_le_bytes(data[off..off + 2].try_into().ok()?) as usize;
        off += 2;
        if off + det_len + 1 > data.len() {
            return None;
        }
        let detail = String::from_utf8_lossy(&data[off..off + det_len]).into_owned();
        off += det_len;
        let mitre_len = data[off] as usize;
        off += 1;
        if off + mitre_len > data.len() {
            return None;
        }
        let mitre = if mitre_len > 0 {
            Some(String::from_utf8_lossy(&data[off..off + mitre_len]).into_owned())
        } else {
            None
        };
        off += mitre_len;
        let mut finding = Finding::new(rule_id, category, f_score, detail);
        finding.mitre = mitre;
        findings.push(finding);
    }

    Some(CachedVerdictEntry {
        identity: FileIdentity {
            volume_serial: id.volume_serial,
            file_index: id.file_index,
            mtime_100ns,
            file_size,
        },
        rules_version,
        sha256,
        file_kind,
        trust,
        score,
        findings,
    })
}

fn kind_to_u8(k: FileKind) -> u8 {
    match k {
        FileKind::Pe => 1,
        FileKind::Script => 2,
        FileKind::Zip => 3,
        FileKind::Gzip => 4,
        FileKind::Document => 5,
        FileKind::Lnk => 6,
        FileKind::Pdf => 7,
        FileKind::Html => 8,
        FileKind::Other => 0,
    }
}

fn kind_from_u8(v: u8) -> FileKind {
    match v {
        1 => FileKind::Pe,
        2 => FileKind::Script,
        3 => FileKind::Zip,
        4 => FileKind::Gzip,
        5 => FileKind::Document,
        6 => FileKind::Lnk,
        7 => FileKind::Pdf,
        8 => FileKind::Html,
        _ => FileKind::Other,
    }
}

fn cat_to_u8(c: Category) -> u8 {
    match c {
        Category::Signature => 1,
        Category::PeHeuristic => 2,
        Category::ScriptHeuristic => 3,
        Category::FileSpoof => 4,
        Category::ArchiveGuard => 5,
        Category::TrustCheck => 6,
        Category::Behavior => 7,
        Category::MemoryHeuristic => 8,
    }
}

fn cat_from_u8(v: u8) -> Category {
    match v {
        1 => Category::Signature,
        2 => Category::PeHeuristic,
        3 => Category::ScriptHeuristic,
        4 => Category::FileSpoof,
        5 => Category::ArchiveGuard,
        6 => Category::TrustCheck,
        7 => Category::Behavior,
        8 => Category::MemoryHeuristic,
        _ => Category::Signature,
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
