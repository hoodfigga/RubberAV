//! Encrypted Quarantine Vault backed by ChaCha20-Poly1305 AEAD + `redb` metadata.
//! Quarantined threats are stored inert/encrypted at rest (`*.rqv`), verified by AEAD + SHA-256
//! on restore, and support crash-safe rollback and automatic 30-day expiry cleanup.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use redb::{Database, ReadableTable, TableDefinition};

use crate::exclusions::{normalize_path_str, ExclusionStore};
use crate::hardening::{dpapi_protect, dpapi_unprotect, is_dpapi_sealed};
use crate::signatures::{hex_encode, sha256_bytes};
use crate::util::{
    ct_eq, ensure_safe_local_mutation_path, now_epoch_secs, path_matches_prefix,
    unique_temp_sibling, write_atomic_safe, zeroize_bytes,
};
use crate::verdict::Verdict;

const RQV_MAGIC: &[u8; 4] = b"RQV1";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Default 30-day retention window (2,592,000 seconds).
pub const DEFAULT_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

// shortcut: in-memory ChaCha20-Poly1305 caps single quarantined files at 256 MiB; upgrade to chunked STREAM AEAD for multi-GB files.
const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024;

const ITEMS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("quarantine_items");

#[derive(Debug, Clone)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: [u8; 32],
    pub file_size: u64,
    pub quarantined_at: u64,
    pub score: u32,
    pub reason: String,
}

impl QuarantineRecord {
    pub fn sha256_hex(&self) -> String {
        hex_encode(&self.sha256)
    }
}

/// Validates that a quarantine ID contains only strict hex/underscore characters (`[0-9a-fA-F_]`).
/// Prevents `../` path traversal on vault blob lookups and deletions.
pub fn validate_quarantine_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_')
    {
        return Err(format!("Invalid quarantine ID '{id}'"));
    }
    Ok(())
}

pub struct QuarantineVault {
    dir: PathBuf,
    key: [u8; KEY_LEN],
    db: Database,
}

impl Drop for QuarantineVault {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
    }
}

impl QuarantineVault {
    pub fn open(dir: &Path) -> Result<Self, String> {
        ensure_safe_local_mutation_path(dir)?;
        fs::create_dir_all(dir).map_err(|e| format!("Failed to create vault dir: {e}"))?;

        let key = load_or_create_master_key(&dir.join("vault.key"))?;
        let db = Database::create(dir.join("vault.redb"))
            .map_err(|e| format!("Failed to open quarantine DB: {e}"))?;
        let tx = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = tx.open_table(ITEMS_TABLE).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;

        Ok(Self {
            dir: dir.to_path_buf(),
            key,
            db,
        })
    }

    /// Encrypts `source` into the vault, durably commits metadata, and only then removes `source`.
    /// Rolls back vault artifacts if removing the original file fails.
    pub fn quarantine_file(
        &self,
        source: &Path,
        verdict: &Verdict,
    ) -> Result<QuarantineRecord, String> {
        ensure_safe_local_mutation_path(source)?;

        // Prevent self-quarantining files already inside the vault (exact path-boundary check).
        let src_norm = normalize_path_str(&source.to_string_lossy());
        let vault_norm = normalize_path_str(&self.dir.to_string_lossy());
        if path_matches_prefix(&src_norm, &vault_norm) {
            return Err("Refusing to quarantine a file inside the vault directory".to_string());
        }

        // Open with FILE_FLAG_OPEN_REPARSE_POINT and verify metadata on the live handle to close
        // symlink-swap and file-growth TOCTOU between check and read.
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let src_file = opts
            .open(source)
            .map_err(|e| format!("Failed to open '{}': {e}", source.display()))?;
        let handle_meta = src_file
            .metadata()
            .map_err(|e| format!("Cannot inspect '{}': {e}", source.display()))?;
        if handle_meta.file_type().is_symlink() || !handle_meta.is_file() {
            return Err(format!("Refusing to quarantine non-regular/symlink '{}'", source.display()));
        }
        if handle_meta.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err(format!(
                "File '{}' ({} bytes) exceeds quarantine limit ({MAX_QUARANTINE_FILE_BYTES} bytes)",
                source.display(),
                handle_meta.len()
            ));
        }

        let mut plaintext = Vec::with_capacity((handle_meta.len() as usize).min(4 * 1024 * 1024));
        src_file
            .take(MAX_QUARANTINE_FILE_BYTES + 1)
            .read_to_end(&mut plaintext)
            .map_err(|e| format!("Failed to read '{}': {e}", source.display()))?;
        if plaintext.len() as u64 > MAX_QUARANTINE_FILE_BYTES {
            return Err(format!(
                "File '{}' grew beyond quarantine limit ({MAX_QUARANTINE_FILE_BYTES} bytes)",
                source.display()
            ));
        }
        let sha256 = sha256_bytes(&plaintext);
        let file_size = plaintext.len() as u64;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .map_err(|_| "AEAD encryption failed".to_string())?;

        let now = now_epoch_secs();
        let rand_suffix = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let id = format!("{now:08x}_{}", hex_encode(&rand_suffix[..6]));

        let final_blob = self.blob_path(&id);
        let tmp_blob = unique_temp_sibling(&final_blob, "rqv");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_blob)
                .map_err(|e| format!("Failed to create vault blob: {e}"))?;
            f.write_all(RQV_MAGIC).map_err(|e| e.to_string())?;
            f.write_all(nonce.as_slice()).map_err(|e| e.to_string())?;
            f.write_all(&ciphertext).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp_blob, &final_blob)
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_blob);
                format!("Failed to commit vault blob: {e}")
            })?;

        let reason = summarize_verdict(verdict);
        let abs_orig = if source.is_absolute() {
            source.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_default()
                .join(source)
        };
        let record = QuarantineRecord {
            id: id.clone(),
            original_path: abs_orig,
            sha256,
            file_size,
            quarantined_at: now,
            score: verdict.score,
            reason,
        };

        // Commit metadata durably BEFORE deleting original file.
        if let Err(e) = self.insert_record(&record) {
            let _ = fs::remove_file(&final_blob);
            return Err(e);
        }

        // Remove original file; roll back vault entry if locked or undeletable.
        if let Err(e) = fs::remove_file(source) {
            let _ = self.remove_record(&id);
            let _ = fs::remove_file(&final_blob);
            return Err(format!(
                "Quarantine rolled back because '{}' could not be removed: {e}",
                source.display()
            ));
        }

        Ok(record)
    }

    /// Decrypts, verifies Poly1305 tag + SHA-256 integrity, restores to original path (or override),
    /// and optionally registers an exact SHA-256 exclusion so the restored file is not re-flagged.
    pub fn restore(
        &self,
        id: &str,
        dest_override: Option<&Path>,
        overwrite: bool,
        exclusions: Option<&ExclusionStore>,
        add_exclusion: bool,
    ) -> Result<(PathBuf, QuarantineRecord), String> {
        validate_quarantine_id(id)?;
        let record = self
            .get_record(id)?
            .ok_or_else(|| format!("Quarantine ID '{id}' not found"))?;
        let blob_path = self.blob_path(id);
        let blob = fs::read(&blob_path)
            .map_err(|e| format!("Quarantine blob missing for '{id}': {e}"))?;

        let plaintext = self.decrypt_and_verify(&blob, &record.sha256)?;

        let dest = dest_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| record.original_path.clone());
        ensure_safe_local_mutation_path(&dest)?;
        if dest.exists() && !overwrite {
            return Err(format!(
                "Destination '{}' already exists (use --to <path> to restore elsewhere)",
                dest.display()
            ));
        }

        write_atomic_safe(&dest, &plaintext, "restore", overwrite)?;

        if add_exclusion
            && let Some(store) = exclusions {
                let note = format!("restored from quarantine {id}");
                store.add_hash(record.sha256, &note)?;
            }

        self.remove_record(id)?;
        let _ = fs::remove_file(&blob_path);
        Ok((dest, record))
    }

    pub fn delete(&self, id: &str) -> Result<bool, String> {
        validate_quarantine_id(id)?;
        let existed = self.remove_record(id)?;
        let blob_path = self.blob_path(id);
        if blob_path.exists() {
            fs::remove_file(&blob_path).map_err(|e| format!("Failed to remove vault blob: {e}"))?;
        }
        Ok(existed)
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = tx.open_table(ITEMS_TABLE).map_err(|e| e.to_string())?;
        let mut records = Vec::new();
        for item in tbl.iter().map_err(|e| e.to_string())? {
            let (k, v) = item.map_err(|e| e.to_string())?;
            if let Some(rec) = decode_record(k.value(), v.value()) {
                records.push(rec);
            }
        }
        records.sort_by_key(|r| std::cmp::Reverse(r.quarantined_at));
        Ok(records)
    }

    pub fn purge_expired(&self, max_age_secs: u64) -> Result<usize, String> {
        let now = now_epoch_secs();
        let records = self.list()?;
        let mut purged = 0usize;
        for rec in records {
            if now.saturating_sub(rec.quarantined_at) >= max_age_secs {
                self.delete(&rec.id)?;
                purged += 1;
            }
        }
        Ok(purged)
    }

    pub fn blob_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.rqv"))
    }

    fn decrypt_and_verify(&self, blob: &[u8], expected_sha256: &[u8; 32]) -> Result<Vec<u8>, String> {
        if blob.len() < RQV_MAGIC.len() + NONCE_LEN + 16 || &blob[0..4] != RQV_MAGIC {
            return Err("Quarantine blob header is corrupted or unrecognized".to_string());
        }
        let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
        let ciphertext = &blob[4 + NONCE_LEN..];
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| "Quarantine AEAD authentication failed (blob tampered or wrong key)".to_string())?;
        let actual_sha = sha256_bytes(&plaintext);
        if !ct_eq(&actual_sha, expected_sha256) {
            return Err("Decrypted payload SHA-256 mismatch".to_string());
        }
        Ok(plaintext)
    }

    fn insert_record(&self, rec: &QuarantineRecord) -> Result<(), String> {
        let encoded = encode_record(rec);
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(ITEMS_TABLE).map_err(|e| e.to_string())?;
            tbl.insert(rec.id.as_str(), encoded.as_slice())
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn get_record(&self, id: &str) -> Result<Option<QuarantineRecord>, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = tx.open_table(ITEMS_TABLE).map_err(|e| e.to_string())?;
        let guard = tbl.get(id).map_err(|e| e.to_string())?;
        Ok(guard.and_then(|g| decode_record(id, g.value())))
    }

    fn remove_record(&self, id: &str) -> Result<bool, String> {
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        let existed = {
            let mut tbl = tx.open_table(ITEMS_TABLE).map_err(|e| e.to_string())?;
            tbl.remove(id).map_err(|e| e.to_string())?.is_some()
        };
        tx.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }
}

fn load_or_create_master_key(key_path: &Path) -> Result<[u8; KEY_LEN], String> {
    if key_path.exists() {
        let raw = fs::read(key_path).map_err(|e| format!("Failed to read vault.key: {e}"))?;
        let mut plain = if is_dpapi_sealed(&raw) {
            dpapi_unprotect(&raw)?
        } else if raw.len() == KEY_LEN {
            // Migrate legacy unsealed key cleanly to DPAPI on first open.
            if let Ok(sealed) = dpapi_protect(&raw) {
                let _ = write_atomic_safe(key_path, &sealed, "vkey", true);
            }
            raw
        } else {
            return Err("Corrupted vault.key length".to_string());
        };
        if plain.len() != KEY_LEN {
            zeroize_bytes(&mut plain);
            return Err("Corrupted decrypted vault.key length".to_string());
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&plain);
        zeroize_bytes(&mut plain);
        return Ok(key);
    }

    let generated = ChaCha20Poly1305::generate_key(&mut OsRng);
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(generated.as_slice());

    let sealed = dpapi_protect(&key)?;
    if let Err(e) = write_atomic_safe(key_path, &sealed, "vkey", true) {
        zeroize_bytes(&mut key);
        return Err(format!("Failed to save vault.key: {e}"));
    }
    Ok(key)
}

fn summarize_verdict(verdict: &Verdict) -> String {
    if verdict.findings.is_empty() {
        return format!("Manual/score={}", verdict.score);
    }
    verdict
        .findings
        .iter()
        .take(4)
        .map(|f| f.rule_id.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn encode_record(rec: &QuarantineRecord) -> Vec<u8> {
    let path_str = rec.original_path.to_string_lossy();
    let path_bytes = path_str.as_bytes();
    let reason_bytes = rec.reason.as_bytes();

    // [sha256:32][file_size:8][quarantined_at:8][score:4][path_len:2][path][reason_len:2][reason]
    let mut out = Vec::with_capacity(56 + path_bytes.len() + reason_bytes.len());
    out.extend_from_slice(&rec.sha256);
    out.extend_from_slice(&rec.file_size.to_le_bytes());
    out.extend_from_slice(&rec.quarantined_at.to_le_bytes());
    out.extend_from_slice(&rec.score.to_le_bytes());
    let plen = path_bytes.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&plen.to_le_bytes());
    out.extend_from_slice(&path_bytes[..plen as usize]);
    let rlen = reason_bytes.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&rlen.to_le_bytes());
    out.extend_from_slice(&reason_bytes[..rlen as usize]);
    out
}

fn decode_record(id: &str, data: &[u8]) -> Option<QuarantineRecord> {
    if data.len() < 56 {
        return None;
    }
    let sha256: [u8; 32] = data[0..32].try_into().ok()?;
    let file_size = u64::from_le_bytes(data[32..40].try_into().ok()?);
    let quarantined_at = u64::from_le_bytes(data[40..48].try_into().ok()?);
    let score = u32::from_le_bytes(data[48..52].try_into().ok()?);
    let plen = u16::from_le_bytes(data[52..54].try_into().ok()?) as usize;
    let mut off = 54;
    if off + plen + 2 > data.len() {
        return None;
    }
    let original_path = PathBuf::from(String::from_utf8_lossy(&data[off..off + plen]).into_owned());
    off += plen;
    let rlen = u16::from_le_bytes(data[off..off + 2].try_into().ok()?) as usize;
    off += 2;
    if off + rlen > data.len() {
        return None;
    }
    let reason = String::from_utf8_lossy(&data[off..off + rlen]).into_owned();
    Some(QuarantineRecord {
        id: id.to_string(),
        original_path,
        sha256,
        file_size,
        quarantined_at,
        score,
        reason,
    })
}
