//! Step 7: Ransomware Guard — hidden canary tripwires, rapid high-entropy overwrite / mass-rename
//! burst detection, and compressed content-addressed document backups with automatic rollback.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use redb::{Database, ReadableTable, TableDefinition};

use crate::behavior::{is_protected_process, suspend_process};
use crate::exclusions::normalize_path_str;
use crate::pe::shannon_entropy;
use crate::signatures::{hex_encode, sha256_bytes};
use crate::util::{
    ensure_safe_local_mutation_path, now_epoch_secs, path_matches_prefix, to_wide_path,
    unique_temp_sibling, wide_cstr_to_string, write_atomic_safe,
};
use crate::verdict::json_escape;

const BACKUPS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("doc_backups");

pub const CANARY_NAMES: &[&str] = &["!00_rubber_canary.docx", "~zz_rubber_canary.txt"];
const CANARY_PAYLOAD: &[u8] =
    b"Rubber Anti-Ransomware Canary File. Do not modify or delete this decoy document.\r\n\
      This low-entropy file detects unauthorized bulk encryption or deletion attempts.\r\n";

const PROTECTED_EXTS: &[&str] = &[
    // Office documents, spreadsheets, presentations & notes
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlr", "ppt", "pptx", "pptm", "pps", "pdf",
    "txt", "rtf", "csv", "odt", "ods", "odp", "md", "tex", "wks", "wps", "wpd", "key",
    // Images, vector & design assets
    "jpg", "jpeg", "png", "bmp", "gif", "webp", "tif", "tiff", "ico", "svg", "psd", "ai", "ps",
    // Audio & video
    "mp3", "mp4", "wav", "ogg", "wma", "aif", "mid", "midi", "avi", "mkv", "mov", "flv", "m4v",
    "mpg", "mpeg", "wmv", "3gp", "3g2", "vob",
    // Archives & packages
    "zip", "7z", "rar", "tar", "gz", "arj", "deb", "pkg",
    // Databases & structured data
    "sql", "db", "dbf", "mdb", "sqlite", "sav", "json", "xml", "yaml", "yml", "toml",
    // Source code & scripts
    "rs", "py", "c", "cpp", "h", "hpp", "js", "ts", "jsx", "tsx", "java", "cs", "go", "rb", "php",
    "pl", "sh", "swift", "vb", "asp", "aspx", "jsp", "html", "htm", "css",
];

const RANSOM_EXTS: &[&str] = &[
    "locked", "enc", "encrypted", "crypt", "crypted", "crypto", "locky", "wncry", "wannacry",
    "ryuk", "lockbit", "blackcat", "akira", "conti", "revil", "cerber", "zepto", "dharma",
    "blackbasta", "basta", "play", "rhysida", "medusa", "clop", "ciop", "bianlian", "royal",
    "cactus", "hunters", "8base", "qilin", "dragonforce", "lynx", "safepay",
];

#[derive(Debug, Clone)]
pub struct RansomwareConfig {
    pub protected_dirs: Vec<PathBuf>,
    pub backup_dir: PathBuf,
    pub plant_canaries: bool,
    pub auto_rollback: bool,
    /// When true, uses Windows Restart Manager (`RmGetList`) to identify and suspend offending
    /// non-protected processes holding affected files before rolling back.
    pub freeze_offenders: bool,
    /// Number of high-entropy overwrites or suspicious renames within `burst_window` to trigger.
    pub burst_threshold: usize,
    pub burst_window: Duration,
    /// Maximum size of a single user document copied into the recovery snapshot.
    pub max_backup_file_bytes: u64,
    /// Cap on total snapshot bytes stored per initial sync.
    pub max_total_backup_bytes: u64,
}

impl RansomwareConfig {
    pub fn with_defaults(backup_dir: PathBuf) -> Self {
        Self {
            protected_dirs: default_protected_user_dirs(),
            backup_dir,
            plant_canaries: true,
            auto_rollback: true,
            freeze_offenders: false,
            burst_threshold: 5,
            burst_window: Duration::from_secs(30),
            max_backup_file_bytes: 10 * 1024 * 1024,
            max_total_backup_bytes: 256 * 1024 * 1024,
        }
    }
}

pub fn default_protected_user_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        for sub in ["Documents", "Desktop", "Pictures"] {
            let p = base.join(sub);
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct BackupEntry {
    pub original_path: PathBuf,
    pub sha256: [u8; 32],
    pub file_size: u64,
    pub baseline_entropy: f64,
    pub backed_up_at: u64,
}

#[derive(Debug, Clone)]
pub struct RansomwareAlert {
    pub timestamp: u64,
    pub rule_id: String,
    pub detail: String,
    pub affected_paths: Vec<PathBuf>,
    pub restored_files: Vec<PathBuf>,
    pub removed_ransom_files: Vec<PathBuf>,
    pub frozen_pids: Vec<u32>,
}

impl RansomwareAlert {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"timestamp\":{},\"rule_id\":\"{}\",\"detail\":\"{}\",\"affected_count\":{},\"restored_count\":{},\"removed_ransom_count\":{},\"frozen_pids\":{:?}}}",
            self.timestamp,
            json_escape(&self.rule_id),
            json_escape(&self.detail),
            self.affected_paths.len(),
            self.restored_files.len(),
            self.removed_ransom_files.len(),
            self.frozen_pids,
        )
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RansomwareStats {
    pub files_backed_up: u64,
    pub canaries_planted: u64,
    pub alerts_triggered: u64,
    pub files_restored: u64,
}

/// Content-addressed compressed backup store (`blobs/<sha256>.gz` + `recovery.redb`).
pub struct BackupVault {
    dir: PathBuf,
    blobs_dir: PathBuf,
    db: Database,
}

impl BackupVault {
    pub fn open(dir: &Path) -> Result<Self, String> {
        ensure_safe_local_mutation_path(dir)?;
        let blobs_dir = dir.join("blobs");
        fs::create_dir_all(&blobs_dir).map_err(|e| format!("Failed to create backup dir: {e}"))?;
        let db = Database::create(dir.join("recovery.redb"))
            .map_err(|e| format!("Failed to open recovery DB: {e}"))?;
        let tx = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = tx.open_table(BACKUPS_TABLE).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Self {
            dir: dir.to_path_buf(),
            blobs_dir,
            db,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Snapshots a single document if eligible, returning its BackupEntry.
    pub fn backup_file(&self, path: &Path, max_file_bytes: u64) -> Result<Option<BackupEntry>, String> {
        if ensure_safe_local_mutation_path(path).is_err() {
            return Ok(None);
        }
        // Open with FILE_FLAG_OPEN_REPARSE_POINT and cap read size to close symlink/growth TOCTOU.
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let Ok(file) = opts.open(path) else {
            return Ok(None);
        };
        let Ok(meta) = file.metadata() else {
            return Ok(None);
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 || meta.len() > max_file_bytes {
            return Ok(None);
        }
        let mut data = Vec::with_capacity((meta.len() as usize).min(2 * 1024 * 1024));
        file.take(max_file_bytes.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| e.to_string())?;
        if data.is_empty() || data.len() as u64 > max_file_bytes {
            return Ok(None);
        }
        let sha256 = sha256_bytes(&data);
        let entropy = shannon_entropy(&data);
        let blob_path = self.blob_path(&sha256);

        if !blob_path.exists() {
            let tmp = unique_temp_sibling(&blob_path, "gz");
            {
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                    .map_err(|e| e.to_string())?;
                let mut enc = GzEncoder::new(f, Compression::fast());
                enc.write_all(&data).map_err(|e| e.to_string())?;
                let f = enc.finish().map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
            }
            if let Err(e) = fs::rename(&tmp, &blob_path) {
                let _ = fs::remove_file(&tmp);
                if !blob_path.exists() {
                    return Err(e.to_string());
                }
            }
        }

        let entry = BackupEntry {
            original_path: path.to_path_buf(),
            sha256,
            file_size: data.len() as u64,
            baseline_entropy: entropy,
            backed_up_at: now_epoch_secs(),
        };
        let norm_key = normalize_path_str(&path.to_string_lossy());
        let encoded = encode_backup_entry(&entry);
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(BACKUPS_TABLE).map_err(|e| e.to_string())?;
            tbl.insert(norm_key.as_str(), encoded.as_slice())
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(entry))
    }

    /// Snapshots all eligible protected files under `root` up to `max_total_bytes`.
    pub fn snapshot_dir(
        &self,
        root: &Path,
        max_file_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<(u64, HashMap<String, BackupEntry>), String> {
        let mut total_bytes = 0u64;
        let mut count = 0u64;
        let mut index = HashMap::new();
        let mut stack = vec![root.to_path_buf()];

        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let p = ent.path();
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() && is_protected_document(&p) && !is_canary_path(&p) {
                    let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                    if sz == 0 || sz > max_file_bytes || total_bytes.saturating_add(sz) > max_total_bytes {
                        continue;
                    }
                    if let Ok(Some(be)) = self.backup_file(&p, max_file_bytes) {
                        total_bytes = total_bytes.saturating_add(be.file_size);
                        count += 1;
                        let key = normalize_path_str(&p.to_string_lossy());
                        index.insert(key, be);
                    }
                }
            }
        }
        Ok((count, index))
    }

    pub fn list(&self) -> Result<Vec<BackupEntry>, String> {
        let tx = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = tx.open_table(BACKUPS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| e.to_string())? {
            let (_, v) = item.map_err(|e| e.to_string())?;
            if let Some(entry) = decode_backup_entry(v.value()) {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Restores a single backed-up file if missing or modified (verifies SHA-256).
    pub fn restore_entry(&self, entry: &BackupEntry) -> Result<bool, String> {
        ensure_safe_local_mutation_path(&entry.original_path)?;
        // Skip restore only if existing regular file matches exact size AND clean SHA-256 (OOM-safe).
        if let Ok(meta) = fs::symlink_metadata(&entry.original_path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() == entry.file_size
            && let Ok(f) = File::open(&entry.original_path)
        {
            let mut existing = Vec::with_capacity((entry.file_size as usize).min(4 * 1024 * 1024));
            if f.take(entry.file_size.saturating_add(1)).read_to_end(&mut existing).is_ok()
                && existing.len() as u64 == entry.file_size
                && sha256_bytes(&existing) == entry.sha256
            {
                return Ok(false);
            }
        }
        let blob_path = self.blob_path(&entry.sha256);
        let f = File::open(&blob_path)
            .map_err(|e| format!("Backup blob missing for '{}': {e}", entry.original_path.display()))?;
        let dec = GzDecoder::new(f);
        let mut plaintext = Vec::with_capacity((entry.file_size as usize).min(16 * 1024 * 1024));
        dec.take(entry.file_size.saturating_add(1))
            .read_to_end(&mut plaintext)
            .map_err(|e| e.to_string())?;

        if sha256_bytes(&plaintext) != entry.sha256 {
            return Err(format!(
                "Backup integrity SHA-256 mismatch for '{}'",
                entry.original_path.display()
            ));
        }

        write_atomic_safe(&entry.original_path, &plaintext, "rollback", true)?;
        Ok(true)
    }

    /// Restores all modified or deleted backed-up files (optionally restricted to a directory prefix).
    pub fn rollback_all(&self, prefix_filter: Option<&Path>) -> Result<Vec<PathBuf>, String> {
        let entries = self.list()?;
        let filter_norm = prefix_filter.map(|p| normalize_path_str(&p.to_string_lossy()));
        let mut restored = Vec::new();
        for entry in entries {
            if let Some(ref pref) = filter_norm {
                let norm = normalize_path_str(&entry.original_path.to_string_lossy());
                if !path_matches_prefix(&norm, pref) {
                    continue;
                }
            }
            if let Ok(true) = self.restore_entry(&entry) {
                restored.push(entry.original_path);
            }
        }
        Ok(restored)
    }

    fn blob_path(&self, sha256: &[u8; 32]) -> PathBuf {
        self.blobs_dir.join(format!("{}.gz", hex_encode(sha256)))
    }
}

pub fn is_protected_document(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| PROTECTED_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

pub fn is_ransomware_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| RANSOM_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

pub fn is_canary_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| CANARY_NAMES.iter().any(|c| c.eq_ignore_ascii_case(n)))
        .unwrap_or(false)
}

/// Returns `true` when an already-compressed structured file (OOXML, PDF, PNG, JPEG) loses its
/// required file header magic bytes, catching in-place ransomware encryption of high-entropy docs.
pub fn has_corrupted_structured_magic(path: &Path, bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    match ext.to_ascii_lowercase().as_str() {
        "docx" | "xlsx" | "pptx" | "zip" | "odt" | "ods" | "odp" => !bytes.starts_with(b"PK"),
        "pdf" => !bytes[..bytes.len().min(64)].windows(5).any(|w| w == b"%PDF-"),
        "png" => !bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => !bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        _ => false,
    }
}

/// Detects low-entropy XOR / binary corruption of previously printable text documents
/// (e.g. XOR-0x55 encryption keeps Shannon entropy < 6.0 while destroying whitespace/UTF-8).
pub fn has_corrupted_text_payload(path: &Path, bytes: &[u8]) -> bool {
    if bytes.len() < 256 {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !matches!(
        ext.to_ascii_lowercase().as_str(),
        "txt" | "csv" | "md" | "json" | "xml" | "yaml" | "yml" | "toml" | "ini" | "log"
    ) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(1024)];
    if std::str::from_utf8(sample).is_err() && !sample.starts_with(&[0xFF, 0xFE]) && !sample.starts_with(&[0xFE, 0xFF]) {
        return true;
    }
    let ctrl = sample
        .iter()
        .filter(|&&b| b == 0 || (b < 0x09) || (b > 0x0D && b < 0x20) || b == 0x7F)
        .count();
    let rare_sym_or_ctrl = sample
        .iter()
        .filter(|&&b| {
            b == 0
                || b < 0x09
                || (b > 0x0D && b < 0x20)
                || b == 0x7F
                || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'*' | b';' | b'?' | b'@' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
        .count();
    let has_ws = sample.iter().any(|&b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'));
    let has_nl = sample.contains(&b'\n');
    ctrl * 10 > sample.len() || !has_ws || (!has_nl && rare_sym_or_ctrl * 100 >= sample.len() * 14)
}

#[derive(Debug, Clone)]
enum FsRawEvent {
    Added(PathBuf),
    Modified(PathBuf),
    Removed(PathBuf),
    RenamedOld(PathBuf),
    RenamedNew(PathBuf),
}

pub struct RansomwareGuardHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: usize,
    watcher_threads: Vec<JoinHandle<()>>,
    engine_thread: Option<JoinHandle<RansomwareStats>>,
    planted_canaries: Vec<PathBuf>,
}

impl RansomwareGuardHandle {
    pub fn stop(mut self) -> RansomwareStats {
        let stats = self.shutdown_inner();
        self.cleanup_canaries();
        stats
    }

    fn shutdown_inner(&mut self) -> RansomwareStats {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            use windows_sys::Win32::System::Threading::SetEvent;
            if self.stop_event != 0 {
                SetEvent(self.stop_event as HANDLE);
            }
            for t in self.watcher_threads.drain(..) {
                let _ = t.join();
            }
            if self.stop_event != 0 {
                CloseHandle(self.stop_event as HANDLE);
                self.stop_event = 0;
            }
        }
        self.engine_thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }

    fn cleanup_canaries(&mut self) {
        for c in self.planted_canaries.drain(..) {
            let _ = fs::remove_file(c);
        }
    }
}

impl Drop for RansomwareGuardHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_inner();
        self.cleanup_canaries();
    }
}

pub struct RansomwareGuard;

impl RansomwareGuard {
    pub fn start<F>(
        cfg: RansomwareConfig,
        on_alert: F,
    ) -> Result<(RansomwareGuardHandle, Arc<BackupVault>), String>
    where
        F: Fn(RansomwareAlert) + Send + 'static,
    {
        if cfg.protected_dirs.is_empty() {
            return Err("No valid directories provided for Ransomware Guard".to_string());
        }
        for d in &cfg.protected_dirs {
            if !d.is_dir() {
                return Err(format!("Protected path is not a directory: {}", d.display()));
            }
        }

        let vault = Arc::new(BackupVault::open(&cfg.backup_dir)?);
        let mut initial_index: HashMap<String, BackupEntry> = HashMap::new();
        let mut files_backed_up = 0u64;

        for dir in &cfg.protected_dirs {
            let (cnt, idx) =
                vault.snapshot_dir(dir, cfg.max_backup_file_bytes, cfg.max_total_backup_bytes)?;
            files_backed_up += cnt;
            initial_index.extend(idx);
        }

        let mut planted_canaries = Vec::new();
        if cfg.plant_canaries {
            for dir in &cfg.protected_dirs {
                for &name in CANARY_NAMES {
                    let p = dir.join(name);
                    if plant_canary_file(&p).is_ok() {
                        planted_canaries.push(p);
                    }
                }
            }
        }
        let canaries_planted = planted_canaries.len() as u64;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<FsRawEvent>();

        #[cfg(windows)]
        let stop_event: usize = unsafe {
            use std::ptr::null;
            use windows_sys::Win32::System::Threading::CreateEventW;
            let h = CreateEventW(null(), 1, 0, null());
            if h.is_null() {
                return Err("CreateEventW failed for RansomwareGuard".to_string());
            }
            h as usize
        };

        let mut watcher_threads = Vec::new();
        #[cfg(windows)]
        for dir in &cfg.protected_dirs {
            let dir_c = dir.clone();
            let tx_c = tx.clone();
            let stop_c = Arc::clone(&stop_flag);
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let h = thread::Builder::new()
                .name("rubber-ransom-watch".to_string())
                .spawn(move || {
                    let _ = crate::hardening::harden_current_thread_dacl();
                    use windows_sys::Win32::Storage::FileSystem::{
                        FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
                        FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
                    };
                    crate::watcher::watch_dir_overlapped(
                        &dir_c,
                        true,
                        stop_event,
                        &stop_c,
                        &ready_tx,
                        |action, full| {
                            let ev = match action {
                                FILE_ACTION_ADDED => Some(FsRawEvent::Added(full)),
                                FILE_ACTION_MODIFIED => Some(FsRawEvent::Modified(full)),
                                FILE_ACTION_REMOVED => Some(FsRawEvent::Removed(full)),
                                FILE_ACTION_RENAMED_OLD_NAME => Some(FsRawEvent::RenamedOld(full)),
                                FILE_ACTION_RENAMED_NEW_NAME => Some(FsRawEvent::RenamedNew(full)),
                                _ => None,
                            };
                            if let Some(e) = ev {
                                let _ = tx_c.send(e);
                            }
                        },
                    );
                })
                .map_err(|e| format!("Failed to spawn ransomware watcher: {e}"))?;
            match ready_rx.recv() {
                Ok(Ok(())) => watcher_threads.push(h),
                Ok(Err(e)) => {
                    stop_flag.store(true, Ordering::SeqCst);
                    unsafe {
                        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                        use windows_sys::Win32::System::Threading::SetEvent;
                        SetEvent(stop_event as HANDLE);
                        let _ = h.join();
                        for t in watcher_threads {
                            let _ = t.join();
                        }
                        CloseHandle(stop_event as HANDLE);
                    }
                    return Err(e);
                }
                Err(_) => return Err("Ransomware watcher exited unexpectedly".to_string()),
            }
        }
        drop(tx);

        let vault_engine = Arc::clone(&vault);
        let stop_engine = Arc::clone(&stop_flag);
        let planted_set: HashSet<String> = planted_canaries
            .iter()
            .map(|p| normalize_path_str(&p.to_string_lossy()))
            .collect();

        let engine_thread = thread::Builder::new()
            .name("rubber-ransom-engine".to_string())
            .spawn(move || {
                let _ = crate::hardening::harden_current_thread_dacl();
                run_ransomware_engine(
                    &rx,
                    &stop_engine,
                    &cfg,
                    &vault_engine,
                    initial_index,
                    &planted_set,
                    files_backed_up,
                    canaries_planted,
                    on_alert,
                )
            })
            .map_err(|e| format!("Failed to spawn ransomware engine: {e}"))?;

        Ok((
            RansomwareGuardHandle {
                stop_flag,
                #[cfg(windows)]
                stop_event,
                watcher_threads,
                engine_thread: Some(engine_thread),
                planted_canaries,
            },
            vault,
        ))
    }
}

fn read_bounded_head(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    crate::util::read_file_capped(path, limit, true)
}

#[allow(clippy::too_many_arguments)]
fn run_ransomware_engine<F>(
    rx: &mpsc::Receiver<FsRawEvent>,
    stop_flag: &AtomicBool,
    cfg: &RansomwareConfig,
    vault: &BackupVault,
    mut index: HashMap<String, BackupEntry>,
    canaries: &HashSet<String>,
    files_backed_up: u64,
    canaries_planted: u64,
    on_alert: F,
) -> RansomwareStats
where
    F: Fn(RansomwareAlert),
{
    const MAX_TRACKED_RANSOM_FILES: usize = 2048;
    const MAX_ENTROPY_PROBE_BYTES: u64 = 1024 * 1024;
    let mut stats = RansomwareStats {
        files_backed_up,
        canaries_planted,
        alerts_triggered: 0,
        files_restored: 0,
    };

    let mut entropy_hits: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut rename_hits: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut delete_hits: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut suspected_ransom_files: HashSet<PathBuf> = HashSet::new();
    // Tracks protected docs renamed to arbitrary unseen extensions (e.g. `doc.txt` -> `doc.txt.z9k3x1`)
    // using a bounded queue so concurrent/multi-threaded rename-first ransomware cannot drop matches.
    let mut pending_renames: VecDeque<(Instant, PathBuf, BackupEntry)> = VecDeque::new();
    let mut renamed_targets: HashMap<String, (PathBuf, BackupEntry)> = HashMap::new();
    let mut enrolled_at: HashMap<String, Instant> = HashMap::new();
    let mut live_enrolled_bytes: u64 = index.values().map(|e| e.file_size).sum();
    let mut last_rollback = Instant::now() - Duration::from_secs(60);
    let mut last_rollback_dirs: HashSet<String> = HashSet::new();
    let mut followup_rollback_at: Option<Instant> = None;
    let mut recently_restored: HashMap<String, Instant> = HashMap::new();

    while !stop_flag.load(Ordering::Relaxed) {
        if let Some(due) = followup_rollback_at
            && Instant::now() >= due
        {
            followup_rollback_at = None;
            let (extra_restored, _) =
                perform_rollback(vault, &suspected_ransom_files, &mut recently_restored);
            suspected_ransom_files.clear();
            // Clear trailing burst events from the already-mitigated folder(s).
            for q in [&mut entropy_hits, &mut rename_hits, &mut delete_hits] {
                q.retain(|(_, p)| {
                    let par = p.parent().map(|d| normalize_path_str(&d.to_string_lossy())).unwrap_or_default();
                    !last_rollback_dirs.contains(&par)
                });
            }
            stats.files_restored += extra_restored.len() as u64;
        }
        let ev = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => e,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let now = Instant::now();
        for q in [&mut entropy_hits, &mut rename_hits] {
            while q.front().is_some_and(|(t, _)| now.duration_since(*t) > cfg.burst_window) {
                q.pop_front();
            }
        }
        let delete_window = cfg.burst_window.min(Duration::from_secs(4));
        while delete_hits.front().is_some_and(|(t, _)| now.duration_since(*t) > delete_window) {
            delete_hits.pop_front();
        }
        recently_restored.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(2));
        if enrolled_at.len() > 2048 {
            enrolled_at.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
        }
        while pending_renames.front().is_some_and(|(t, _, _)| now.duration_since(*t) > Duration::from_secs(2)) {
            pending_renames.pop_front();
        }

        let path = match &ev {
            FsRawEvent::Added(p)
            | FsRawEvent::Modified(p)
            | FsRawEvent::Removed(p)
            | FsRawEvent::RenamedOld(p)
            | FsRawEvent::RenamedNew(p) => p.clone(),
        };

        // Ignore our own temporary rollback writes and recently restored files.
        let path_str = path.to_string_lossy();
        if path_str.contains(".rubber_rollback_") && path_str.ends_with(".tmp") {
            continue;
        }
        let norm = normalize_path_str(&path_str);
        if recently_restored.contains_key(&norm) {
            continue;
        }

        // 1. Canary Tripwire Check (highest confidence, zero false positives).
        if canaries.contains(&norm) {
            let tampered = match &ev {
                FsRawEvent::Removed(_) | FsRawEvent::RenamedOld(_) => true,
                FsRawEvent::Modified(_) | FsRawEvent::Added(_) => read_bounded_head(&path, 4096)
                    .map(|b| b != CANARY_PAYLOAD)
                    .unwrap_or(true),
                FsRawEvent::RenamedNew(_) => false,
            };
            if tampered {
                let frozen_pids = if cfg.freeze_offenders {
                    freeze_locking_processes(std::slice::from_ref(&path), &enrolled_at)
                } else {
                    Vec::new()
                };
                let (restored, removed) = if cfg.auto_rollback {
                    perform_rollback(vault, &suspected_ransom_files, &mut recently_restored)
                } else {
                    (Vec::new(), Vec::new())
                };
                let _ = plant_canary_file(&path);
                recently_restored.insert(norm, Instant::now());
                stats.alerts_triggered += 1;
                stats.files_restored += restored.len() as u64;
                last_rollback = Instant::now();
                if cfg.auto_rollback {
                    followup_rollback_at = Some(Instant::now() + Duration::from_millis(600));
                }
                suspected_ransom_files.clear();

                on_alert(RansomwareAlert {
                    timestamp: now_epoch_secs(),
                    rule_id: "RANSOM.CANARY_TRIPPED".to_string(),
                    detail: format!(
                        "Hidden anti-ransomware canary '{}' was modified, renamed, or deleted",
                        path.display()
                    ),
                    affected_paths: vec![path],
                    restored_files: restored,
                    removed_ransom_files: removed,
                    frozen_pids,
                });
                continue;
            }
        }

        // 2. Suspicious Rename / Ransomware Extension Detection (known AND unseen appended extensions).
        if let FsRawEvent::RenamedOld(ref old_p) = ev
            && let Some(entry) = index.get(&norm)
        {
            if pending_renames.len() >= 32 {
                pending_renames.pop_front();
            }
            pending_renames.push_back((now, old_p.clone(), entry.clone()));
        }
        if let FsRawEvent::RenamedNew(ref new_p) = ev
            && !pending_renames.is_empty()
        {
            let new_name = new_p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let match_idx = pending_renames.iter().position(|(_, old_p, _)| {
                let old_name = old_p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                old_p.parent() == new_p.parent()
                    && !old_name.is_empty()
                    && new_name.starts_with(&format!("{old_name}."))
                    && !new_name.ends_with(".tmp")
                    && !new_name.ends_with(".bak")
                    && !new_name.ends_with(".old")
            });
            if let Some(idx) = match_idx
                && let Some((_, old_p, old_entry)) = pending_renames.remove(idx)
            {
                if renamed_targets.len() > MAX_TRACKED_RANSOM_FILES {
                    renamed_targets.clear();
                }
                renamed_targets.insert(norm.clone(), (old_p, old_entry));
                if suspected_ransom_files.len() < MAX_TRACKED_RANSOM_FILES {
                    suspected_ransom_files.insert(new_p.clone());
                }
                rename_hits.push_back((now, new_p.clone()));
            }
        }
        if let FsRawEvent::RenamedNew(ref new_p) | FsRawEvent::Added(ref new_p) = ev
            && is_ransomware_extension(new_p)
        {
            if suspected_ransom_files.len() < MAX_TRACKED_RANSOM_FILES {
                suspected_ransom_files.insert(new_p.clone());
            }
            rename_hits.push_back((now, new_p.clone()));
        }

        // 2b. Rapid Mass-Deletion Wiper Detection (tracks deletion of known backed-up documents).
        if matches!(ev, FsRawEvent::Removed(_)) && index.contains_key(&norm) {
            delete_hits.push_back((now, path.clone()));
        }

        // 3. High-Entropy Overwrite, Magic-Byte Corruption (even low-entropy XOR!), Zero-Byte Truncation,
        //    Text Corruption, Renamed-Target Encryption, & Live Enrollment of Clean New Documents.
        if matches!(ev, FsRawEvent::Modified(_) | FsRawEvent::Added(_)) {
            let tracked = index
                .get(&norm)
                .map(|b| (path.as_path(), b))
                .or_else(|| renamed_targets.get(&norm).map(|(orig_p, b)| (orig_p.as_path(), b)));
            if let Some((orig_path, baseline)) = tracked {
                if let Ok(mut bytes) = read_bounded_head(&path, MAX_ENTROPY_PROBE_BYTES) {
                    if bytes.is_empty() && baseline.file_size >= 64 {
                        // Re-check once after 25ms to distinguish normal truncate-then-write saves from 0-byte wipers.
                        thread::sleep(Duration::from_millis(25));
                        if let Ok(retry) = read_bounded_head(&path, MAX_ENTROPY_PROBE_BYTES) {
                            bytes = retry;
                        }
                    }
                    let truncated_to_zero = bytes.is_empty() && baseline.file_size >= 64;
                    let (entropy_spike, magic_corrupted, text_corrupted, new_ent) = if truncated_to_zero {
                        (false, false, false, 0.0)
                    } else {
                        let e = shannon_entropy(&bytes);
                        let sp = baseline.baseline_entropy < 6.2
                            && e >= 7.2
                            && (e - baseline.baseline_entropy) >= 1.5;
                        let mc = has_corrupted_structured_magic(orig_path, &bytes);
                        let tc = baseline.baseline_entropy < 6.0 && has_corrupted_text_payload(orig_path, &bytes);
                        (sp, mc, tc, e)
                    };
                    if truncated_to_zero || entropy_spike || magic_corrupted || text_corrupted {
                        let parent_norm = path
                            .parent()
                            .map(|p| normalize_path_str(&p.to_string_lossy()))
                            .unwrap_or_default();
                        if cfg.auto_rollback
                            && now.duration_since(last_rollback) < Duration::from_secs(15)
                            && last_rollback_dirs.contains(&parent_norm)
                        {
                            if let Ok(true) = vault.restore_entry(baseline) {
                                recently_restored.insert(norm.clone(), Instant::now());
                                stats.files_restored += 1;
                            }
                        } else {
                            entropy_hits.push_back((now, path.clone()));
                        }
                    } else if index.contains_key(&norm)
                        && new_ent < 6.5
                        && entropy_hits.is_empty()
                        && rename_hits.is_empty()
                        && delete_hits.is_empty()
                        && (now_epoch_secs().saturating_sub(baseline.backed_up_at) >= 30
                            || (now_epoch_secs().saturating_sub(baseline.backed_up_at) <= 2
                                && (bytes.len() as u64) > baseline.file_size))
                        && let Ok(Some(updated)) = vault.backup_file(&path, cfg.max_backup_file_bytes)
                    {
                        index.insert(norm, updated);
                    }
                }
            } else if index.len() < 8192
                && live_enrolled_bytes < cfg.max_total_backup_bytes
                && is_protected_document(&path)
                && !is_canary_path(&path)
                && !is_ransomware_extension(&path)
                && {
                    let par = path.parent().map(|d| normalize_path_str(&d.to_string_lossy())).unwrap_or_default();
                    let dir_busy = entropy_hits
                        .iter()
                        .chain(rename_hits.iter())
                        .chain(delete_hits.iter())
                        .any(|(_, p)| {
                            p.parent().map(|d| normalize_path_str(&d.to_string_lossy())).unwrap_or_default() == par
                        });
                    !dir_busy
                }
                && let Ok(bytes) = read_bounded_head(&path, MAX_ENTROPY_PROBE_BYTES)
                && !bytes.is_empty()
                && !has_corrupted_structured_magic(&path, &bytes)
                && !has_corrupted_text_payload(&path, &bytes)
                && (shannon_entropy(&bytes) < 7.2
                    || matches!(
                        path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref(),
                        Some("docx" | "xlsx" | "pptx" | "pdf" | "png" | "jpg" | "jpeg" | "zip" | "odt" | "ods" | "odp")
                    ))
                && let Ok(Some(new_entry)) = vault.backup_file(&path, cfg.max_backup_file_bytes)
            {
                stats.files_backed_up += 1;
                live_enrolled_bytes = live_enrolled_bytes.saturating_add(new_entry.file_size);
                enrolled_at.insert(norm.clone(), now);
                index.insert(norm, new_entry);
            }
        }

        // 4. Evaluate Burst Thresholds.
        let unique_entropy: HashSet<&PathBuf> = entropy_hits.iter().map(|(_, p)| p).collect();
        let unique_renames: HashSet<&PathBuf> = rename_hits.iter().map(|(_, p)| p).collect();
        let unique_deletes: HashSet<&PathBuf> = delete_hits.iter().map(|(_, p)| p).collect();

        let burst_hit = if unique_entropy.len() >= cfg.burst_threshold
            && now.duration_since(last_rollback) >= Duration::from_secs(1)
        {
            let affected: Vec<PathBuf> = unique_entropy.into_iter().cloned().collect();
            entropy_hits.clear();
            Some((
                "RANSOM.ENTROPY_BURST",
                format!(
                    "{} protected documents rapidly overwritten with encrypted/corrupted data within {}s",
                    affected.len(),
                    cfg.burst_window.as_secs()
                ),
                affected,
            ))
        } else if unique_renames.len() >= cfg.burst_threshold
            && now.duration_since(last_rollback) >= Duration::from_secs(1)
        {
            let affected: Vec<PathBuf> = unique_renames.into_iter().cloned().collect();
            rename_hits.clear();
            Some((
                "RANSOM.MASS_RENAME",
                format!(
                    "{} files rapidly renamed to ransomware extensions within {}s",
                    affected.len(),
                    cfg.burst_window.as_secs()
                ),
                affected,
            ))
        } else if unique_deletes.len() >= cfg.burst_threshold
            && now.duration_since(last_rollback) >= Duration::from_secs(1)
        {
            let affected: Vec<PathBuf> = unique_deletes.into_iter().cloned().collect();
            delete_hits.clear();
            Some((
                "RANSOM.MASS_DELETE_WIPER",
                format!(
                    "{} protected documents rapidly deleted within {}s (wiper behavior)",
                    affected.len(),
                    delete_window.as_secs()
                ),
                affected,
            ))
        } else {
            None
        };

        if let Some((rule_id, detail, affected)) = burst_hit {
            let frozen_pids = if cfg.freeze_offenders {
                freeze_locking_processes(&affected, &enrolled_at)
            } else {
                Vec::new()
            };
            let (restored, removed) = if cfg.auto_rollback {
                perform_rollback(vault, &suspected_ransom_files, &mut recently_restored)
            } else {
                (Vec::new(), Vec::new())
            };
            suspected_ransom_files.clear();
            last_rollback = Instant::now();
            last_rollback_dirs = affected
                .iter()
                .filter_map(|p| p.parent().map(|d| normalize_path_str(&d.to_string_lossy())))
                .collect();
            if cfg.auto_rollback {
                followup_rollback_at = Some(Instant::now() + Duration::from_millis(600));
            }
            stats.alerts_triggered += 1;
            stats.files_restored += restored.len() as u64;
            on_alert(RansomwareAlert {
                timestamp: now_epoch_secs(),
                rule_id: rule_id.to_string(),
                detail,
                affected_paths: affected,
                restored_files: restored,
                removed_ransom_files: removed,
                frozen_pids,
            });
        }
    }

    stats
}

fn perform_rollback(
    vault: &BackupVault,
    suspected_ransom_files: &HashSet<PathBuf>,
    recently_restored: &mut HashMap<String, Instant>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut removed = Vec::new();
    for rf in suspected_ransom_files {
        if ensure_safe_local_mutation_path(rf).is_ok()
            && fs::symlink_metadata(rf)
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false)
            && fs::remove_file(rf).is_ok()
        {
            removed.push(rf.clone());
        }
    }
    let restored = vault.rollback_all(None).unwrap_or_default();
    let now = Instant::now();
    for p in &restored {
        recently_restored.insert(normalize_path_str(&p.to_string_lossy()), now);
    }
    (restored, removed)
}

fn plant_canary_file(path: &Path) -> Result<(), String> {
    ensure_safe_local_mutation_path(path)?;
    fs::write(path, CANARY_PAYLOAD).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
        let wide = to_wide_path(path);
        SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_HIDDEN);
    }
    Ok(())
}

fn encode_backup_entry(e: &BackupEntry) -> Vec<u8> {
    let p_str = e.original_path.to_string_lossy();
    let p_bytes = p_str.as_bytes();
    // [sha256:32][size:8][entropy_bits:8][ts:8][plen:2][path]
    let mut out = Vec::with_capacity(58 + p_bytes.len());
    out.extend_from_slice(&e.sha256);
    out.extend_from_slice(&e.file_size.to_le_bytes());
    out.extend_from_slice(&e.baseline_entropy.to_bits().to_le_bytes());
    out.extend_from_slice(&e.backed_up_at.to_le_bytes());
    let plen = p_bytes.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&plen.to_le_bytes());
    out.extend_from_slice(&p_bytes[..plen as usize]);
    out
}

fn decode_backup_entry(data: &[u8]) -> Option<BackupEntry> {
    if data.len() < 58 {
        return None;
    }
    let sha256: [u8; 32] = data[0..32].try_into().ok()?;
    let file_size = u64::from_le_bytes(data[32..40].try_into().ok()?);
    let baseline_entropy = f64::from_bits(u64::from_le_bytes(data[40..48].try_into().ok()?));
    let backed_up_at = u64::from_le_bytes(data[48..56].try_into().ok()?);
    let plen = u16::from_le_bytes(data[56..58].try_into().ok()?) as usize;
    if 58 + plen > data.len() {
        return None;
    }
    let original_path = PathBuf::from(String::from_utf8_lossy(&data[58..58 + plen]).into_owned());
    Some(BackupEntry {
        original_path,
        sha256,
        file_size,
        baseline_entropy,
        backed_up_at,
    })
}

/// Identifies non-protected processes currently holding open handles to `paths` via Windows Restart
/// Manager (`RmGetList`) so Rubber can freeze an active encryptor before rolling back files.
#[cfg(windows)]
pub fn find_locking_pids(paths: &[PathBuf]) -> Vec<(u32, String)> {
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    if paths.is_empty() {
        return Vec::new();
    }
    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY + 1) as usize];
    if unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) } != ERROR_SUCCESS {
        return Vec::new();
    }

    let wide_paths: Vec<Vec<u16>> = paths.iter().take(32).map(|p| to_wide_path(p)).collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();
    if unsafe { RmRegisterResources(session_handle, ptrs.len() as u32, ptrs.as_ptr(), 0, null(), 0, null()) } != ERROR_SUCCESS {
        unsafe { RmEndSession(session_handle) };
        return Vec::new();
    }

    let (mut needed, mut count, mut reboot) = (0u32, 0u32, 0u32);
    let st = unsafe { RmGetList(session_handle, &mut needed, &mut count, null_mut(), &mut reboot) };
    let mut results = Vec::new();
    if st == ERROR_MORE_DATA && needed > 0 {
        let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { zeroed() }; needed as usize];
        count = needed;
        if unsafe { RmGetList(session_handle, &mut needed, &mut count, infos.as_mut_ptr(), &mut reboot) } == ERROR_SUCCESS {
            for info in infos.iter().take(count as usize) {
                results.push((info.Process.dwProcessId, wide_cstr_to_string(&info.strAppName)));
            }
        }
    }
    unsafe { RmEndSession(session_handle) };
    results
}

#[cfg(not(windows))]
pub fn find_locking_pids(_paths: &[PathBuf]) -> Vec<(u32, String)> {
    Vec::new()
}

fn freeze_locking_processes(paths: &[PathBuf], enrolled_at: &HashMap<String, Instant>) -> Vec<u32> {
    let mut candidates: HashMap<u32, String> = find_locking_pids(paths).into_iter().collect();

    // Fuse Microsoft-Windows-Kernel-File ETW issuing-PID attribution strictly AFTER clean document
    // enrollment (+300ms margin) and requiring >= 3 affected files (or >= 1 for canary tripwire)
    // so an innocent app that saved a clean file shortly before ransomware hit is NEVER frozen.
    let mut etw_counts: HashMap<u32, usize> = HashMap::new();
    let min_hits = if paths.len() >= 3 { 3 } else { 1 };
    for p in paths {
        let norm = normalize_path_str(&p.to_string_lossy());
        let min_time = enrolled_at.get(&norm).map(|&t| t + Duration::from_millis(300));
        if let Some(pid) =
            crate::etw::lookup_recent_file_pid_after(p, Duration::from_secs(3), min_time)
            && !candidates.contains_key(&pid)
        {
            *etw_counts.entry(pid).or_insert(0) += 1;
        }
    }
    let qualified_etw: Vec<u32> = etw_counts
        .into_iter()
        .filter_map(|(pid, cnt)| (cnt >= min_hits).then_some(pid))
        .collect();
    if !qualified_etw.is_empty()
        && let Ok(procs) = crate::behavior::snapshot_processes()
    {
        for proc_info in procs {
            if qualified_etw.contains(&proc_info.pid) {
                candidates
                    .entry(proc_info.pid)
                    .or_insert(proc_info.exe_name);
            }
        }
    }

    let mut frozen = Vec::new();
    for (pid, name) in candidates {
        if !is_protected_process(pid, &name) && suspend_process(pid, &name).is_ok() {
            frozen.push(pid);
        }
    }
    frozen
}

#[cfg(test)]
mod rw_evasion_tests {
    use super::*;

    #[test]
    fn catches_low_entropy_xor_text_corruption_without_fp() {
        let clean = "Quarterly ledger row with normal whitespace and ASCII text.\r\n".repeat(8);
        assert!(!has_corrupted_text_payload(Path::new("ledger.txt"), clean.as_bytes()));
        let xored: Vec<u8> = clean.bytes().map(|b| b ^ 0x55).collect();
        assert!(has_corrupted_text_payload(Path::new("ledger.txt"), &xored));
        assert!(has_corrupted_structured_magic(Path::new("contract.docx"), &xored));
        assert!(has_corrupted_structured_magic(Path::new("statement.pdf"), &xored));
    }
}
