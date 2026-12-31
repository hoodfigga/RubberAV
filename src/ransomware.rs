//! Step 7: Ransomware Guard — hidden canary tripwires, rapid high-entropy overwrite / mass-rename
//! burst detection, and compressed content-addressed document backups with automatic rollback.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use redb::{Database, ReadableTable, TableDefinition};

use crate::behavior::{is_protected_process, suspend_process};
use crate::exclusions::normalize_path_str;
use crate::pe::shannon_entropy;
use crate::signatures::{hex_encode, sha256_bytes};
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
            burst_window: Duration::from_secs(5),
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
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 || meta.len() > max_file_bytes {
            return Ok(None);
        }
        let data = fs::read(path).map_err(|e| e.to_string())?;
        let sha256 = sha256_bytes(&data);
        let entropy = shannon_entropy(&data);
        let blob_path = self.blob_path(&sha256);

        if !blob_path.exists() {
            let tmp = blob_path.with_extension("gz.tmp");
            {
                let f = File::create(&tmp).map_err(|e| e.to_string())?;
                let mut enc = GzEncoder::new(f, Compression::fast());
                enc.write_all(&data).map_err(|e| e.to_string())?;
                let f = enc.finish().map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
            }
            fs::rename(&tmp, &blob_path).map_err(|e| e.to_string())?;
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
        // Skip restore if file already exists with identical clean SHA-256.
        if let Ok(existing) = fs::read(&entry.original_path) {
            if sha256_bytes(&existing) == entry.sha256 {
                return Ok(false);
            }
        }
        let blob_path = self.blob_path(&entry.sha256);
        let f = File::open(&blob_path)
            .map_err(|e| format!("Backup blob missing for '{}': {e}", entry.original_path.display()))?;
        let mut dec = GzDecoder::new(f);
        let mut plaintext = Vec::with_capacity(entry.file_size as usize);
        dec.read_to_end(&mut plaintext).map_err(|e| e.to_string())?;

        if sha256_bytes(&plaintext) != entry.sha256 {
            return Err(format!(
                "Backup integrity SHA-256 mismatch for '{}'",
                entry.original_path.display()
            ));
        }

        if let Some(parent) = entry.original_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = entry.original_path.with_extension("rubber_rollback.tmp");
        {
            let mut out = File::create(&tmp).map_err(|e| e.to_string())?;
            out.write_all(&plaintext).map_err(|e| e.to_string())?;
            out.sync_all().map_err(|e| e.to_string())?;
        }
        if entry.original_path.exists() {
            let _ = fs::remove_file(&entry.original_path);
        }
        fs::rename(&tmp, &entry.original_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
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
                if norm != *pref && !norm.starts_with(&format!("{pref}\\")) {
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
                    watch_ransom_dir_windows(&dir_c, stop_event, &stop_c, tx_c, ready_tx);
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
        let internal_rollback_guard = Arc::new(Mutex::new(HashSet::<String>::new()));

        let engine_thread = thread::Builder::new()
            .name("rubber-ransom-engine".to_string())
            .spawn(move || {
                run_ransomware_engine(
                    rx,
                    stop_engine,
                    cfg,
                    vault_engine,
                    initial_index,
                    planted_set,
                    files_backed_up,
                    canaries_planted,
                    internal_rollback_guard,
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

#[allow(clippy::too_many_arguments)]
fn run_ransomware_engine<F>(
    rx: mpsc::Receiver<FsRawEvent>,
    stop_flag: Arc<AtomicBool>,
    cfg: RansomwareConfig,
    vault: Arc<BackupVault>,
    mut index: HashMap<String, BackupEntry>,
    canaries: HashSet<String>,
    files_backed_up: u64,
    canaries_planted: u64,
    _guard: Arc<Mutex<HashSet<String>>>,
    on_alert: F,
) -> RansomwareStats
where
    F: Fn(RansomwareAlert),
{
    let mut stats = RansomwareStats {
        files_backed_up,
        canaries_planted,
        alerts_triggered: 0,
        files_restored: 0,
    };

    let mut entropy_hits: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut rename_hits: VecDeque<(Instant, PathBuf)> = VecDeque::new();
    let mut suspected_ransom_files: HashSet<PathBuf> = HashSet::new();
    let mut last_rollback = Instant::now() - Duration::from_secs(60);
    let mut recently_restored: HashMap<String, Instant> = HashMap::new();

    while !stop_flag.load(Ordering::Relaxed) {
        let ev = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => e,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let now = Instant::now();
        // Prune stale window entries.
        while entropy_hits
            .front()
            .map(|(t, _)| now.duration_since(*t) > cfg.burst_window)
            .unwrap_or(false)
        {
            entropy_hits.pop_front();
        }
        while rename_hits
            .front()
            .map(|(t, _)| now.duration_since(*t) > cfg.burst_window)
            .unwrap_or(false)
        {
            rename_hits.pop_front();
        }
        recently_restored.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(2));

        let path = match &ev {
            FsRawEvent::Added(p)
            | FsRawEvent::Modified(p)
            | FsRawEvent::Removed(p)
            | FsRawEvent::RenamedOld(p)
            | FsRawEvent::RenamedNew(p) => p.clone(),
        };

        // Ignore our own temporary rollback writes and recently restored files.
        let path_str = path.to_string_lossy();
        if path_str.ends_with(".rubber_rollback.tmp") {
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
                FsRawEvent::Modified(_) | FsRawEvent::Added(_) => fs::read(&path)
                    .map(|b| b != CANARY_PAYLOAD)
                    .unwrap_or(true),
                FsRawEvent::RenamedNew(_) => false,
            };
            if tampered {
                let frozen_pids = if cfg.freeze_offenders {
                    freeze_locking_processes(&[path.clone()])
                } else {
                    Vec::new()
                };
                // Re-plant canary cleanly after rollback.
                let (restored, removed) = if cfg.auto_rollback {
                    perform_rollback(&vault, &suspected_ransom_files, &mut recently_restored)
                } else {
                    (Vec::new(), Vec::new())
                };
                let _ = plant_canary_file(&path);
                recently_restored.insert(norm.clone(), Instant::now());
                stats.alerts_triggered += 1;
                stats.files_restored += restored.len() as u64;
                last_rollback = Instant::now();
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

        // 2. Suspicious Rename / Ransomware Extension Detection.
        if let FsRawEvent::RenamedNew(ref new_p) = ev {
            if is_ransomware_extension(new_p) {
                suspected_ransom_files.insert(new_p.clone());
                rename_hits.push_back((now, new_p.clone()));
            }
        }
        if let FsRawEvent::Added(ref new_p) = ev {
            if is_ransomware_extension(new_p) {
                suspected_ransom_files.insert(new_p.clone());
                rename_hits.push_back((now, new_p.clone()));
            }
        }

        // 3. High-Entropy Overwrite Detection on Backed-Up Documents.
        if matches!(ev, FsRawEvent::Modified(_) | FsRawEvent::Added(_)) {
            if let Some(baseline) = index.get(&norm) {
                if let Ok(bytes) = fs::read(&path) {
                    if !bytes.is_empty() {
                        let new_ent = shannon_entropy(&bytes);
                        if baseline.baseline_entropy < 6.2
                            && new_ent >= 7.2
                            && (new_ent - baseline.baseline_entropy) >= 1.5
                        {
                            entropy_hits.push_back((now, path.clone()));
                        } else if new_ent < 6.5 {
                            // Benign low-entropy user edit: keep backup snapshot fresh.
                            if let Ok(Some(updated)) =
                                vault.backup_file(&path, cfg.max_backup_file_bytes)
                            {
                                index.insert(norm.clone(), updated);
                            }
                        }
                    }
                }
            }
        }

        // 4. Evaluate Burst Thresholds.
        let unique_entropy: HashSet<&PathBuf> = entropy_hits.iter().map(|(_, p)| p).collect();
        let unique_renames: HashSet<&PathBuf> = rename_hits.iter().map(|(_, p)| p).collect();

        if unique_entropy.len() >= cfg.burst_threshold
            && now.duration_since(last_rollback) >= Duration::from_secs(1)
        {
            let affected: Vec<PathBuf> = unique_entropy.into_iter().cloned().collect();
            let frozen_pids = if cfg.freeze_offenders {
                freeze_locking_processes(&affected)
            } else {
                Vec::new()
            };
            let (restored, removed) = if cfg.auto_rollback {
                perform_rollback(&vault, &suspected_ransom_files, &mut recently_restored)
            } else {
                (Vec::new(), Vec::new())
            };
            entropy_hits.clear();
            suspected_ransom_files.clear();
            last_rollback = Instant::now();
            stats.alerts_triggered += 1;
            stats.files_restored += restored.len() as u64;

            on_alert(RansomwareAlert {
                timestamp: now_epoch_secs(),
                rule_id: "RANSOM.ENTROPY_BURST".to_string(),
                detail: format!(
                    "{} protected documents rapidly overwritten with high-entropy (encrypted) data within {}s",
                    affected.len(),
                    cfg.burst_window.as_secs()
                ),
                affected_paths: affected,
                restored_files: restored,
                removed_ransom_files: removed,
                frozen_pids,
            });
        } else if unique_renames.len() >= cfg.burst_threshold
            && now.duration_since(last_rollback) >= Duration::from_secs(1)
        {
            let affected: Vec<PathBuf> = unique_renames.into_iter().cloned().collect();
            let frozen_pids = if cfg.freeze_offenders {
                freeze_locking_processes(&affected)
            } else {
                Vec::new()
            };
            let (restored, removed) = if cfg.auto_rollback {
                perform_rollback(&vault, &suspected_ransom_files, &mut recently_restored)
            } else {
                (Vec::new(), Vec::new())
            };
            rename_hits.clear();
            suspected_ransom_files.clear();
            last_rollback = Instant::now();
            stats.alerts_triggered += 1;
            stats.files_restored += restored.len() as u64;

            on_alert(RansomwareAlert {
                timestamp: now_epoch_secs(),
                rule_id: "RANSOM.MASS_RENAME".to_string(),
                detail: format!(
                    "{} files rapidly renamed to ransomware extensions within {}s",
                    affected.len(),
                    cfg.burst_window.as_secs()
                ),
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
        if rf.is_file() && fs::remove_file(rf).is_ok() {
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
    fs::write(path, CANARY_PAYLOAD).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_HIDDEN);
    }
    Ok(())
}

#[cfg(windows)]
fn watch_ransom_dir_windows(
    root: &Path,
    stop_event: usize,
    stop_flag: &AtomicBool,
    tx: mpsc::Sender<FsRawEvent>,
    ready_tx: mpsc::Sender<Result<(), String>>,
) {
    use std::ffi::{c_void, OsString};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
        let _ = ready_tx.send(Err(format!(
            "RansomwareGuard failed to open '{}'",
            root.display()
        )));
        return;
    }

    let io_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if io_event.is_null() {
        unsafe { CloseHandle(dir_handle) };
        let _ = ready_tx.send(Err("CreateEventW failed".to_string()));
        return;
    }

    let mut buf = vec![0u32; 16 * 1024];
    let filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
    let mut signaled_ready = false;

    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(io_event) };
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = io_event;

        let ok = unsafe {
            ReadDirectoryChangesW(
                dir_handle,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<u32>()) as u32,
                1,
                filter,
                null_mut(),
                &mut ov,
                None,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                if !signaled_ready {
                    let _ = ready_tx.send(Err(format!(
                        "ReadDirectoryChangesW failed on '{}' (err {err})",
                        root.display()
                    )));
                }
                break;
            }
        }
        if !signaled_ready {
            signaled_ready = true;
            let _ = ready_tx.send(Ok(()));
        }

        let handles: [HANDLE; 2] = [io_event, stop_event as HANDLE];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 + 1 || stop_flag.load(Ordering::Relaxed) {
            unsafe {
                CancelIoEx(dir_handle, &ov);
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(dir_handle, &ov, &mut dummy, 1);
            }
            break;
        }
        if wait != WAIT_OBJECT_0 {
            break;
        }

        let mut bytes_ret = 0u32;
        if unsafe { GetOverlappedResult(dir_handle, &ov, &mut bytes_ret, 0) } == 0 {
            if unsafe { GetLastError() } == ERROR_NOTIFY_ENUM_DIR {
                continue;
            }
            break;
        }
        if bytes_ret == 0 {
            continue;
        }

        let raw =
            unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, bytes_ret as usize) };
        let mut off = 0usize;
        while off + 12 <= raw.len() {
            let next_off = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
            let action = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap());
            let name_len = u32::from_le_bytes(raw[off + 8..off + 12].try_into().unwrap()) as usize;
            let ns = off + 12;
            let ne = ns.saturating_add(name_len);
            if ne <= raw.len() {
                let u16s: Vec<u16> = raw[ns..ne]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let full = root.join(OsString::from_wide(&u16s));
                let ev = match action {
                    FILE_ACTION_ADDED => Some(FsRawEvent::Added(full)),
                    FILE_ACTION_MODIFIED => Some(FsRawEvent::Modified(full)),
                    FILE_ACTION_REMOVED => Some(FsRawEvent::Removed(full)),
                    FILE_ACTION_RENAMED_OLD_NAME => Some(FsRawEvent::RenamedOld(full)),
                    FILE_ACTION_RENAMED_NEW_NAME => Some(FsRawEvent::RenamedNew(full)),
                    _ => None,
                };
                if let Some(e) = ev {
                    let _ = tx.send(e);
                }
            }
            if next_off == 0 {
                break;
            }
            off = off.saturating_add(next_off);
        }
    }

    unsafe {
        CloseHandle(io_event);
        CloseHandle(dir_handle);
    }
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

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Identifies non-protected processes currently holding open handles to `paths` via Windows Restart
/// Manager (`RmGetList`) so Rubber can freeze an active encryptor before rolling back files.
#[cfg(windows)]
pub fn find_locking_pids(paths: &[PathBuf]) -> Vec<(u32, String)> {
    use std::ffi::OsString;
    use std::mem::zeroed;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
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
    if unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) } != ERROR_SUCCESS
    {
        return Vec::new();
    }

    let wide_paths: Vec<Vec<u16>> = paths
        .iter()
        .take(32)
        .map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    let reg = unsafe {
        RmRegisterResources(
            session_handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            null(),
            0,
            null(),
        )
    };
    if reg != ERROR_SUCCESS {
        unsafe { RmEndSession(session_handle) };
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;
    let st = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            null_mut(),
            &mut reboot_reasons,
        )
    };

    let mut results = Vec::new();
    if st == ERROR_MORE_DATA && needed > 0 {
        let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { zeroed() }; needed as usize];
        count = needed;
        let st2 = unsafe {
            RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
        if st2 == ERROR_SUCCESS {
            for info in infos.iter().take(count as usize) {
                let pid = info.Process.dwProcessId;
                let end = info
                    .strAppName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.strAppName.len());
                let name = OsString::from_wide(&info.strAppName[..end])
                    .to_string_lossy()
                    .into_owned();
                results.push((pid, name));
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

fn freeze_locking_processes(paths: &[PathBuf]) -> Vec<u32> {
    let mut candidates: HashMap<u32, String> = find_locking_pids(paths).into_iter().collect();

    // Fuse Microsoft-Windows-Kernel-File ETW issuing-PID attribution (catches fast-closing ransomware).
    let mut etw_pids = Vec::new();
    for p in paths {
        if let Some(pid) = crate::etw::lookup_recent_file_pid(p, 10) {
            if !candidates.contains_key(&pid) {
                etw_pids.push(pid);
            }
        }
    }
    if !etw_pids.is_empty() {
        if let Ok(procs) = crate::behavior::snapshot_processes() {
            for proc_info in procs {
                if etw_pids.contains(&proc_info.pid) {
                    candidates
                        .entry(proc_info.pid)
                        .or_insert(proc_info.exe_name);
                }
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
