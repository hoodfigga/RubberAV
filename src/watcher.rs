//! Zero-polling Windows Real-Time Filesystem Shield built on overlapped `ReadDirectoryChangesW`.
//! Sleeps in kernel wait state (0% idle CPU), debounces rapid multi-write bursts, retries transient
//! sharing violations, skips internal Rubber data directories, and optionally auto-quarantines threats.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::cache::ScanCache;
use crate::exclusions::normalize_path_str;
use crate::quarantine::QuarantineVault;
use crate::scanner::{ScanConfig, ScanEngine};
use crate::verdict::{Severity, Verdict};

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub paths: Vec<PathBuf>,
    pub recursive: bool,
    /// Quiet period after last write notification before scanning a file.
    pub debounce: Duration,
    /// Automatically isolate `Severity::Malicious` detections into the vault.
    pub auto_quarantine: bool,
    /// Directories to silently ignore (e.g. Rubber's own cache/vault/exclusions dir).
    pub ignore_prefixes: Vec<PathBuf>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            paths: default_watch_paths(),
            recursive: true,
            debounce: Duration::from_millis(150),
            auto_quarantine: false,
            ignore_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ShieldEvent {
    Scanned {
        verdict: Verdict,
        quarantined_id: Option<String>,
    },
    QuarantineError {
        path: PathBuf,
        error: String,
    },
    ScanError {
        path: PathBuf,
        error: String,
    },
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ShieldStats {
    pub raw_events: u64,
    pub files_scanned: u64,
    pub threats_detected: u64,
    pub files_quarantined: u64,
    pub errors: u64,
}

/// High-risk user drop zones monitored by default when `rubber watch` is run without arguments.
pub fn default_watch_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        for sub in ["Downloads", "Desktop"] {
            let p = base.join(sub);
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if startup.is_dir() {
            out.push(startup);
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.is_dir() {
        out.push(tmp);
    }
    out
}

pub struct ShieldHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: usize, // Win32 HANDLE stored as usize for Send
    watcher_threads: Vec<JoinHandle<()>>,
    dispatcher_thread: Option<JoinHandle<ShieldStats>>,
}

impl ShieldHandle {
    /// Signals all kernel watchers to cancel overlapped I/O and joins all threads cleanly.
    pub fn stop(mut self) -> ShieldStats {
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
        #[cfg(not(windows))]
        {
            for t in self.watcher_threads.drain(..) {
                let _ = t.join();
            }
        }

        self.dispatcher_thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for ShieldHandle {
    fn drop(&mut self) {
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
        if let Some(t) = self.dispatcher_thread.take() {
            let _ = t.join();
        }
    }
}

pub struct RealtimeShield;

impl RealtimeShield {
    pub fn start<F>(
        engine: Arc<ScanEngine>,
        scan_cfg: ScanConfig,
        watch_cfg: WatchConfig,
        cache: Option<Arc<ScanCache>>,
        vault: Option<Arc<QuarantineVault>>,
        on_event: F,
    ) -> Result<ShieldHandle, String>
    where
        F: Fn(ShieldEvent) + Send + 'static,
    {
        if watch_cfg.paths.is_empty() {
            return Err("No valid directories provided to watch".to_string());
        }
        for p in &watch_cfg.paths {
            if !p.is_dir() {
                return Err(format!("Watch target is not a directory: {}", p.display()));
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<PathBuf>();

        let ignore_norms: Vec<String> = watch_cfg
            .ignore_prefixes
            .iter()
            .map(|p| normalize_path_str(&p.to_string_lossy()))
            .collect();

        #[cfg(windows)]
        let stop_event: usize = unsafe {
            use std::ptr::null;
            use windows_sys::Win32::System::Threading::CreateEventW;
            // Manual-reset event, initially non-signaled; wakes all watchers simultaneously.
            let h = CreateEventW(null(), 1, 0, null());
            if h.is_null() {
                return Err("CreateEventW failed for shield stop event".to_string());
            }
            h as usize
        };

        let mut watcher_threads = Vec::with_capacity(watch_cfg.paths.len());

        #[cfg(windows)]
        for dir in &watch_cfg.paths {
            let dir_clone = dir.clone();
            let tx_clone = tx.clone();
            let stop_clone = Arc::clone(&stop_flag);
            let recursive = watch_cfg.recursive;
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();

            let handle = thread::Builder::new()
                .name(format!(
                    "rubber-watch-{}",
                    dir_clone
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "root".to_string())
                ))
                .spawn(move || {
                    watch_dir_windows(
                        &dir_clone,
                        recursive,
                        stop_event,
                        &stop_clone,
                        tx_clone,
                        ready_tx,
                    );
                })
                .map_err(|e| format!("Failed to spawn watcher thread: {e}"))?;

            // Wait until ReadDirectoryChangesW is armed so callers don't race initial drops.
            match ready_rx.recv() {
                Ok(Ok(())) => watcher_threads.push(handle),
                Ok(Err(e)) => {
                    stop_flag.store(true, Ordering::SeqCst);
                    unsafe {
                        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                        use windows_sys::Win32::System::Threading::SetEvent;
                        SetEvent(stop_event as HANDLE);
                        let _ = handle.join();
                        for t in watcher_threads {
                            let _ = t.join();
                        }
                        CloseHandle(stop_event as HANDLE);
                    }
                    return Err(e);
                }
                Err(_) => {
                    return Err(format!(
                        "Watcher thread exited unexpectedly for {}",
                        dir.display()
                    ));
                }
            }
        }

        #[cfg(not(windows))]
        {
            return Err("Real-time ReadDirectoryChangesW shield requires Windows".to_string());
        }

        // Drop original sender so dispatcher sees channel close once watchers exit.
        drop(tx);

        let debounce = watch_cfg.debounce;
        let auto_quarantine = watch_cfg.auto_quarantine;
        let stop_disp = Arc::clone(&stop_flag);

        let dispatcher_thread = thread::Builder::new()
            .name("rubber-shield-dispatcher".to_string())
            .spawn(move || {
                run_dispatcher(
                    rx,
                    stop_disp,
                    debounce,
                    auto_quarantine,
                    ignore_norms,
                    engine,
                    scan_cfg,
                    cache,
                    vault,
                    on_event,
                )
            })
            .map_err(|e| format!("Failed to spawn shield dispatcher: {e}"))?;

        Ok(ShieldHandle {
            stop_flag,
            #[cfg(windows)]
            stop_event,
            watcher_threads,
            dispatcher_thread: Some(dispatcher_thread),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn run_dispatcher<F>(
    rx: mpsc::Receiver<PathBuf>,
    stop_flag: Arc<AtomicBool>,
    debounce: Duration,
    auto_quarantine: bool,
    ignore_norms: Vec<String>,
    engine: Arc<ScanEngine>,
    scan_cfg: ScanConfig,
    cache: Option<Arc<ScanCache>>,
    vault: Option<Arc<QuarantineVault>>,
    on_event: F,
) -> ShieldStats
where
    F: Fn(ShieldEvent),
{
    let mut stats = ShieldStats::default();
    // Tracks pending paths with (due_instant, retry_count).
    let mut pending: HashMap<PathBuf, (Instant, u8)> = HashMap::new();
    let tick = Duration::from_millis(25);

    loop {
        // Compute shortest wait until next due item (or sleep up to 200ms if idle).
        let wait = if pending.is_empty() {
            Duration::from_millis(200)
        } else {
            let now = Instant::now();
            pending
                .values()
                .map(|(due, _)| due.saturating_duration_since(now))
                .min()
                .unwrap_or(tick)
                .min(tick)
        };

        match rx.recv_timeout(wait) {
            Ok(path) => {
                stats.raw_events += 1;
                if should_ignore(&path, &ignore_norms) {
                    continue;
                }
                let due = Instant::now() + debounce;
                pending.insert(path, (due, 0));
                // Drain any immediately queued notifications without sleeping.
                while let Ok(more) = rx.try_recv() {
                    stats.raw_events += 1;
                    if !should_ignore(&more, &ignore_norms) {
                        pending.insert(more, (Instant::now() + debounce, 0));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        let now = Instant::now();
        let ready: Vec<(PathBuf, u8)> = pending
            .iter()
            .filter(|(_, (due, _))| *due <= now)
            .map(|(p, (_, retries))| (p.clone(), *retries))
            .collect();

        for (path, retries) in ready {
            pending.remove(&path);
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            // Skip deleted files or directories silently.
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }

            match engine.scan_file_cached(&path, &scan_cfg, cache.as_deref()) {
                Ok(verdict) => {
                    stats.files_scanned += 1;
                    let mut quarantined_id = None;
                    if verdict.severity == Severity::Malicious && !verdict.excluded {
                        stats.threats_detected += 1;
                        if auto_quarantine {
                            if let Some(ref qv) = vault {
                                match qv.quarantine_file(&path, &verdict) {
                                    Ok(rec) => {
                                        stats.files_quarantined += 1;
                                        quarantined_id = Some(rec.id);
                                    }
                                    Err(err) => {
                                        stats.errors += 1;
                                        on_event(ShieldEvent::QuarantineError {
                                            path: path.clone(),
                                            error: err,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    on_event(ShieldEvent::Scanned {
                        verdict,
                        quarantined_id,
                    });
                }
                Err(e) => {
                    // Transient sharing/lock violation while writer is still flushing -> brief retry.
                    let raw = e.raw_os_error().unwrap_or(0);
                    let is_transient = raw == 32 || raw == 33;
                    if is_transient && retries < 3 {
                        let backoff = Duration::from_millis(150u64 << retries);
                        pending.insert(path, (Instant::now() + backoff, retries + 1));
                    } else if raw != 2 && raw != 3 {
                        // Ignore NotFound (2/3) for short-lived temp files.
                        stats.errors += 1;
                        on_event(ShieldEvent::ScanError {
                            path,
                            error: e.to_string(),
                        });
                    }
                }
            }
        }

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
    }

    stats
}

fn should_ignore(path: &Path, ignore_norms: &[String]) -> bool {
    let norm = normalize_path_str(&path.to_string_lossy());
    if ignore_norms.iter().any(|pref| {
        norm == *pref
            || (norm.len() > pref.len()
                && norm.starts_with(pref)
                && norm.as_bytes()[pref.len()] == b'\\')
    }) {
        return true;
    }

    // Skip in-flight browser partial download files; they are scanned immediately on final rename.
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if matches!(
            ext.to_ascii_lowercase().as_str(),
            "crdownload" | "opdownload" | "part" | "partial"
        ) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn watch_dir_windows(
    root: &Path,
    recursive: bool,
    stop_event: usize,
    stop_flag: &AtomicBool,
    tx: mpsc::Sender<PathBuf>,
    ready_tx: mpsc::Sender<Result<(), String>>,
) {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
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
        let err = unsafe { GetLastError() };
        let _ = ready_tx.send(Err(format!(
            "Failed to open watch directory '{}' (Win32 error {err})",
            root.display()
        )));
        return;
    }

    let io_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if io_event.is_null() {
        unsafe { CloseHandle(dir_handle) };
        let _ = ready_tx.send(Err("CreateEventW failed for overlapped I/O".to_string()));
        return;
    }

    // 64 KiB aligned buffer for FILE_NOTIFY_INFORMATION records.
    let mut buf = vec![0u32; 16 * 1024];
    let notify_filter =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
    let watch_subtree = if recursive { 1 } else { 0 };
    let mut signaled_ready = false;

    while !stop_flag.load(Ordering::Relaxed) {
        unsafe { ResetEvent(io_event) };
        let mut overlapped: OVERLAPPED = unsafe { zeroed() };
        overlapped.hEvent = io_event;

        let ok = unsafe {
            ReadDirectoryChangesW(
                dir_handle,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<u32>()) as u32,
                watch_subtree,
                notify_filter,
                null_mut(),
                &mut overlapped,
                None,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                if !signaled_ready {
                    let _ = ready_tx.send(Err(format!(
                        "ReadDirectoryChangesW failed on '{}' (Win32 error {err})",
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
        let wait_res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };

        if wait_res == WAIT_OBJECT_0 + 1 || stop_flag.load(Ordering::Relaxed) {
            unsafe {
                CancelIoEx(dir_handle, &overlapped);
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(dir_handle, &overlapped, &mut dummy, 1);
            }
            break;
        }

        if wait_res != WAIT_OBJECT_0 {
            break;
        }

        let mut bytes_returned = 0u32;
        let res = unsafe { GetOverlappedResult(dir_handle, &overlapped, &mut bytes_returned, 0) };
        if res == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOTIFY_ENUM_DIR {
                // Kernel buffer overflow during massive write storm; keep watching.
                continue;
            }
            break;
        }
        if bytes_returned == 0 {
            continue;
        }

        let raw_bytes = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, bytes_returned as usize)
        };
        parse_notify_records(root, raw_bytes, &tx);
    }

    unsafe {
        CloseHandle(io_event);
        CloseHandle(dir_handle);
    }
}

#[cfg(windows)]
fn parse_notify_records(root: &Path, raw: &[u8], tx: &mpsc::Sender<PathBuf>) {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    };

    let mut offset = 0usize;
    while offset + 12 <= raw.len() {
        let next_entry_offset =
            u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
        let action = u32::from_le_bytes(raw[offset + 4..offset + 8].try_into().unwrap());
        let name_byte_len =
            u32::from_le_bytes(raw[offset + 8..offset + 12].try_into().unwrap()) as usize;

        let name_start = offset + 12;
        let name_end = name_start.saturating_add(name_byte_len);
        if name_end <= raw.len()
            && matches!(
                action,
                FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME
            )
        {
            let mut u16s = Vec::with_capacity(name_byte_len / 2);
            for pair in raw[name_start..name_end].chunks_exact(2) {
                u16s.push(u16::from_le_bytes([pair[0], pair[1]]));
            }
            let rel = OsString::from_wide(&u16s);
            let full = root.join(rel);
            let _ = tx.send(full);
        }

        if next_entry_offset == 0 {
            break;
        }
        offset = offset.saturating_add(next_entry_offset);
    }
}
