//! Native Windows Service Control Manager (SCM) integration for running Rubber as `LOCAL SYSTEM`.
//! Supports `status` (non-admin), `install`, `uninstall`, `start`, `stop` (requires Admin),
//! and `run` (invoked by Windows SCM via `StartServiceCtrlDispatcherW`).

use std::path::{Path, PathBuf};

use crate::util::{ensure_safe_local_mutation_path, to_wide_str as to_wide, write_atomic_safe};

pub const SERVICE_NAME: &str = "RubberAV";
pub const SERVICE_DISPLAY_NAME: &str = "RubberAV Antivirus Protection";

/// Machine-wide private data directory for the `LOCAL SYSTEM` Windows Service (`C:\ProgramData\RubberAV`).
pub fn service_data_dir() -> PathBuf {
    std::env::var("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join("RubberAV")
}

/// Read-only-for-users telemetry directory (`C:\ProgramData\RubberAV-Status`).
pub fn service_status_dir() -> PathBuf {
    std::env::var("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join("RubberAV-Status")
}

pub fn service_status_path() -> PathBuf {
    service_status_dir().join("status.txt")
}

/// Compact runtime heartbeat written periodically by the `LOCAL SYSTEM` service and read by the tray UI.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServiceRuntimeStatus {
    pub updated_at: u64,
    pub pid: u32,
    pub files_scanned: u64,
    pub threats_detected: u64,
    pub files_quarantined: u64,
    pub behavior_alerts: u64,
    pub ransomware_alerts: u64,
    pub files_restored: u64,
    pub etw_active: bool,
    pub wfp_rules: usize,
    pub watched_dirs: usize,
    pub ransom_dirs: usize,
}

impl ServiceRuntimeStatus {
    pub fn serialize(&self) -> String {
        format!(
            "updated_at={}\npid={}\nfiles_scanned={}\nthreats_detected={}\nfiles_quarantined={}\nbehavior_alerts={}\nransomware_alerts={}\nfiles_restored={}\netw_active={}\nwfp_rules={}\nwatched_dirs={}\nransom_dirs={}\n",
            self.updated_at, self.pid, self.files_scanned, self.threats_detected,
            self.files_quarantined, self.behavior_alerts, self.ransomware_alerts,
            self.files_restored, usize::from(self.etw_active), self.wfp_rules,
            self.watched_dirs, self.ransom_dirs,
        )
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut s = Self::default();
        let mut seen = false;
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "updated_at" => { s.updated_at = v.parse().ok()?; seen = true; }
                "pid" => s.pid = v.parse().unwrap_or(0),
                "files_scanned" => s.files_scanned = v.parse().unwrap_or(0),
                "threats_detected" => s.threats_detected = v.parse().unwrap_or(0),
                "files_quarantined" => s.files_quarantined = v.parse().unwrap_or(0),
                "behavior_alerts" => s.behavior_alerts = v.parse().unwrap_or(0),
                "ransomware_alerts" => s.ransomware_alerts = v.parse().unwrap_or(0),
                "files_restored" => s.files_restored = v.parse().unwrap_or(0),
                "etw_active" => s.etw_active = v == "1" || v.eq_ignore_ascii_case("true"),
                "wfp_rules" => s.wfp_rules = v.parse().unwrap_or(0),
                "watched_dirs" => s.watched_dirs = v.parse().unwrap_or(0),
                "ransom_dirs" => s.ransom_dirs = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        seen.then_some(s)
    }

    pub fn write_to(&self, path: &Path) -> Result<(), String> {
        write_atomic_safe(path, self.serialize().as_bytes(), "svcst", true)
    }

    pub fn read_from(path: &Path) -> Option<Self> {
        let buf = crate::util::read_file_capped(path, 16 * 1024, true).ok()?;
        Self::parse(&String::from_utf8_lossy(&buf))
    }
}

/// Validates an executable path before passing it into SCM `CreateServiceW(lpBinaryPathName)`.
/// Rejects relative, UNC/device, non-existent, symlinked, or quote/control-character paths.
pub fn validate_service_binary_path(exe_path: &Path) -> Result<(), String> {
    if !exe_path.is_absolute() {
        return Err("Service binary path must be absolute".to_string());
    }
    let raw = exe_path.to_string_lossy();
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        return Err("Service binary path contains disallowed quote or control characters".to_string());
    }
    ensure_safe_local_mutation_path(exe_path)?;
    if !exe_path.is_file() {
        return Err(format!("Service binary does not exist: '{}'", exe_path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStateInfo {
    NotInstalled,
    Stopped,
    Running,
    Pending(u32),
    Unknown(u32),
}

impl ServiceStateInfo {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceStateInfo::NotInstalled => "not installed",
            ServiceStateInfo::Stopped => "stopped",
            ServiceStateInfo::Running => "running",
            ServiceStateInfo::Pending(_) => "pending",
            ServiceStateInfo::Unknown(_) => "unknown",
        }
    }
}

#[cfg(windows)]
pub fn query_service_status() -> Result<ServiceStateInfo, String> {
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(format!(
            "OpenSCManagerW failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    let name_w = to_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        if err == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(ServiceStateInfo::NotInstalled);
        }
        return Err(format!("OpenServiceW failed (Win32 error {err})"));
    }

    let mut status: SERVICE_STATUS = unsafe { zeroed() };
    let ok = unsafe { QueryServiceStatus(svc, &mut status) };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(format!(
            "QueryServiceStatus failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    Ok(match status.dwCurrentState {
        SERVICE_STOPPED => ServiceStateInfo::Stopped,
        SERVICE_RUNNING => ServiceStateInfo::Running,
        s if s == 2 || s == 3 || s == 5 || s == 6 => ServiceStateInfo::Pending(s),
        other => ServiceStateInfo::Unknown(other),
    })
}

#[cfg(not(windows))]
pub fn query_service_status() -> Result<ServiceStateInfo, String> {
    Ok(ServiceStateInfo::NotInstalled)
}

#[cfg(windows)]
pub fn install_service(exe_path: &Path) -> Result<(), String> {
    validate_service_binary_path(exe_path)?;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_EXISTS,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, CreateServiceW,
        OpenSCManagerW, OpenServiceW, SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_CREATE_SERVICE,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_NO_CHANGE, SERVICE_WIN32_OWN_PROCESS,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE) };
    if scm.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err("Administrator privileges required to install the Windows Service".to_string());
        }
        return Err(format!("OpenSCManagerW failed (Win32 error {err})"));
    }

    let bin_cmd = format!("\"{}\" service run", exe_path.display());
    let name_w = to_wide(SERVICE_NAME);
    let disp_w = to_wide(SERVICE_DISPLAY_NAME);
    let bin_w = to_wide(&bin_cmd);

    let mut svc = unsafe {
        CreateServiceW(
            scm,
            name_w.as_ptr(),
            disp_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_w.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(), // LocalSystem account
            null(),
        )
    };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_EXISTS {
            // Upgrade-safe: update existing service binary path and start type in place.
            svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
            if svc.is_null() {
                let oe = unsafe { GetLastError() };
                unsafe { CloseServiceHandle(scm) };
                return Err(format!("OpenServiceW (upgrade) failed (Win32 error {oe})"));
            }
            let ok = unsafe {
                ChangeServiceConfigW(
                    svc,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    disp_w.as_ptr(),
                )
            };
            let _ = SERVICE_NO_CHANGE;
            if ok == 0 {
                let ce = unsafe { GetLastError() };
                unsafe {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                }
                return Err(format!("ChangeServiceConfigW failed (Win32 error {ce})"));
            }
        } else {
            unsafe { CloseServiceHandle(scm) };
            return Err(format!("CreateServiceW failed (Win32 error {err})"));
        }
    }

    // Configure SCM automatic crash-recovery restart (1s delay) for self-healing resilience.
    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 1000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 2000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 },
    ];
    let failure_cfg = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let failure_flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&failure_cfg as *const SERVICE_FAILURE_ACTIONSW).cast(),
        );
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&failure_flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
        );
        let _ = crate::hardening::harden_service_handle_dacl(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn install_service(_exe_path: &Path) -> Result<(), String> {
    Err("Windows Service install requires Windows".to_string())
}

#[cfg(windows)]
fn with_service<T>(
    svc_access: u32,
    admin_hint: Option<&str>,
    f: impl FnOnce(windows_sys::Win32::System::Services::SC_HANDLE) -> Result<T, String>,
) -> Result<T, String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED
            && let Some(msg) = admin_hint
        {
            return Err(msg.to_string());
        }
        return Err(format!("OpenSCManagerW failed (Win32 error {err})"));
    }
    let name_w = to_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), svc_access) };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("OpenServiceW failed (Win32 error {err})"));
    }
    let res = f(svc);
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    res
}

#[cfg(windows)]
pub fn uninstall_service() -> Result<(), String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{DeleteService, SERVICE_ALL_ACCESS};

    let _ = stop_service();
    with_service(
        SERVICE_ALL_ACCESS,
        Some("Administrator privileges required to uninstall the Windows Service"),
        |svc| {
            if unsafe { DeleteService(svc) } == 0 {
                Err(format!("DeleteService failed (Win32 error {})", unsafe { GetLastError() }))
            } else {
                Ok(())
            }
        },
    )
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<(), String> {
    Err("Windows Service uninstall requires Windows".to_string())
}

#[cfg(windows)]
pub fn start_service() -> Result<(), String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{StartServiceW, SERVICE_START};

    with_service(SERVICE_START, None, |svc| {
        if unsafe { StartServiceW(svc, 0, null()) } == 0 {
            Err(format!("StartServiceW failed (Win32 error {})", unsafe { GetLastError() }))
        } else {
            Ok(())
        }
    })
}

#[cfg(not(windows))]
pub fn start_service() -> Result<(), String> {
    Err("Windows Service start requires Windows".to_string())
}

#[cfg(windows)]
pub fn stop_service() -> Result<(), String> {
    use std::mem::zeroed;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_NOT_ACTIVE};
    use windows_sys::Win32::System::Services::{
        ControlService, QueryServiceStatus, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
        SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    };

    with_service(SERVICE_STOP | SERVICE_QUERY_STATUS, None, |svc| {
        let mut status: SERVICE_STATUS = unsafe { zeroed() };
        if unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_SERVICE_NOT_ACTIVE {
                return Ok(());
            }
            return Err(format!("ControlService(STOP) failed (Win32 error {err})"));
        }
        // Wait up to 5s for graceful SERVICE_STOPPED so upgrades never race file locks or crash-restart.
        for _ in 0..50 {
            if status.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            if unsafe { QueryServiceStatus(svc, &mut status) } == 0 {
                break;
            }
        }
        Ok(())
    })
}

#[cfg(not(windows))]
pub fn stop_service() -> Result<(), String> {
    Err("Windows Service stop requires Windows".to_string())
}

/// Entrypoint invoked by Windows SCM when running as `RubberAV`.
#[cfg(windows)]
pub fn run_as_windows_service<F>(worker: F) -> Result<(), String>
where
    F: Fn(&std::sync::atomic::AtomicBool) + Send + Sync + 'static,
{
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    type ServiceWorkerFn = Box<dyn Fn(&AtomicBool) + Send + Sync>;
    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static WORKER_FN: OnceLock<ServiceWorkerFn> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

    let _ = WORKER_FN.set(Box::new(worker));
    STOP_FLAG.store(false, Ordering::SeqCst);

    unsafe fn report_status(h: SERVICE_STATUS_HANDLE, state: u32, controls: u32) {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe { SetServiceStatus(h, &st) };
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            STOP_FLAG.store(true, Ordering::SeqCst);
            if let Some(&h) = STATUS_HANDLE.get() {
                unsafe { report_status(h as SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, 0) };
            }
        }
        0
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let _ = crate::hardening::harden_current_thread_dacl();
        let name_w = to_wide(SERVICE_NAME);
        let h = unsafe { RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(ctrl_handler), null_mut()) };
        if h.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(h as usize);
        unsafe { report_status(h, SERVICE_START_PENDING, 0) };
        unsafe {
            report_status(
                h,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            )
        };
        if let Some(f) = WORKER_FN.get() {
            f(&STOP_FLAG);
        }
        unsafe { report_status(h, SERVICE_STOPPED, 0) };
    }

    let mut name_w = to_wide(SERVICE_NAME);
    let table: [SERVICE_TABLE_ENTRYW; 2] = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (Win32 error {}; this command is meant to be started by Windows SCM)",
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_as_windows_service<F>(_worker: F) -> Result<(), String>
where
    F: Fn(&std::sync::atomic::AtomicBool) + Send + Sync + 'static,
{
    Err("Windows Service runtime requires Windows".to_string())
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn service_runtime_status_round_trips() {
        let st = ServiceRuntimeStatus {
            updated_at: 1_798_700_000,
            pid: 4242,
            files_scanned: 120,
            threats_detected: 2,
            files_quarantined: 2,
            behavior_alerts: 1,
            ransomware_alerts: 0,
            files_restored: 12,
            etw_active: true,
            wfp_rules: 850,
            watched_dirs: 6,
            ransom_dirs: 3,
        };
        let raw = st.serialize();
        assert_eq!(ServiceRuntimeStatus::parse(&raw), Some(st));
    }
}
