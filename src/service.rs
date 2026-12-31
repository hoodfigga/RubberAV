//! Native Windows Service Control Manager (SCM) integration for running Rubber as `LOCAL SYSTEM`.
//! Supports `status` (non-admin), `install`, `uninstall`, `start`, `stop` (requires Admin),
//! and `run` (invoked by Windows SCM via `StartServiceCtrlDispatcherW`).

use std::path::Path;

pub const SERVICE_NAME: &str = "RubberAV";
pub const SERVICE_DISPLAY_NAME: &str = "Rubber Antivirus Protection";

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
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, CreateServiceW, OpenSCManagerW, SC_MANAGER_CREATE_SERVICE,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, SERVICE_WIN32_OWN_PROCESS,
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

    let svc = unsafe {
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
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("CreateServiceW failed (Win32 error {err})"));
    }

    unsafe {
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
pub fn uninstall_service() -> Result<(), String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_ALL_ACCESS,
    };

    let _ = stop_service();
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err("Administrator privileges required to uninstall the Windows Service".to_string());
        }
        return Err(format!("OpenSCManagerW failed (Win32 error {err})"));
    }
    let name_w = to_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("OpenServiceW failed (Win32 error {err})"));
    }
    let ok = unsafe { DeleteService(svc) };
    let err = unsafe { GetLastError() };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(format!("DeleteService failed (Win32 error {err})"));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<(), String> {
    Err("Windows Service uninstall requires Windows".to_string())
}

#[cfg(windows)]
pub fn start_service() -> Result<(), String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(format!("OpenSCManagerW failed (Win32 error {})", unsafe { GetLastError() }));
    }
    let name_w = to_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_START) };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("OpenServiceW failed (Win32 error {err})"));
    }
    let ok = unsafe { StartServiceW(svc, 0, null()) };
    let err = unsafe { GetLastError() };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(format!("StartServiceW failed (Win32 error {err})"));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn start_service() -> Result<(), String> {
    Err("Windows Service start requires Windows".to_string())
}

#[cfg(windows)]
pub fn stop_service() -> Result<(), String> {
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_STOP, SERVICE_STATUS, SERVICE_STOP,
    };

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(format!("OpenSCManagerW failed (Win32 error {})", unsafe { GetLastError() }));
    }
    let name_w = to_wide(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_STOP) };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("OpenServiceW failed (Win32 error {err})"));
    }
    let mut status: SERVICE_STATUS = unsafe { zeroed() };
    let ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
    let err = unsafe { GetLastError() };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(format!("ControlService(STOP) failed (Win32 error {err})"));
    }
    Ok(())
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

    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static WORKER_FN: OnceLock<Box<dyn Fn(&AtomicBool) + Send + Sync>> = OnceLock::new();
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

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
