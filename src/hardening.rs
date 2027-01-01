//! Step 8: Hardening — Windows DPAPI secret sealing, strict NTFS directory ACLs
//! (Owner/CurrentUser + SYSTEM + Administrators only), and self-binary integrity verification.

use std::fs;
use std::path::Path;

use crate::signatures::{hex_encode, sha256_bytes};
use crate::util::{
    ct_eq, ensure_safe_local_mutation_path, to_wide_path, to_wide_str, write_atomic_safe,
    zeroize_bytes,
};

const DPAPI_MAGIC: &[u8; 4] = b"RDP1";

/// Seals sensitive bytes (such as `vault.key` or integrity manifest) with Windows DPAPI
/// (`CryptProtectData`), scoped to the current Windows account with UI suppressed.
#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob: CRYPT_INTEGER_BLOB = unsafe { zeroed() };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Windows DPAPI CryptProtectData failed".to_string());
    }

    let mut sealed = Vec::with_capacity(DPAPI_MAGIC.len() + out_blob.cbData as usize);
    sealed.extend_from_slice(DPAPI_MAGIC);
    let cipher_slice =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    sealed.extend_from_slice(cipher_slice);
    unsafe { LocalFree(out_blob.pbData as *mut _) };
    Ok(sealed)
}

#[cfg(not(windows))]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(DPAPI_MAGIC.len() + plaintext.len());
    out.extend_from_slice(DPAPI_MAGIC);
    out.extend_from_slice(plaintext);
    Ok(out)
}

/// Unseals DPAPI-protected bytes written by `dpapi_protect`.
#[cfg(windows)]
pub fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    if sealed.len() <= DPAPI_MAGIC.len() || &sealed[0..4] != DPAPI_MAGIC {
        return Err("Missing RDP1 DPAPI magic header".to_string());
    }
    let payload = &sealed[4..];
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: payload.len() as u32,
        pbData: payload.as_ptr() as *mut u8,
    };
    let mut out_blob: CRYPT_INTEGER_BLOB = unsafe { zeroed() };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Windows DPAPI CryptUnprotectData failed".to_string());
    }

    let plain = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let copy = slice.to_vec();
        zeroize_bytes(slice);
        copy
    };
    unsafe { LocalFree(out_blob.pbData as *mut _) };
    Ok(plain)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.len() <= DPAPI_MAGIC.len() || &sealed[0..4] != DPAPI_MAGIC {
        return Err("Missing RDP1 header".to_string());
    }
    Ok(sealed[4..].to_vec())
}

pub fn is_dpapi_sealed(data: &[u8]) -> bool {
    data.len() > DPAPI_MAGIC.len() && &data[0..4] == DPAPI_MAGIC
}

#[cfg(windows)]
fn with_sddl_descriptor<R>(
    sddl: &str,
    f: impl FnOnce(*mut std::ffi::c_void, *mut windows_sys::Win32::Security::ACL) -> Result<R, String>,
) -> Result<R, String> {
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{LocalFree, FALSE, TRUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL};

    let wide_sddl = to_wide_str(sddl);
    let mut sd: *mut c_void = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(wide_sddl.as_ptr(), 1, &mut sd, null_mut())
    };
    if ok == FALSE || sd.is_null() {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
    }

    let mut present = FALSE;
    let mut defaulted = FALSE;
    let mut dacl: *mut ACL = null_mut();
    let got = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let res = if got == FALSE || present != TRUE || dacl.is_null() {
        Err("Failed to extract DACL from SDDL descriptor".to_string())
    } else {
        f(sd, dacl)
    };
    unsafe { LocalFree(sd) };
    res
}

/// Applies a protected NTFS DACL granting Full Control ONLY to SYSTEM, Built-in Administrators,
/// and the current process user SID — stripping inherited `Users` / `Everyone` access.
#[cfg(windows)]
pub fn harden_directory_acl(dir: &Path) -> Result<String, String> {
    let user_sid = current_user_sid_string()?;
    let sddl = if user_sid == "S-1-5-18" {
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string()
    } else {
        format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})")
    };
    apply_dir_sddl(dir, &sddl)?;
    Ok(sddl)
}

/// Hardens a shared status directory so SYSTEM & Admins have Full Control and Authenticated Users
/// have Read-Only access (allows non-admin tray UI to read service telemetry without write access).
#[cfg(windows)]
pub fn harden_readonly_public_dir(dir: &Path) -> Result<(), String> {
    apply_dir_sddl(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)")
}

#[cfg(windows)]
fn apply_dir_sddl(dir: &Path, sddl: &str) -> Result<(), String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    ensure_safe_local_mutation_path(dir)?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    ensure_safe_local_mutation_path(dir)?;
    with_sddl_descriptor(sddl, |_sd, dacl| {
        let mut wide_path = to_wide_path(dir);
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW failed on '{}' (Win32 error {status})",
                dir.display()
            ));
        }
        Ok(())
    })
}

#[cfg(not(windows))]
pub fn harden_directory_acl(_dir: &Path) -> Result<String, String> {
    Ok("non-windows".to_string())
}

#[cfg(not(windows))]
pub fn harden_readonly_public_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err("OpenProcessToken failed".to_string());
    }

    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        unsafe { CloseHandle(token) };
        return Err("GetTokenInformation size query failed".to_string());
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err("GetTokenInformation(TokenUser) failed".to_string());
    }

    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_ptr: *mut u16 = null_mut();
    let ok_sid = unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut sid_ptr) };
    if ok_sid == 0 || sid_ptr.is_null() {
        return Err("ConvertSidToStringSidW failed".to_string());
    }

    let mut len = 0usize;
    unsafe {
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
    }
    let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
    let sid_str = OsString::from_wide(slice).to_string_lossy().into_owned();
    unsafe { LocalFree(sid_ptr as *mut _) };
    Ok(sid_str)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityStatus {
    Initialized { sha256: String },
    Verified { sha256: String },
    Tampered { expected: String, actual: String },
}

/// Computes SHA-256 of the running binary (or target file) and checks/seals it in a DPAPI manifest.
pub fn verify_or_seal_binary_integrity(
    binary_path: &Path,
    manifest_path: &Path,
) -> Result<IntegrityStatus, String> {
    use std::io::Read;
    ensure_safe_local_mutation_path(binary_path)?;
    ensure_safe_local_mutation_path(manifest_path)?;
    let bytes = fs::read(binary_path)
        .map_err(|e| format!("Cannot read binary '{}': {e}", binary_path.display()))?;
    let actual_hex = hex_encode(&sha256_bytes(&bytes));

    if manifest_path.exists() {
        let f = fs::File::open(manifest_path).map_err(|e| e.to_string())?;
        let mut sealed = Vec::new();
        f.take(64 * 1024).read_to_end(&mut sealed).map_err(|e| e.to_string())?;
        let plain = dpapi_unprotect(&sealed)?;
        let expected_hex = String::from_utf8_lossy(&plain).trim().to_string();
        if ct_eq(expected_hex.as_bytes(), actual_hex.as_bytes()) {
            return Ok(IntegrityStatus::Verified { sha256: actual_hex });
        }
        return Ok(IntegrityStatus::Tampered {
            expected: expected_hex,
            actual: actual_hex,
        });
    }

    let sealed = dpapi_protect(actual_hex.as_bytes())?;
    write_atomic_safe(manifest_path, &sealed, "manifest", false)?;
    Ok(IntegrityStatus::Initialized { sha256: actual_hex })
}

/// Summary of active user-mode process & thread self-protection defenses.
#[derive(Debug, Clone)]
pub struct SelfProtectionStatus {
    pub process_dacl_hardened: bool,
    pub threads_hardened: usize,
    pub mitigations_applied: usize,
    pub note: String,
}

/// Applies user-mode anti-tampering self-protection to the running RubberAV process and its threads:
/// 1. Locks the process DACL (blocks same-user terminate, VM read/write, handle duplication,
///    suspend, thread/process creation, quota/info tampering, and DACL reset).
/// 2. Locks all process thread DACLs (blocks `OpenThread` suspend/terminate/APC/context hijack).
/// 3. Enables OS mitigations: extension-point disable, System32-preferred/no-UNC/no-low-IL image
///    load policy, CWD removal from DLL search path, and late shutdown ordering.
#[cfg(windows)]
pub fn enable_process_self_protection() -> SelfProtectionStatus {
    let dacl_res = harden_current_process_dacl();
    let threads_hardened = harden_all_process_threads();
    let mitigations_applied = enable_process_mitigations();
    match dacl_res {
        Ok(()) => SelfProtectionStatus {
            process_dacl_hardened: true,
            threads_hardened,
            mitigations_applied,
            note: format!(
                "Process + {threads_hardened} thread DACL(s) locked + {mitigations_applied} OS mitigations"
            ),
        },
        Err(e) => SelfProtectionStatus {
            process_dacl_hardened: false,
            threads_hardened,
            mitigations_applied,
            note: format!(
                "Process DACL unavailable ({e}); {threads_hardened} thread(s) + {mitigations_applied} mitigations"
            ),
        },
    }
}

#[cfg(not(windows))]
pub fn enable_process_self_protection() -> SelfProtectionStatus {
    SelfProtectionStatus {
        process_dacl_hardened: false,
        threads_hardened: 0,
        mitigations_applied: 0,
        note: "Windows-only self-protection".to_string(),
    }
}

#[cfg(windows)]
fn apply_kernel_object_dacl(
    handle: windows_sys::Win32::Foundation::HANDLE,
    sddl: &str,
    label: &str,
) -> Result<(), String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    with_sddl_descriptor(sddl, |_sd, dacl| {
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("SetSecurityInfo({label}) failed (Win32 error {status})"));
        }
        Ok(())
    })
}

/// Applies a hardened DACL to a Windows Service handle (Full Control ONLY for SYSTEM & Admins;
/// query/read status ONLY for Authenticated Users).
#[cfg(windows)]
pub(crate) fn harden_service_handle_dacl(
    svc_handle: windows_sys::Win32::System::Services::SC_HANDLE,
) -> Result<(), String> {
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    use windows_sys::Win32::System::Services::SetServiceObjectSecurity;

    let sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWRPLOCRRC;;;AU)";
    with_sddl_descriptor(sddl, |sd, _dacl| {
        let ok = unsafe { SetServiceObjectSecurity(svc_handle, DACL_SECURITY_INFORMATION, sd) };
        if ok == 0 {
            return Err("SetServiceObjectSecurity failed".to_string());
        }
        Ok(())
    })
}

#[cfg(windows)]
fn deny_target_sid(user_sid: &str) -> &str {
    // Under LOCAL SYSTEM (S-1-5-18), denying SY would conflict with (A;;GA;;;SY); deny Admins instead.
    if user_sid == "S-1-5-18" { "BA" } else { user_sid }
}

#[cfg(windows)]
pub fn harden_current_process_dacl() -> Result<(), String> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let user_sid = current_user_sid_string()?;
    let deny_sid = deny_target_sid(&user_sid);
    // DENY 0x000D0BFF: TERMINATE|CREATE_THREAD|SET_SESSIONID|VM_OP|VM_READ|VM_WRITE|
    // DUP_HANDLE|CREATE_PROCESS|SET_QUOTA|SET_INFO|SUSPEND_RESUME|DELETE|WRITE_DAC|WRITE_OWNER.
    // `(A;;RC;;;OW)` overrides Windows' implicit Owner `WRITE_DAC` right (closes DACL-reset bypass).
    // ALLOW SYSTEM Full Control (clean OS/SCM shutdown) and query-only (0x00121400) for Everyone.
    let sddl = format!(
        "D:P(D;;0x000D0BFF;;;{deny_sid})(A;;RC;;;OW)(A;;GA;;;SY)(A;;0x00121400;;;WD)"
    );
    apply_kernel_object_dacl(unsafe { GetCurrentProcess() }, &sddl, "process")
}

#[cfg(windows)]
fn thread_dacl_sddl(user_sid: &str) -> String {
    let deny_sid = deny_target_sid(user_sid);
    // DENY 0x000D073B: TERMINATE|SUSPEND_RESUME|GET_CONTEXT|SET_CONTEXT|SET_INFO|IMPERSONATE|
    // DIRECT_IMPERSONATION|SET_LIMITED_INFO|DELETE|WRITE_DAC|WRITE_OWNER.
    // `(A;;RC;;;OW)` strips Windows' implicit Owner `WRITE_DAC` right on the thread object too.
    // ALLOW SYSTEM Full Control and query-only (0x00120840) for Everyone.
    format!(
        "D:P(D;;0x000D073B;;;{deny_sid})(A;;RC;;;OW)(A;;GA;;;SY)(A;;0x00120840;;;WD)"
    )
}

/// Hardens the calling thread's kernel DACL to defeat `OpenThread` suspend/terminate/APC hijack.
#[cfg(windows)]
pub fn harden_current_thread_dacl() -> Result<(), String> {
    use windows_sys::Win32::System::Threading::GetCurrentThread;
    let user_sid = current_user_sid_string()?;
    apply_kernel_object_dacl(unsafe { GetCurrentThread() }, &thread_dacl_sddl(&user_sid), "thread")
}

#[cfg(not(windows))]
pub fn harden_current_thread_dacl() -> Result<(), String> {
    Ok(())
}

/// Hardens the DACL on the current thread and every other live thread owned by this process.
#[cfg(windows)]
pub fn harden_all_process_threads() -> usize {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    const WRITE_DAC: u32 = 0x0004_0000;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, OpenThread,
    };

    let Ok(user_sid) = current_user_sid_string() else {
        return 0;
    };
    let sddl = thread_dacl_sddl(&user_sid);
    let mut locked = usize::from(
        apply_kernel_object_dacl(unsafe { GetCurrentThread() }, &sddl, "thread").is_ok(),
    );

    let pid = unsafe { GetCurrentProcessId() };
    let cur_tid = unsafe { GetCurrentThreadId() };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return locked;
    }

    let mut te: THREADENTRY32 = unsafe { zeroed() };
    te.dwSize = size_of::<THREADENTRY32>() as u32;
    if unsafe { Thread32First(snap, &mut te) } != 0 {
        loop {
            if te.th32OwnerProcessID == pid && te.th32ThreadID != cur_tid {
                let h = unsafe { OpenThread(WRITE_DAC, 0, te.th32ThreadID) };
                if !h.is_null() {
                    if apply_kernel_object_dacl(h, &sddl, "thread").is_ok() {
                        locked += 1;
                    }
                    unsafe { CloseHandle(h) };
                }
            }
            if unsafe { Thread32Next(snap, &mut te) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    locked
}

#[cfg(not(windows))]
pub fn harden_all_process_threads() -> usize {
    0
}

#[cfg(windows)]
fn enable_process_mitigations() -> usize {
    use windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW;
    use windows_sys::Win32::System::Threading::{
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
        SetProcessShutdownParameters,
    };

    let mut applied = 0usize;
    // 1. Block SetWindowsHookEx / AppInit_DLLs injection into RubberAV (DisableExtensionPoints = bit 0).
    let ext_flags: u32 = 1;
    if unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            (&ext_flags as *const u32).cast(),
            std::mem::size_of::<u32>(),
        )
    } != 0
    {
        applied += 1;
    }

    // 2. Block UNC/remote DLLs (bit 0), Low-IL DLLs (bit 1), and prefer System32 over app dir (bit 2).
    let img_flags: u32 = 0x7;
    if unsafe {
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&img_flags as *const u32).cast(),
            std::mem::size_of::<u32>(),
        )
    } != 0
    {
        applied += 1;
    }

    // 3. Remove current working directory from the Win32 DLL search order (anti-DLL-hijack).
    let empty_w: [u16; 1] = [0];
    if unsafe { SetDllDirectoryW(empty_w.as_ptr()) } != 0 {
        applied += 1;
    }

    // 4. Keep RubberAV alive longer during Windows shutdown than ordinary user apps (0x280).
    if unsafe { SetProcessShutdownParameters(0x100, 0) } != 0 {
        applied += 1;
    }
    applied
}

#[cfg(all(test, windows))]
mod self_prot_tests {
    use super::*;

    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            unsafe {
                windows_sys::Win32::Security::RevertToSelf();
            }
        }
    }

    fn drop_thread_debug_privilege() -> RevertGuard {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, SecurityImpersonation,
            LUID_AND_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        if unsafe { ImpersonateSelf(SecurityImpersonation) } != 0 {
            let mut tok: HANDLE = null_mut();
            if unsafe {
                OpenThreadToken(
                    GetCurrentThread(),
                    TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                    1,
                    &mut tok,
                )
            } != 0
                && !tok.is_null()
            {
                let mut luid = LUID { LowPart: 0, HighPart: 0 };
                let priv_w = to_wide_str("SeDebugPrivilege");
                if unsafe { LookupPrivilegeValueW(null_mut(), priv_w.as_ptr(), &mut luid) } != 0 {
                    let tp = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: 0 }],
                    };
                    unsafe {
                        AdjustTokenPrivileges(tok, 0, &tp, 0, null_mut(), null_mut());
                    }
                }
                unsafe { CloseHandle(tok) };
            }
        }
        RevertGuard
    }

    #[test]
    fn process_and_thread_dacls_block_tampering_while_allowing_query() {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        const WRITE_DAC: u32 = 0x0004_0000;
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, GetCurrentThreadId, OpenProcess, OpenThread,
            PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROCESS_VM_READ, PROCESS_VM_WRITE,
            THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
            THREAD_TERMINATE,
        };

        let pid = unsafe { GetCurrentProcessId() };
        harden_current_process_dacl().expect("harden_current_process_dacl should succeed");
        let tid = unsafe { GetCurrentThreadId() };
        harden_current_thread_dacl().expect("harden_current_thread_dacl should succeed");

        // Elevated shells may hold SeDebugPrivilege, which bypasses all user-mode process/thread DACLs.
        // Drop it on this test thread only so OpenProcess/OpenThread exercise the real kernel DACL.
        let _guard = drop_thread_debug_privilege();

        for right in [
            PROCESS_TERMINATE,
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            PROCESS_DUP_HANDLE,
            PROCESS_CREATE_THREAD,
            PROCESS_SUSPEND_RESUME,
            WRITE_DAC,
        ] {
            let h = unsafe { OpenProcess(right, 0, pid) };
            assert!(h.is_null(), "OpenProcess(0x{right:x}) must be denied after DACL hardening");
            assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
        }
        let q = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!q.is_null(), "Query limited info must remain allowed for Task Manager/OS");
        unsafe { CloseHandle(q) };

        for right in [THREAD_TERMINATE, THREAD_SUSPEND_RESUME, THREAD_SET_CONTEXT, WRITE_DAC] {
            let ht = unsafe { OpenThread(right, 0, tid) };
            assert!(ht.is_null(), "OpenThread(0x{right:x}) must be denied after thread DACL lock");
            assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);
        }
        let qt = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, tid) };
        assert!(!qt.is_null(), "Thread query limited info must remain allowed");
        unsafe { CloseHandle(qt) };
    }
}
