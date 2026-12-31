//! Step 8: Hardening — Windows DPAPI secret sealing, strict NTFS directory ACLs
//! (Owner/CurrentUser + SYSTEM + Administrators only), and self-binary integrity verification.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::signatures::{hex_encode, sha256_bytes};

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
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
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

/// Applies a protected NTFS DACL granting Full Control ONLY to SYSTEM, Built-in Administrators,
/// and the current process user SID — stripping inherited `Users` / `Everyone` access.
#[cfg(windows)]
pub fn harden_directory_acl(dir: &Path) -> Result<String, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, FALSE, TRUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let user_sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})");
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sd: *mut c_void = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            null_mut(),
        )
    };
    if ok == FALSE || sd.is_null() {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
    }

    let mut dacl_present = FALSE;
    let mut dacl_defaulted = FALSE;
    let mut dacl: *mut ACL = null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl == FALSE || dacl_present != TRUE || dacl.is_null() {
        unsafe { LocalFree(sd) };
        return Err("Failed to extract DACL from SDDL descriptor".to_string());
    }

    let mut wide_path: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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
    unsafe { LocalFree(sd) };

    if status != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW failed on '{}' (Win32 error {status})",
            dir.display()
        ));
    }
    Ok(sddl)
}

#[cfg(not(windows))]
pub fn harden_directory_acl(_dir: &Path) -> Result<String, String> {
    Ok("non-windows".to_string())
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
    let bytes = fs::read(binary_path)
        .map_err(|e| format!("Cannot read binary '{}': {e}", binary_path.display()))?;
    let actual_hex = hex_encode(&sha256_bytes(&bytes));

    if manifest_path.exists() {
        let sealed = fs::read(manifest_path).map_err(|e| e.to_string())?;
        let plain = dpapi_unprotect(&sealed)?;
        let expected_hex = String::from_utf8_lossy(&plain).trim().to_string();
        if expected_hex == actual_hex {
            return Ok(IntegrityStatus::Verified { sha256: actual_hex });
        }
        return Ok(IntegrityStatus::Tampered {
            expected: expected_hex,
            actual: actual_hex,
        });
    }

    if let Some(parent) = manifest_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let sealed = dpapi_protect(actual_hex.as_bytes())?;
    let tmp = manifest_path.with_extension("manifest.tmp");
    {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&sealed).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, manifest_path).map_err(|e| e.to_string())?;
    Ok(IntegrityStatus::Initialized { sha256: actual_hex })
}
