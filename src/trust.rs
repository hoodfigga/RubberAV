//! Windows NTFS File ID extraction and cryptographic Authenticode verification
//! (embedded PE signatures + Windows System Catalog `.cat` lookup via WinVerifyTrust).

use std::fs::File;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub mtime_100ns: u64,
    pub file_size: u64,
}

impl FileIdentity {
    /// Compact 12-byte key `(volume_serial, file_index)` matching NTFS MFT identity.
    pub fn key_bytes(&self) -> [u8; 12] {
        let mut key = [0u8; 12];
        key[0..4].copy_from_slice(&self.volume_serial.to_be_bytes());
        key[4..12].copy_from_slice(&self.file_index.to_be_bytes());
        key
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrustStatus {
    Unknown = 0,
    Verified = 1,
    Unsigned = 2,
    Untrusted = 3,
    Tampered = 4,
}

impl TrustStatus {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => TrustStatus::Verified,
            2 => TrustStatus::Unsigned,
            3 => TrustStatus::Untrusted,
            4 => TrustStatus::Tampered,
            _ => TrustStatus::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TrustStatus::Unknown => "unknown",
            TrustStatus::Verified => "verified",
            TrustStatus::Unsigned => "unsigned",
            TrustStatus::Untrusted => "untrusted",
            TrustStatus::Tampered => "tampered",
        }
    }
}

/// Extracts NTFS `(volume_serial, file_index, mtime_100ns, file_size)` from an open handle.
// shortcut: uses FILETIME+size+FileId instead of NTFS USN so non-admin works; upgrade to FSCTL_READ_FILE_USN_DATA when elevated.
#[cfg(windows)]
pub fn file_identity(file: &File) -> Option<FileIdentity> {
    use std::mem::MaybeUninit;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    let ok = unsafe {
        GetFileInformationByHandle(file.as_raw_handle() as HANDLE, info.as_mut_ptr())
    };
    if ok == 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let mtime_100ns =
        ((info.ftLastWriteTime.dwHighDateTime as u64) << 32) | (info.ftLastWriteTime.dwLowDateTime as u64);
    let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Some(FileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        mtime_100ns,
        file_size,
    })
}

#[cfg(not(windows))]
pub fn file_identity(_file: &File) -> Option<FileIdentity> {
    None
}

/// Verifies a Windows binary's Authenticode signature locally (no network revocation stall).
/// Checks embedded PE signature first, then falls back to Windows System Catalogs (`.cat`).
#[cfg(windows)]
pub fn verify_authenticode(
    path: &Path,
    file: Option<&File>,
    has_embedded_sig_dir: bool,
) -> TrustStatus {
    if has_embedded_sig_dir {
        let embedded = verify_embedded_signature(path);
        if embedded != TrustStatus::Unsigned {
            return embedded;
        }
    }
    if let Some(f) = file {
        return verify_catalog_signature(path, f);
    }
    if let Ok(f) = File::open(path) {
        return verify_catalog_signature(path, &f);
    }
    TrustStatus::Unsigned
}

#[cfg(not(windows))]
pub fn verify_authenticode(
    _path: &Path,
    _file: Option<&File>,
    _has_embedded_sig_dir: bool,
) -> TrustStatus {
    TrustStatus::Unknown
}

#[cfg(windows)]
fn verify_embedded_signature(path: &Path) -> TrustStatus {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide = to_wide_null(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };

    let mut data: WINTRUST_DATA = unsafe { zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            (-1isize) as *mut c_void, // INVALID_HANDLE_VALUE: no GUI parent
            &mut action,
            (&mut data as *mut WINTRUST_DATA) as *mut c_void,
        )
    };

    // Always close WinVerifyTrust state handle to prevent memory/handle leaks.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            (-1isize) as *mut c_void,
            &mut action,
            (&mut data as *mut WINTRUST_DATA) as *mut c_void,
        );
    }

    classify_wintrust_status(status as u32)
}

#[cfg(windows)]
fn verify_catalog_signature(path: &Path, file: &File) -> TrustStatus {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_CATALOG, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    // Check SHA256 catalog index first, then fallback to default (SHA1) for legacy OS catalogs.
    let sha256_alg: [u16; 7] = [
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];
    let alg_candidates: [*const u16; 2] = [sha256_alg.as_ptr(), null()];

    for &alg in &alg_candidates {
        let mut h_admin: isize = 0;
        let ok = unsafe {
            CryptCATAdminAcquireContext2(
                &mut h_admin,
                &DRIVER_ACTION_VERIFY,
                alg,
                null(),
                0,
            )
        };
        if ok == 0 || h_admin == 0 {
            continue;
        }

        let mut hash_len: u32 = 0;
        let h_file = file.as_raw_handle() as HANDLE;
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(h_admin, h_file, &mut hash_len, null_mut(), 0);
        }
        if hash_len == 0 || hash_len > 128 {
            unsafe { CryptCATAdminReleaseContext(h_admin, 0) };
            continue;
        }

        let mut hash = vec![0u8; hash_len as usize];
        let ok_hash = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                h_admin,
                h_file,
                &mut hash_len,
                hash.as_mut_ptr(),
                0,
            )
        };
        if ok_hash == 0 {
            unsafe { CryptCATAdminReleaseContext(h_admin, 0) };
            continue;
        }

        let h_cat_info = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                h_admin,
                hash.as_mut_ptr(),
                hash_len,
                0,
                null_mut(),
            )
        };
        if h_cat_info == 0 {
            unsafe { CryptCATAdminReleaseContext(h_admin, 0) };
            continue;
        }

        let mut cat_info: CATALOG_INFO = unsafe { zeroed() };
        cat_info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let ok_info = unsafe { CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) };
        let result = if ok_info != 0 {
            let member_tag = to_wide_hex_upper(&hash[..hash_len as usize]);
            let member_path = to_wide_null(path);
            let mut wtc: WINTRUST_CATALOG_INFO = unsafe { zeroed() };
            wtc.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            wtc.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
            wtc.pcwszMemberTag = member_tag.as_ptr();
            wtc.pcwszMemberFilePath = member_path.as_ptr();
            wtc.hMemberFile = h_file;
            wtc.pbCalculatedFileHash = hash.as_mut_ptr();
            wtc.cbCalculatedFileHash = hash_len;

            let mut data: WINTRUST_DATA = unsafe { zeroed() };
            data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous = WINTRUST_DATA_0 {
                pCatalog: &mut wtc,
            };
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let st = unsafe {
                WinVerifyTrust(
                    (-1isize) as *mut c_void,
                    &mut action,
                    (&mut data as *mut WINTRUST_DATA) as *mut c_void,
                )
            };
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            unsafe {
                WinVerifyTrust(
                    (-1isize) as *mut c_void,
                    &mut action,
                    (&mut data as *mut WINTRUST_DATA) as *mut c_void,
                );
            }
            classify_wintrust_status(st as u32)
        } else {
            TrustStatus::Unsigned
        };

        unsafe {
            CryptCATAdminReleaseCatalogContext(h_admin, h_cat_info, 0);
            CryptCATAdminReleaseContext(h_admin, 0);
        }

        if result != TrustStatus::Unsigned {
            return result;
        }
    }

    TrustStatus::Unsigned
}

#[cfg(windows)]
fn classify_wintrust_status(code: u32) -> TrustStatus {
    const ERROR_SUCCESS: u32 = 0x0000_0000;
    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
    const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
    const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
    const CERT_E_REVOKED: u32 = 0x800B_010C;
    const CRYPT_E_SECURITY_SETTINGS: u32 = 0x8009_2026;

    match code {
        ERROR_SUCCESS => TrustStatus::Verified,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            TrustStatus::Unsigned
        }
        TRUST_E_BAD_DIGEST | TRUST_E_EXPLICIT_DISTRUST | CERT_E_REVOKED | CRYPT_E_SECURITY_SETTINGS => {
            TrustStatus::Tampered
        }
        _ => TrustStatus::Untrusted,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotwInfo {
    pub zone_id: u32,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

/// Reads the NTFS `:Zone.Identifier` Mark-of-the-Web alternate data stream if present.
/// ZoneId=3 indicates Internet download; ZoneId=4 indicates Restricted Sites.
#[cfg(windows)]
pub fn read_motw(path: &Path) -> Option<MotwInfo> {
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let text = std::fs::read_to_string(ads).ok()?;
    parse_zone_identifier(&text)
}

#[cfg(not(windows))]
pub fn read_motw(_path: &Path) -> Option<MotwInfo> {
    None
}

pub fn parse_zone_identifier(text: &str) -> Option<MotwInfo> {
    let mut zone_id: Option<u32> = None;
    let mut host_url = None;
    let mut referrer_url = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("ZoneId") {
                zone_id = v.parse::<u32>().ok();
            } else if k.eq_ignore_ascii_case("HostUrl") && !v.is_empty() {
                host_url = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("ReferrerUrl") && !v.is_empty() {
                referrer_url = Some(v.to_string());
            }
        }
    }
    Some(MotwInfo {
        zone_id: zone_id?,
        host_url,
        referrer_url,
    })
}

/// Enumerates non-default NTFS Alternate Data Streams (excluding `::$DATA` and `:Zone.Identifier:$DATA`).
#[cfg(windows)]
pub fn enumerate_alternate_streams(path: &Path) -> Vec<String> {
    use std::ffi::{c_void, OsString};
    use std::mem::zeroed;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let wide = to_wide_null(path);
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { zeroed() };
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA) as *mut c_void,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Vec::new();
    }

    let mut streams = Vec::new();
    loop {
        let end = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        let name = OsString::from_wide(&data.cStreamName[..end])
            .to_string_lossy()
            .into_owned();
        let lower = name.to_ascii_lowercase();
        if lower != "::$data"
            && lower != ":zone.identifier:$data"
            && lower != ":smartscreen:$data"
            && !name.is_empty()
        {
            streams.push(name);
            if streams.len() >= 16 {
                break;
            }
        }
        let ok = unsafe {
            FindNextStreamW(
                handle,
                (&mut data as *mut WIN32_FIND_STREAM_DATA) as *mut c_void,
            )
        };
        if ok == 0 {
            break;
        }
    }
    unsafe { FindClose(handle) };
    streams
}

#[cfg(not(windows))]
pub fn enumerate_alternate_streams(_path: &Path) -> Vec<String> {
    Vec::new()
}

/// Extracts all embedded Authenticode certificate SHA-256 thumbprints from a signed PE file
/// offline via `CryptQueryObject` for CRLSet / blocklist verification with zero network stalls.
#[cfg(windows)]
pub fn extract_embedded_cert_sha256s(path: &Path) -> Vec<[u8; 32]> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty,
        CryptMsgClose, CryptQueryObject, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CERT_SHA256_HASH_PROP_ID,
    };

    let wide = to_wide_null(path);
    let mut h_store = null_mut();
    let mut h_msg = null_mut();
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut h_store,
            &mut h_msg,
            null_mut(),
        )
    };
    if ok == 0 {
        return Vec::new();
    }

    let mut hashes = Vec::new();
    if !h_store.is_null() {
        let mut ctx = unsafe { CertEnumCertificatesInStore(h_store, null()) };
        while !ctx.is_null() {
            let mut sha = [0u8; 32];
            let mut len = 32u32;
            let got = unsafe {
                CertGetCertificateContextProperty(
                    ctx,
                    CERT_SHA256_HASH_PROP_ID,
                    sha.as_mut_ptr() as *mut c_void,
                    &mut len,
                )
            };
            if got != 0 && len == 32 {
                hashes.push(sha);
            }
            ctx = unsafe { CertEnumCertificatesInStore(h_store, ctx) };
        }
        unsafe { CertCloseStore(h_store, 0) };
    }
    if !h_msg.is_null() {
        unsafe { CryptMsgClose(h_msg) };
    }
    hashes
}

#[cfg(not(windows))]
pub fn extract_embedded_cert_sha256s(_path: &Path) -> Vec<[u8; 32]> {
    Vec::new()
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn to_wide_hex_upper(bytes: &[u8]) -> Vec<u16> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as u16);
        out.push(HEX[(b & 0x0F) as usize] as u16);
    }
    out.push(0);
    out
}
