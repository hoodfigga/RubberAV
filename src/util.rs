//! Shared low-level utilities: security boundary guards, constant-time compare,
//! volatile key zeroization, atomic temp-file writes, Win32 UTF-16 helpers, and JSON helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{AeadCore, OsRng};
use chacha20poly1305::ChaCha20Poly1305;

use crate::signatures::hex_encode;
use crate::verdict::{json_escape, Finding};

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Constant-time byte-slice equality (prevents timing side-channels on tokens and digests).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Overwrites sensitive key material with zeros using volatile writes so the optimizer keeps it.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Generates `n` cryptographically random bytes encoded as lowercase hex.
pub fn random_hex(bytes_len: usize) -> String {
    let mut out = Vec::with_capacity(bytes_len);
    while out.len() < bytes_len {
        let chunk = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let take = (bytes_len - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk.as_slice()[..take]);
    }
    hex_encode(&out)
}

/// Panic-free little-endian `u16` reader for untrusted binary formats.
#[inline]
pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Panic-free little-endian `u32` reader for untrusted binary formats.
#[inline]
pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Panic-free little-endian `u64` reader for untrusted binary formats.
#[inline]
pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

/// Parses a single ASCII hex digit into its `0..=15` nibble value.
#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Generates a non-zero CSPRNG `u64` token (used for authenticating internal IPC/window messages).
pub fn random_u64() -> u64 {
    let chunk = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&chunk.as_slice()[..8]);
    u64::from_le_bytes(arr) | 1
}

/// Returns `true` if `path` is a UNC network path (`\\server\share`, `\\?\UNC\...`) or raw Win32
/// device namespace path (`\\.\...`) that could trigger outbound NTLMv2 relay or device I/O.
pub fn is_unc_or_device_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.starts_with(r"\??\") || trimmed.starts_with("/??/") {
        return true;
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        // Allow `\\?\C:\...` verbatim local drive paths ONLY if not UNC.
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(r"\\?\") {
            let b = rest.as_bytes();
            return !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\');
        }
        return true;
    }
    false
}

/// Walks `path` and every existing ancestor component checking for symlinks or NTFS junctions.
/// Uses `symlink_metadata().file_type().is_symlink()`, which on Windows detects both
/// `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` (directory junctions) without
/// falsely rejecting OneDrive cloud placeholder files.
pub fn has_symlink_or_junction_in_ancestry(path: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        // Stop before bare drive root (`C:\`) which is never a user-planted symlink.
        let s = p.to_string_lossy();
        if s.len() <= 3 && s.as_bytes().get(1) == Some(&b':') {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink() {
                return true;
            }
        cur = p.parent();
    }
    false
}

/// Guardrail enforced before privileged or destructive local file mutations (quarantine, restore,
/// ransomware rollback, canary planting, ACL hardening). Rejects UNC/device paths and symlinks/junctions.
pub fn ensure_safe_local_mutation_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Refused empty file path".to_string());
    }
    if is_unc_or_device_path(path) {
        return Err(format!(
            "Refused UNC or Win32 device path '{}'",
            path.display()
        ));
    }
    if has_symlink_or_junction_in_ancestry(path) {
        return Err(format!(
            "Refused path containing symlink or NTFS junction '{}'",
            path.display()
        ));
    }
    Ok(())
}

/// Atomically writes `bytes` to `dest` via a randomly named sibling temp file opened exclusively
/// with `create_new(true)` (`CREATE_NEW` / `O_EXCL`) to defeat pre-planted symlink/collision attacks.
pub fn write_atomic_safe(
    dest: &Path,
    bytes: &[u8],
    tag: &str,
    overwrite: bool,
) -> Result<(), String> {
    ensure_safe_local_mutation_path(dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing to overwrite symlink '{}'", dest.display()));
        }
        if !overwrite {
            return Err(format!("Destination '{}' already exists", dest.display()));
        }
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating parent dir: {e}"))?;
            ensure_safe_local_mutation_path(parent)?;
        }

    let tmp = unique_temp_sibling(dest, tag);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("Failed creating temp file '{}': {e}", tmp.display()))?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("Failed writing temp file: {e}"));
        }
    }

    if overwrite
        && let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Refusing to replace symlink '{}'", dest.display()));
    }

    #[cfg(windows)]
    if overwrite {
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w = to_wide_path(&tmp);
        let dst_w = to_wide_path(dest);
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to finalize '{}': {err}", dest.display()));
    }

    #[cfg(not(windows))]
    if overwrite
        && let Ok(_) = fs::symlink_metadata(dest)
        && let Err(e) = fs::remove_file(dest)
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to replace existing file: {e}"));
    }

    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed to finalize '{}': {e}", dest.display())
    })
}

pub fn unique_temp_sibling(dest: &Path, tag: &str) -> PathBuf {
    let fname = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let suffix = random_hex(8);
    let tmp_name = format!(".{fname}.rubber_{tag}_{suffix}.tmp");
    match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Exact directory/file boundary prefix check on already-normalized lowercase Windows paths.
pub fn path_matches_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    norm_path == norm_prefix
        || (norm_path.len() > norm_prefix.len()
            && norm_path.starts_with(norm_prefix)
            && norm_path.as_bytes()[norm_prefix.len()] == b'\\')
}

pub fn score_findings(findings: &[Finding]) -> u32 {
    findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100)
}

pub fn findings_to_json(findings: &[Finding], include_category: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(findings.len() * 96 + 2);
    out.push('[');
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"rule_id\":\"{}\",", json_escape(&f.rule_id));
        if include_category {
            let _ = write!(out, "\"category\":\"{}\",", f.category.as_str());
        }
        let _ = write!(out, "\"score\":{},\"mitre\":", f.score);
        match f.mitre.as_deref() {
            Some(m) => {
                let _ = write!(out, "\"{}\"", json_escape(m));
            }
            None => out.push_str("null"),
        }
        let _ = write!(out, ",\"detail\":\"{}\"}}", json_escape(&f.detail));
    }
    out.push(']');
    out
}

/// Reads up to `max_bytes` from `path`; when `no_reparse` is true, refuses symlinks/junctions
/// on the opened handle (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows) to defeat TOCTOU swaps.
pub fn read_file_capped(path: &Path, max_bytes: u64, no_reparse: bool) -> io::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    if no_reparse {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    if no_reparse {
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refused non-regular file or symlink",
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Decodes raw little-endian UTF-16 byte pairs into a Rust `String`.
pub fn decode_utf16le(bytes: &[u8]) -> String {
    let u16s: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&u16s)
}

#[cfg(windows)]
pub fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn to_wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
pub fn wide_cstr_to_string(buf: &[u16]) -> String {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}
