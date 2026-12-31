//! Pure User-Mode Windows Filtering Platform (WFP) Dynamic-Session Blocker (`fwpuclnt.dll`).
//! Installs native Ring-0 ALE outbound filters (`FWPM_LAYER_ALE_AUTH_CONNECT_V4`) directly into
//! Windows' inbox `tcpip.sys` / Base Filtering Engine with ZERO custom kernel driver.
//!
//! Safety design:
//! - Always opens with `FWPM_SESSION_FLAG_DYNAMIC` so all filters auto-delete if Rubber exits or crashes.
//! - Always installs high-weight `FWP_ACTION_PERMIT` exemptions for loopback (`127.0.0.0/8`) and `rubber.exe`.
//! - Refuses to block loopback/unspecified/broadcast IPs or critical Windows OS binaries.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::behavior::is_protected_process;

#[derive(Debug, Clone)]
pub struct WfpRuleRecord {
    pub filter_id: u64,
    pub kind: &'static str, // "ip" | "app"
    pub target: String,
    pub label: String,
}

/// Validates that an IPv4 target is safe to block (never loopback, unspecified, or broadcast).
pub fn validate_block_ip(ip: Ipv4Addr) -> Result<(), String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip.is_link_local() {
        return Err(format!(
            "Refused to block protected/local IPv4 address '{ip}'"
        ));
    }
    Ok(())
}

/// Validates that an executable path is safe to network-isolate (never critical Windows OS binaries or rubber.exe).
pub fn validate_isolate_app(exe_path: &Path) -> Result<PathBuf, String> {
    let fname = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid executable path '{}'", exe_path.display()))?;
    if is_protected_process(u32::MAX, fname) {
        return Err(format!(
            "Refused to network-isolate protected system or self binary '{fname}'"
        ));
    }
    if let Ok(cur) = std::env::current_exe() {
        if cur
            .to_string_lossy()
            .eq_ignore_ascii_case(&exe_path.to_string_lossy())
        {
            return Err("Refused to network-isolate Rubber's own executable".to_string());
        }
    }
    Ok(exe_path.to_path_buf())
}

#[cfg(windows)]
pub struct WfpBlocker {
    engine: windows_sys::Win32::Foundation::HANDLE,
    sublayer_key: windows_sys::core::GUID,
    active: HashMap<u64, WfpRuleRecord>,
}

#[cfg(windows)]
unsafe impl Send for WfpBlocker {}

#[cfg(windows)]
impl WfpBlocker {
    /// Opens a dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`) and installs
    /// Rubber's dedicated sublayer plus mandatory loopback and self-process `PERMIT` exemptions.
    pub fn open_dynamic() -> Result<Self, String> {
        use std::mem::zeroed;
        use std::ptr::{null, null_mut};
        use windows_sys::core::GUID;
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineClose0, FwpmEngineOpen0, FwpmSubLayerAdd0, FWPM_DISPLAY_DATA0,
            FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
        };
        use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

        let mut sess_name = to_wide("RubberAV Dynamic WFP Session");
        let mut sess_desc = to_wide("Auto-cleaning user-mode Ring-0 ALE containment session");
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: sess_name.as_mut_ptr(),
            description: sess_desc.as_mut_ptr(),
        };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine = null_mut();
        let st = unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
        };
        if st == ERROR_ACCESS_DENIED {
            return Err(
                "WFP Ring-0 containment requires Administrator privileges (or RubberAV service)"
                    .to_string(),
            );
        }
        if st != ERROR_SUCCESS || engine.is_null() {
            return Err(format!("FwpmEngineOpen0 failed (Win32 error 0x{st:08x})"));
        }

        // Fixed deterministic sublayer GUID for Rubber dynamic containment rules.
        let sublayer_key = GUID::from_u128(0x9b4f21c8_6a3d_4e91_a8b2_5c7d0e1f4a33);
        let mut sl_name = to_wide("RubberAV Containment Sublayer");
        let mut sl_desc = to_wide("Dynamic per-IP and per-app ALE filters owned by RubberAV");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { zeroed() };
        sublayer.subLayerKey = sublayer_key;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sl_name.as_mut_ptr(),
            description: sl_desc.as_mut_ptr(),
        };
        sublayer.weight = 0xFF00;

        let st_sl = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
        if st_sl != ERROR_SUCCESS {
            unsafe {
                FwpmEngineClose0(engine);
            }
            if st_sl == ERROR_ACCESS_DENIED {
                return Err(
                    "WFP Ring-0 containment requires Administrator privileges (or RubberAV service)"
                        .to_string(),
                );
            }
            return Err(format!("FwpmSubLayerAdd0 failed (Win32 error 0x{st_sl:08x})"));
        }

        let mut blocker = Self {
            engine,
            sublayer_key,
            active: HashMap::new(),
        };
        // Mandatory safety exemptions (highest weight inside Rubber's sublayer).
        blocker.add_loopback_permit()?;
        if let Ok(self_exe) = std::env::current_exe() {
            let _ = blocker.add_app_permit(&self_exe, "RubberAV self-exemption");
        }
        Ok(blocker)
    }

    fn add_loopback_permit(&mut self) -> Result<u64, String> {
        use std::mem::zeroed;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterAdd0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
            FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT,
            FWP_MATCH_EQUAL, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        };

        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes([127, 0, 0, 0]),
            mask: u32::from_be_bytes([255, 0, 0, 0]),
        };
        let mut cond: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
        cond.conditionValue.Anonymous.v4AddrMask = &mut addr_mask;

        let mut name = to_wide("RubberAV Permit Loopback");
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: name.as_mut_ptr(),
        };
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = self.sublayer_key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = 15; // Highest priority inside sublayer.
        filter.action.r#type = FWP_ACTION_PERMIT;
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut cond;

        let mut filter_id = 0u64;
        let st = unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut filter_id) };
        if st != ERROR_SUCCESS {
            return Err(format!("Failed installing loopback permit (0x{st:08x})"));
        }
        Ok(filter_id)
    }

    fn add_app_permit(&mut self, exe_path: &Path, label: &str) -> Result<u64, String> {
        self.add_app_rule(exe_path, label, true)
    }

    /// Installs a dynamic Ring-0 outbound block filter for a remote IPv4 address.
    pub fn block_remote_ipv4(&mut self, ip: Ipv4Addr, label: &str) -> Result<u64, String> {
        validate_block_ip(ip)?;
        use std::mem::zeroed;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterAdd0, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
            FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK,
            FWP_MATCH_EQUAL, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        };

        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes(ip.octets()),
            mask: 0xFFFF_FFFF,
        };
        let mut cond: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
        cond.conditionValue.Anonymous.v4AddrMask = &mut addr_mask;

        let mut name = to_wide(&format!("RubberAV Block IP {ip}"));
        let mut desc = to_wide(label);
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = self.sublayer_key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = 10;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut cond;

        let mut filter_id = 0u64;
        let st = unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut filter_id) };
        if st != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0 failed for {ip} (0x{st:08x})"));
        }
        self.active.insert(
            filter_id,
            WfpRuleRecord {
                filter_id,
                kind: "ip",
                target: ip.to_string(),
                label: label.to_string(),
            },
        );
        Ok(filter_id)
    }

    /// Installs a dynamic Ring-0 outbound network isolation filter for a specific executable path.
    pub fn isolate_app(&mut self, exe_path: &Path, label: &str) -> Result<u64, String> {
        let checked = validate_isolate_app(exe_path)?;
        let id = self.add_app_rule(&checked, label, false)?;
        self.active.insert(
            id,
            WfpRuleRecord {
                filter_id: id,
                kind: "app",
                target: checked.display().to_string(),
                label: label.to_string(),
            },
        );
        Ok(id)
    }

    fn add_app_rule(&mut self, exe_path: &Path, label: &str, permit: bool) -> Result<u64, String> {
        use std::ffi::c_void;
        use std::mem::zeroed;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FWPM_CONDITION_ALE_APP_ID,
            FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
            FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL, FWP_UINT8,
        };

        let wide_path = to_wide(&exe_path.to_string_lossy());
        let mut app_id_blob = null_mut();
        let st_app = unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_id_blob) };
        if st_app != ERROR_SUCCESS || app_id_blob.is_null() {
            return Err(format!(
                "FwpmGetAppIdFromFileName0 failed for '{}' (0x{st_app:08x})",
                exe_path.display()
            ));
        }

        let mut cond: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
        cond.conditionValue.Anonymous.byteBlob = app_id_blob;

        let mut name = to_wide(&format!(
            "RubberAV {} {}",
            if permit { "Permit" } else { "Isolate" },
            exe_path
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        ));
        let mut desc = to_wide(label);
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = self.sublayer_key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if permit { 15 } else { 10 };
        filter.action.r#type = if permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut cond;

        let mut filter_id = 0u64;
        let st = unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut filter_id) };
        unsafe {
            let mut ptr = app_id_blob as *mut c_void;
            FwpmFreeMemory0(&mut ptr);
        }
        if st != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0 failed for app (0x{st:08x})"));
        }
        Ok(filter_id)
    }

    pub fn unblock(&mut self, filter_id: u64) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFilterDeleteById0;

        let st = unsafe { FwpmFilterDeleteById0(self.engine, filter_id) };
        if st != ERROR_SUCCESS {
            return Err(format!(
                "FwpmFilterDeleteById0({filter_id}) failed (0x{st:08x})"
            ));
        }
        self.active.remove(&filter_id);
        Ok(())
    }

    pub fn active_rules(&self) -> Vec<WfpRuleRecord> {
        self.active.values().cloned().collect()
    }
}

#[cfg(windows)]
impl Drop for WfpBlocker {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0;
        if !self.engine.is_null() {
            // Closing a FWPM_SESSION_FLAG_DYNAMIC handle atomically deletes all session filters & sublayer.
            unsafe {
                FwpmEngineClose0(self.engine);
            }
            self.engine = std::ptr::null_mut();
        }
    }
}

#[cfg(not(windows))]
pub struct WfpBlocker;

#[cfg(not(windows))]
impl WfpBlocker {
    pub fn open_dynamic() -> Result<Self, String> {
        Err("WFP requires Windows".to_string())
    }
    pub fn block_remote_ipv4(&mut self, _ip: Ipv4Addr, _label: &str) -> Result<u64, String> {
        Err("WFP requires Windows".to_string())
    }
    pub fn isolate_app(&mut self, _exe_path: &Path, _label: &str) -> Result<u64, String> {
        Err("WFP requires Windows".to_string())
    }
    pub fn unblock(&mut self, _filter_id: u64) -> Result<(), String> {
        Err("WFP requires Windows".to_string())
    }
    pub fn active_rules(&self) -> Vec<WfpRuleRecord> {
        Vec::new()
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
