//! Process-to-Network Outbound TCP Connection Auditor (non-admin Win32 `GetExtendedTcpTable`).
//! Correlates active IPv4 TCP connections to owning PIDs and flags LOLBins/drop-zone processes
//! opening external sockets, known C2 IP indicators, and suspicious C2 ports.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::behavior::{snapshot_processes, ProcessInfo};
use crate::pe::shannon_entropy;
use crate::rules::{ExternalDomainRule, ExternalIpRule};
use crate::verdict::{json_escape, Category, Finding, Severity};

/// RFC 5737 TEST-NET-2 synthetic C2 test IP (non-routable documentation address for safe tests).
pub const SYNTHETIC_TEST_C2_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 250);

const SUSPICIOUS_C2_PORTS: &[u16] = &[4444, 1337, 31337, 5555, 6667, 9001, 9050];

const LOLBIN_EXES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "bitsadmin.exe",
];

#[derive(Debug, Clone)]
pub struct TcpConnection {
    pub pid: u32,
    pub exe_name: String,
    pub image_path: Option<String>,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub state: &'static str,
}

#[derive(Debug, Clone)]
pub struct NetworkAlert {
    pub connection: TcpConnection,
    pub score: u32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
}

impl NetworkAlert {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"pid\":{},\"exe\":\"{}\",\"local\":\"{}:{}\",\"remote\":\"{}:{}\",\"state\":\"{}\",\"score\":{},\"severity\":\"{}\",\"findings\":[",
            self.connection.pid,
            json_escape(&self.connection.exe_name),
            self.connection.local_ip,
            self.connection.local_port,
            self.connection.remote_ip,
            self.connection.remote_port,
            self.connection.state,
            self.score,
            self.severity.as_str(),
        );
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"rule_id\":\"{}\",\"score\":{},\"detail\":\"{}\"}}",
                json_escape(&f.rule_id),
                f.score,
                json_escape(&f.detail),
            ));
        }
        out.push_str("]}");
        out
    }
}

pub fn is_external_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast())
}

/// Evaluates a single TCP connection against built-in heuristics and external IP rules.
pub fn evaluate_connection(
    conn: &TcpConnection,
    external_ips: &[ExternalIpRule],
) -> Option<NetworkAlert> {
    if conn.remote_port == 0 || conn.remote_ip.is_unspecified() {
        return None;
    }

    let mut findings = Vec::new();
    let exe_lower = conn.exe_name.to_ascii_lowercase();
    let external = is_external_ipv4(conn.remote_ip);

    // 1. Built-in synthetic test C2 IP + external IP rule blocklist.
    if conn.remote_ip == SYNTHETIC_TEST_C2_IP {
        findings.push(Finding::new(
            "NET.C2_TEST_IP",
            Category::Behavior,
            85,
            format!("Connection to synthetic C2 test indicator {}", conn.remote_ip),
        ));
    }
    for rule in external_ips {
        if rule.ip == conn.remote_ip {
            findings.push(Finding::new(
                rule.rule_id.as_str(),
                Category::Behavior,
                rule.score,
                rule.detail.as_str(),
            ));
        }
    }

    // 2. LOLBin / script host connecting to an external IP.
    if external && LOLBIN_EXES.contains(&exe_lower.as_str()) {
        findings.push(Finding::new(
            "NET.LOLBIN_OUTBOUND",
            Category::Behavior,
            65,
            format!(
                "Script host / LOLBin '{}' holds external TCP connection to {}:{}",
                conn.exe_name, conn.remote_ip, conn.remote_port
            ),
        ));
    }

    // 3. Process running from a high-risk user-writable drop path making external connections.
    if external {
        if let Some(ref img) = conn.image_path {
            let lower_img = img.to_ascii_lowercase();
            let in_drop_zone = ["\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\"]
                .iter()
                .any(|z| lower_img.contains(z));
            if in_drop_zone {
                findings.push(Finding::new(
                    "NET.DROPZONE_OUTBOUND",
                    Category::Behavior,
                    50,
                    format!(
                        "Binary in drop directory ('{}') opened external connection to {}:{}",
                        img, conn.remote_ip, conn.remote_port
                    ),
                ));
            }
        }
    }

    // 4. Classic C2 / reverse-shell port to an external host.
    if external && SUSPICIOUS_C2_PORTS.contains(&conn.remote_port) {
        findings.push(Finding::new(
            "NET.SUSPICIOUS_PORT",
            Category::Behavior,
            45,
            format!(
                "External TCP connection to commonly abused C2 port {}:{}",
                conn.remote_ip, conn.remote_port
            ),
        ));
    }

    if findings.is_empty() {
        return None;
    }
    let score: u32 = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100);

    Some(NetworkAlert {
        connection: conn.clone(),
        score,
        severity: Severity::from_score(score),
        findings,
    })
}

/// Captures all active IPv4 TCP connections on Windows with owning process details (`GetExtendedTcpTable`).
#[cfg(windows)]
pub fn snapshot_tcp_connections() -> Result<Vec<TcpConnection>, String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT,
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT,
        MIB_TCP_STATE_TIME_WAIT, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let procs: HashMap<u32, ProcessInfo> = snapshot_processes()
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.pid, p))
        .collect();

    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
        return Err(format!("GetExtendedTcpTable size query failed ({first})"));
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    // Add slack in case new sockets open between calls.
    size = size.saturating_add(4096);
    let mut buf = vec![0u8; size as usize];
    let st = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if st != NO_ERROR {
        return Err(format!("GetExtendedTcpTable failed (error {st})"));
    }
    if buf.len() < 4 {
        return Ok(Vec::new());
    }

    let num_entries = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let mut out = Vec::with_capacity(num_entries);

    for i in 0..num_entries {
        let off = 4 + i * row_size;
        if off + row_size > buf.len() {
            break;
        }
        let row = unsafe { &*(buf.as_ptr().add(off) as *const MIB_TCPROW_OWNER_PID) };
        let state_str = match row.dwState as i32 {
            MIB_TCP_STATE_ESTAB => "ESTABLISHED",
            MIB_TCP_STATE_SYN_SENT => "SYN_SENT",
            MIB_TCP_STATE_LISTEN => "LISTEN",
            MIB_TCP_STATE_TIME_WAIT => "TIME_WAIT",
            MIB_TCP_STATE_CLOSE_WAIT => "CLOSE_WAIT",
            _ => "OTHER",
        };
        let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let remote_port = u16::from_be(row.dwRemotePort as u16);

        let (exe_name, image_path) = match procs.get(&row.dwOwningPid) {
            Some(p) => (
                p.exe_name.clone(),
                p.image_path.as_ref().map(|x| x.to_string_lossy().into_owned()),
            ),
            None => (format!("pid:{}", row.dwOwningPid), None),
        };

        out.push(TcpConnection {
            pid: row.dwOwningPid,
            exe_name,
            image_path,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: state_str,
        });
    }

    Ok(out)
}

#[cfg(not(windows))]
pub fn snapshot_tcp_connections() -> Result<Vec<TcpConnection>, String> {
    Ok(Vec::new())
}

#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub domain: String,
    pub record_type: u16,
}

#[derive(Debug, Clone)]
pub struct DomainAlert {
    pub domain: String,
    pub score: u32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
}

impl DomainAlert {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"domain\":\"{}\",\"score\":{},\"severity\":\"{}\",\"findings\":[",
            json_escape(&self.domain),
            self.score,
            self.severity.as_str(),
        );
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"rule_id\":\"{}\",\"score\":{},\"mitre\":{},\"detail\":\"{}\"}}",
                json_escape(&f.rule_id),
                f.score,
                f.mitre
                    .as_deref()
                    .map(|m| format!("\"{}\"", json_escape(m)))
                    .unwrap_or_else(|| "null".to_string()),
                json_escape(&f.detail),
            ));
        }
        out.push_str("]}");
        out
    }
}

/// Evaluates a domain against external blocklist rules and a lightweight DGA heuristic
/// (Shannon entropy + consonant run + digit density on the registrable label).
pub fn evaluate_domain(
    domain: &str,
    external_domains: &[ExternalDomainRule],
) -> Option<DomainAlert> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || !clean.contains('.') || clean.ends_with(".local") || clean.ends_with(".arpa")
    {
        return None;
    }

    let mut findings = Vec::new();
    for rule in external_domains {
        if clean == rule.domain || clean.ends_with(&format!(".{}", rule.domain)) {
            findings.push(
                Finding::new(
                    rule.rule_id.as_str(),
                    Category::Behavior,
                    rule.score,
                    rule.detail.as_str(),
                )
                .with_mitre("T1071.004"),
            );
        }
    }

    // DGA heuristic on the second-level label (skips CDNs/cloud multi-label hashes with hyphens).
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() >= 2 {
        let sld = labels[labels.len() - 2];
        let looks_cdn = sld.contains('-') || clean.ends_with(".amazonaws.com") || clean.ends_with(".cloudfront.net") || clean.ends_with(".akamaiedge.net") || clean.ends_with(".googleusercontent.com");
        if !looks_cdn && sld.len() >= 14 && sld.bytes().all(|b| b.is_ascii_alphanumeric()) {
            let ent = shannon_entropy(sld.as_bytes());
            let max_consonants = longest_consonant_run(sld);
            let digits = sld.bytes().filter(|b| b.is_ascii_digit()).count();
            let vowels = sld
                .bytes()
                .filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                .count();
            let low_vowel_ratio = (vowels as f64) / (sld.len() as f64) < 0.16;

            if ent >= 3.65 && (max_consonants >= 6 || (digits >= 4 && low_vowel_ratio)) {
                findings.push(
                    Finding::new(
                        "NET.DGA_DOMAIN",
                        Category::Behavior,
                        55,
                        format!(
                            "Domain label '{sld}' exhibits algorithmic DGA traits (len={}, entropy={ent:.2}, consonant_run={max_consonants})",
                            sld.len()
                        ),
                    )
                    .with_mitre("T1568.002"),
                );
            }
        }
    }

    if findings.is_empty() {
        return None;
    }
    let score: u32 = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.score))
        .min(100);
    Some(DomainAlert {
        domain: clean,
        score,
        severity: Severity::from_score(score),
        findings,
    })
}

fn longest_consonant_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphabetic() && !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u') {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// Reads the local Windows DNS Resolver Cache without Administrator privileges or kernel drivers
/// using `dnsapi.dll::DnsGetCacheDataTable`.
#[cfg(windows)]
pub fn snapshot_dns_cache() -> Vec<DnsCacheEntry> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;

    #[repr(C)]
    struct DnsCacheEntryRaw {
        next: *mut DnsCacheEntryRaw,
        name: *const u16,
        record_type: u16,
        data_length: u16,
        flags: u32,
    }

    type DnsGetCacheFn = unsafe extern "system" fn(*mut *mut DnsCacheEntryRaw) -> i32;
    type DnsFreeFn = unsafe extern "system" fn(*mut c_void, i32);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(name: *const u8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    let hmod = unsafe { LoadLibraryA(b"dnsapi.dll\0".as_ptr()) };
    if hmod.is_null() {
        return Vec::new();
    }
    let p_get = unsafe { GetProcAddress(hmod, b"DnsGetCacheDataTable\0".as_ptr()) };
    let p_free = unsafe { GetProcAddress(hmod, b"DnsFree\0".as_ptr()) };
    if p_get.is_null() || p_free.is_null() {
        unsafe { FreeLibrary(hmod) };
        return Vec::new();
    }
    let dns_get_cache: DnsGetCacheFn = unsafe { std::mem::transmute(p_get) };
    let dns_free: DnsFreeFn = unsafe { std::mem::transmute(p_free) };

    let mut head: *mut DnsCacheEntryRaw = null_mut();
    let ok = unsafe { dns_get_cache(&mut head) };
    if ok == 0 || head.is_null() {
        unsafe { FreeLibrary(hmod) };
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = head;
    let mut guard = 0usize;
    while !cur.is_null() && guard < 4096 {
        guard += 1;
        let node = unsafe { &*cur };
        if !node.name.is_null() {
            let mut len = 0usize;
            while len < 256 && unsafe { *node.name.add(len) } != 0 {
                len += 1;
            }
            if len > 0 {
                let slice = unsafe { std::slice::from_raw_parts(node.name, len) };
                let domain = OsString::from_wide(slice).to_string_lossy().into_owned();
                out.push(DnsCacheEntry {
                    domain,
                    record_type: node.record_type,
                });
            }
        }
        let next = node.next;
        unsafe {
            // Free individual DNS_CACHE_ENTRY allocations via DnsFree(DnsFreeFlat = 0).
            if !node.name.is_null() {
                dns_free(node.name as *mut c_void, 0);
            }
            dns_free(cur as *mut c_void, 0);
        }
        cur = next;
    }
    unsafe { FreeLibrary(hmod) };
    out
}

#[cfg(not(windows))]
pub fn snapshot_dns_cache() -> Vec<DnsCacheEntry> {
    Vec::new()
}
