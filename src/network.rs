//! Process-to-Network Outbound TCP Connection Auditor (non-admin Win32 `GetExtendedTcpTable`).
//! Correlates active IPv4 TCP connections to owning PIDs and flags LOLBins/drop-zone processes
//! opening external sockets, known C2 IP indicators, and suspicious C2 ports.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::behavior::{snapshot_processes, ProcessInfo};
use crate::rules::ExternalIpRule;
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
