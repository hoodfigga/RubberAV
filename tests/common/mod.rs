//! Step 1: Benign synthetic threat fixture generator for safe, repeatable AV testing.
//! None of these artifacts contain real malware or executable shellcode.

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_INIT_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Builds a structurally valid, non-functional synthetic PE32+ image for parser & heuristic testing.
pub fn build_synthetic_pe64(
    section_name: &str,
    section_chars: u32,
    section_payload: &[u8],
    import_dll: &str,
    import_funcs: &[&str],
    entry_rva: u32,
) -> Vec<u8> {
    let pe_off: usize = 0x80;
    let opt_size: usize = 0xF0; // PE32+ optional header + 16 data directories
    let num_sections: usize = if import_funcs.is_empty() { 1 } else { 2 };
    let sec_table_off = pe_off + 24 + opt_size;
    let headers_end = align_up(sec_table_off + num_sections * 40, 0x200);

    let sec1_rva: u32 = 0x1000;
    let sec1_raw_ptr = headers_end as u32;
    let sec1_raw_size = align_up(section_payload.len().max(0x200), 0x200) as u32;

    let sec2_rva: u32 = sec1_rva + align_up(sec1_raw_size as usize, 0x1000) as u32;
    let sec2_raw_ptr = sec1_raw_ptr + sec1_raw_size;

    // Build .idata import section if imports requested.
    let idata = if import_funcs.is_empty() {
        Vec::new()
    } else {
        build_idata_section(sec2_rva, import_dll, import_funcs)
    };
    let sec2_raw_size = if idata.is_empty() {
        0
    } else {
        align_up(idata.len(), 0x200) as u32
    };

    let total_size = (sec2_raw_ptr + sec2_raw_size) as usize;
    let mut buf = vec![0u8; total_size];

    // DOS Header ("MZ" + e_lfanew).
    buf[0..2].copy_from_slice(b"MZ");
    put_u32(&mut buf, 0x3C, pe_off as u32);

    // PE Signature + COFF Header.
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    put_u16(&mut buf, pe_off + 4, 0x8664); // AMD64
    put_u16(&mut buf, pe_off + 6, num_sections as u16);
    put_u16(&mut buf, pe_off + 20, opt_size as u16);
    put_u16(&mut buf, pe_off + 22, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // PE32+ Optional Header.
    let opt = pe_off + 24;
    put_u16(&mut buf, opt, 0x20B); // PE32+
    put_u32(&mut buf, opt + 16, entry_rva);
    put_u32(&mut buf, opt + 108, 16); // NumberOfRvaAndSizes

    // Import Directory entry (DataDirectory[1]).
    if !idata.is_empty() {
        let dd = opt + 112;
        put_u32(&mut buf, dd + 8, sec2_rva);
        put_u32(&mut buf, dd + 12, 40);
    }

    // Section 1 header.
    write_section_header(
        &mut buf,
        sec_table_off,
        section_name,
        section_payload.len().max(0x200) as u32,
        sec1_rva,
        sec1_raw_size,
        sec1_raw_ptr,
        section_chars,
    );
    buf[sec1_raw_ptr as usize..sec1_raw_ptr as usize + section_payload.len()]
        .copy_from_slice(section_payload);

    // Section 2 (.idata) header & payload.
    if !idata.is_empty() {
        write_section_header(
            &mut buf,
            sec_table_off + 40,
            ".idata",
            idata.len() as u32,
            sec2_rva,
            sec2_raw_size,
            sec2_raw_ptr,
            IMAGE_SCN_CNT_INIT_DATA | IMAGE_SCN_MEM_READ,
        );
        buf[sec2_raw_ptr as usize..sec2_raw_ptr as usize + idata.len()].copy_from_slice(&idata);
    }

    buf
}

pub fn build_clean_pe64() -> Vec<u8> {
    let benign_code = vec![0x90u8; 1024]; // low-entropy NOP sled placeholder
    build_synthetic_pe64(
        ".text",
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        &benign_code,
        "KERNEL32.dll",
        &["ExitProcess", "GetCurrentProcessId", "GetLastError", "CloseHandle", "Sleep", "GetTickCount64"],
        0x1000,
    )
}

pub fn build_packed_rwx_pe64() -> Vec<u8> {
    let packed = deterministic_high_entropy_bytes(16 * 1024, 0x00C0_FFEE_1234_5678);
    build_synthetic_pe64(
        "UPX1",
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        &packed,
        "KERNEL32.dll",
        &["LoadLibraryA", "GetProcAddress"],
        0x1000,
    )
}

pub fn build_injection_pe64() -> Vec<u8> {
    let benign_code = vec![0x90u8; 1024];
    build_synthetic_pe64(
        ".text",
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        &benign_code,
        "KERNEL32.dll",
        &[
            "OpenProcess",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
        ],
        0x1000,
    )
}

pub fn build_zip_with_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let mut crc = Crc::new();
        crc.update(data);
        let crc32 = crc.sum();
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("deflate write");
        let comp = enc.finish().expect("deflate finish");

        let lfh_off = out.len() as u32;
        let nb = name.as_bytes();
        // Local File Header (`PK\x03\x04`)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes());  // flags
        out.extend_from_slice(&8u16.to_le_bytes());  // method = deflate
        out.extend_from_slice(&0u32.to_le_bytes());  // mtime/mdate
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());  // extra len
        out.extend_from_slice(nb);
        out.extend_from_slice(&comp);

        // Central Directory Header (`PK\x01\x02`)
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes());  // flags
        central.extend_from_slice(&8u16.to_le_bytes());  // method = deflate
        central.extend_from_slice(&0u32.to_le_bytes());  // mtime/mdate
        central.extend_from_slice(&crc32.to_le_bytes());
        central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());  // extra len
        central.extend_from_slice(&0u16.to_le_bytes());  // comment len
        central.extend_from_slice(&0u16.to_le_bytes());  // disk start
        central.extend_from_slice(&0u16.to_le_bytes());  // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes());  // external attrs
        central.extend_from_slice(&lfh_off.to_le_bytes());
        central.extend_from_slice(nb);
    }

    let cd_off = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of Central Directory (`PK\x05\x06`)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Builds a tiny (~40 KiB) synthetic zip bomb expanding to 40 MiB of zeroes (> 900x ratio).
pub fn build_synthetic_zip_bomb() -> Vec<u8> {
    let zeros = vec![0u8; 40 * 1024 * 1024];
    build_zip_with_entries(&[("bomb.bin", &zeros)])
}

/// Encodes a command as PowerShell UTF-16LE Base64 (matching `powershell -EncodedCommand`).
pub fn encode_powershell_b64(cmd: &str) -> String {
    let mut utf16le = Vec::with_capacity(cmd.len() * 2);
    for u in cmd.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    encode_base64(&utf16le)
}

pub fn deterministic_high_entropy_bytes(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        // SplitMix64 yields uniform ~7.99 bits/byte entropy deterministically.
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push((z & 0xFF) as u8);
    }
    out
}

fn build_idata_section(base_rva: u32, dll_name: &str, funcs: &[&str]) -> Vec<u8> {
    // Layout: [2 x 20B descriptors = 40B] [ILT: (N+1)*8B] [DLL name\0] [Hint/Name entries]
    let ilt_off: usize = 40;
    let ilt_len = (funcs.len() + 1) * 8;
    let dll_off = ilt_off + ilt_len;
    let mut hint_off = align_up(dll_off + dll_name.len() + 1, 2);

    let mut hint_rvas = Vec::with_capacity(funcs.len());
    let mut hint_blob = Vec::new();
    for f in funcs {
        hint_rvas.push(base_rva + hint_off as u32);
        let entry_len = 2 + f.len() + 1;
        let padded = align_up(entry_len, 2);
        hint_blob.extend_from_slice(&0u16.to_le_bytes());
        hint_blob.extend_from_slice(f.as_bytes());
        hint_blob.push(0);
        if padded > entry_len {
            hint_blob.push(0);
        }
        hint_off += padded;
    }

    let mut sec = vec![0u8; hint_off];
    // Descriptor[0]: OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk.
    put_u32(&mut sec, 0, base_rva + ilt_off as u32);
    put_u32(&mut sec, 12, base_rva + dll_off as u32);
    put_u32(&mut sec, 16, base_rva + ilt_off as u32);

    for (i, rva) in hint_rvas.iter().enumerate() {
        let off = ilt_off + i * 8;
        sec[off..off + 8].copy_from_slice(&(*rva as u64).to_le_bytes());
    }

    sec[dll_off..dll_off + dll_name.len()].copy_from_slice(dll_name.as_bytes());
    let hint_start = align_up(dll_off + dll_name.len() + 1, 2);
    sec[hint_start..hint_start + hint_blob.len()].copy_from_slice(&hint_blob);
    sec
}

#[allow(clippy::too_many_arguments)]
fn write_section_header(
    buf: &mut [u8],
    off: usize,
    name: &str,
    virtual_size: u32,
    virtual_addr: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
) {
    let nb = name.as_bytes();
    let copy_len = nb.len().min(8);
    buf[off..off + copy_len].copy_from_slice(&nb[..copy_len]);
    put_u32(buf, off + 8, virtual_size);
    put_u32(buf, off + 12, virtual_addr);
    put_u32(buf, off + 16, raw_size);
    put_u32(buf, off + 20, raw_ptr);
    put_u32(buf, off + 36, chars);
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
