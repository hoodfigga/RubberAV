use std::fs;
use std::path::PathBuf;

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let out_dir = std::env::var("OUT_DIR").map(PathBuf::from).ok();

    if target_os == "windows"
        && let Some(ref out_dir) = out_dir
    {
        // MinGW's self-contained Rust toolchain omits `libshlwapi.a` required by `webbrowser` (via `eframe`).
        if target_env == "gnu" {
            let sys_dir = std::env::var("SystemRoot")
                .map(|r| PathBuf::from(r).join("System32"))
                .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32"));
            let src = sys_dir.join("shlwapi.dll");
            let dst = out_dir.join("shlwapi.dll");
            if src.is_file() && fs::copy(&src, &dst).is_ok() {
                println!("cargo:rustc-link-search=native={}", out_dir.display());
            }
        }

        // Embed `assets/rubber.ico` as a native x86_64 COFF `.rsrc` object (works with GNU ld, LLD, and MSVC).
        let ico_path = PathBuf::from("assets/rubber.ico");
        if target_arch == "x86_64"
            && let Ok(ico_bytes) = fs::read(&ico_path)
            && let Some(obj_bytes) = build_icon_coff_obj(&ico_bytes)
        {
            let obj_path = out_dir.join("rubber_icon.o");
            if fs::write(&obj_path, obj_bytes).is_ok() {
                println!("cargo:rustc-link-arg-bin=rubber={}", obj_path.display());
            }
        }
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rubber.ico");
}

/// Generates a minimal, spec-compliant x86_64 COFF object file containing a `.rsrc` section with
/// `RT_ICON` (3) and `RT_GROUP_ICON` (14) directly from `assets/rubber.ico` (zero external tools).
fn build_icon_coff_obj(ico: &[u8]) -> Option<Vec<u8>> {
    if ico.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 || ico.len() < 6 + count * 16 {
        return None;
    }

    let mut payloads: Vec<&[u8]> = Vec::with_capacity(count);
    let mut grp = Vec::with_capacity(6 + count * 14);
    grp.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    grp.extend_from_slice(&1u16.to_le_bytes()); // idType = ICON
    grp.extend_from_slice(&(count as u16).to_le_bytes());

    for i in 0..count {
        let off = 6 + i * 16;
        let sz = u32::from_le_bytes(ico[off + 8..off + 12].try_into().ok()?) as usize;
        let ptr = u32::from_le_bytes(ico[off + 12..off + 16].try_into().ok()?) as usize;
        let end = ptr.checked_add(sz)?;
        if end > ico.len() {
            return None;
        }
        payloads.push(&ico[ptr..end]);
        grp.extend_from_slice(&ico[off..off + 12]);
        grp.extend_from_slice(&((i + 1) as u16).to_le_bytes());
    }

    let total_leaf = count + 1; // N RT_ICON frames + 1 RT_GROUP_ICON
    // Precompute deterministic layout offsets inside `.rsrc`:
    // [Root Dir: 16 + 2*8 = 32]
    // [RT_ICON L2 Dir: 16 + count*8]
    // [RT_GROUP_ICON L2 Dir: 16 + 1*8 = 24]
    // [total_leaf L3 Lang Dirs: total_leaf * 24]
    // [total_leaf Data Entries: total_leaf * 16]
    // [Payloads (4-byte aligned)]
    let off_l2_icons = 32u32;
    let off_l2_grp = off_l2_icons + (16 + count * 8) as u32;
    let off_l3_base = off_l2_grp + 24;
    let off_data_entries = off_l3_base + (total_leaf * 24) as u32;
    let mut next_payload_off = off_data_entries + (total_leaf * 16) as u32;

    let mut rsrc = Vec::with_capacity(ico.len() + 1024);
    let push_dir = |buf: &mut Vec<u8>, id_entries: u16| {
        buf.extend_from_slice(&[0u8; 12]); // Characteristics, TimeDateStamp, Major, Minor
        buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
        buf.extend_from_slice(&id_entries.to_le_bytes());
    };
    let push_entry = |buf: &mut Vec<u8>, id: u32, off: u32, is_dir: bool| {
        buf.extend_from_slice(&id.to_le_bytes());
        let val = if is_dir { off | 0x8000_0000 } else { off };
        buf.extend_from_slice(&val.to_le_bytes());
    };

    // Level 1: Root (IDs sorted ascending: 3 = RT_ICON, 14 = RT_GROUP_ICON)
    push_dir(&mut rsrc, 2);
    push_entry(&mut rsrc, 3, off_l2_icons, true);
    push_entry(&mut rsrc, 14, off_l2_grp, true);

    // Level 2: RT_ICON IDs 1..=count
    push_dir(&mut rsrc, count as u16);
    for i in 0..count {
        push_entry(&mut rsrc, (i + 1) as u32, off_l3_base + (i * 24) as u32, true);
    }

    // Level 2: RT_GROUP_ICON ID 1
    push_dir(&mut rsrc, 1);
    push_entry(&mut rsrc, 1, off_l3_base + (count * 24) as u32, true);

    // Level 3: Language directories (0x0409 en-US)
    for i in 0..total_leaf {
        push_dir(&mut rsrc, 1);
        push_entry(&mut rsrc, 0x0409, off_data_entries + (i * 16) as u32, false);
    }

    // Data entries + ADDR32NB relocations against `.rsrc` symbol (index 0)
    let mut relocs: Vec<u32> = Vec::with_capacity(total_leaf);
    let mut all_blobs: Vec<&[u8]> = payloads;
    all_blobs.push(&grp);

    for blob in &all_blobs {
        relocs.push(rsrc.len() as u32);
        rsrc.extend_from_slice(&next_payload_off.to_le_bytes()); // OffsetToData (relocated to RVA)
        rsrc.extend_from_slice(&(blob.len() as u32).to_le_bytes()); // Size
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // CodePage
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        let aligned = (blob.len() + 3) & !3;
        next_payload_off += aligned as u32;
    }

    // Payload bytes (4-byte aligned)
    for blob in &all_blobs {
        rsrc.extend_from_slice(blob);
        while rsrc.len() % 4 != 0 {
            rsrc.push(0);
        }
    }

    // Assemble x86_64 COFF `.o`
    let raw_ptr: u32 = 20 + 40;
    let reloc_ptr: u32 = raw_ptr + rsrc.len() as u32;
    let sym_ptr: u32 = reloc_ptr + (relocs.len() * 10) as u32;

    let mut obj = Vec::with_capacity(sym_ptr as usize + 22);
    // COFF File Header (20 bytes)
    obj.extend_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    obj.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    obj.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    obj.extend_from_slice(&sym_ptr.to_le_bytes()); // PointerToSymbolTable
    obj.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    obj.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    obj.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section Header `.rsrc` (40 bytes)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    obj.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    obj.extend_from_slice(&raw_ptr.to_le_bytes()); // PointerToRawData
    obj.extend_from_slice(&reloc_ptr.to_le_bytes()); // PointerToRelocations
    obj.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    obj.extend_from_slice(&(relocs.len() as u16).to_le_bytes()); // NumberOfRelocations
    obj.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    obj.extend_from_slice(&0x4000_0040u32.to_le_bytes()); // INITIALIZED_DATA | MEM_READ

    // Section Data
    obj.extend_from_slice(&rsrc);

    // Relocations (10 bytes each: IMAGE_REL_AMD64_ADDR32NB = 3)
    for r_off in relocs {
        obj.extend_from_slice(&r_off.to_le_bytes());
        obj.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex 0 (`.rsrc`)
        obj.extend_from_slice(&3u16.to_le_bytes()); // IMAGE_REL_AMD64_ADDR32NB
    }

    // Symbol Table: 1 entry (`.rsrc`, 18 bytes) + empty String Table size (4 bytes)
    obj.extend_from_slice(b".rsrc\0\0\0");
    obj.extend_from_slice(&0u32.to_le_bytes()); // Value
    obj.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber (1-based)
    obj.extend_from_slice(&0u16.to_le_bytes()); // Type
    obj.push(3u8); // IMAGE_SYM_CLASS_STATIC
    obj.push(0u8); // NumberOfAuxSymbols
    obj.extend_from_slice(&4u32.to_le_bytes()); // String table size = 4 (empty)

    Some(obj)
}
