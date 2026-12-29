use crate::binary::{
    build_elf_layout, build_macho_layout, build_pe_layout, extract_fat_primary, format_ms_guid,
    map_file_offset_to_rva, pe_machine_name, read_binary_bytes, translate_rva_in_layout,
    BinaryImageLayout,
};
use common::{DebugError, Result};
use goblin::mach::load_command::CommandVariant;
use goblin::mach::Mach;
use goblin::Object;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Verified,
    Mismatch,
    Unverified,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityCheck {
    pub field: String,
    pub expected: Value,
    pub observed: Value,
    pub matched: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComparisonResult {
    pub verdict: Verdict,
    pub summary: String,
    pub checks: Vec<IdentityCheck>,
    pub provenance: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeIdentity {
    pub machine: u16,
    pub machine_name: String,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub checksum: u32,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub codeview_guid: Option<String>,
    pub codeview_age: Option<u32>,
    pub pdb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfIdentity {
    pub class: u8,
    pub little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub arch: String,
    pub e_entry: u64,
    pub e_phnum: u16,
    pub image_base: u64,
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoIdentity {
    pub is_64: bool,
    pub cputype: u32,
    pub arch: String,
    pub filetype: u32,
    pub image_base: u64,
    pub entry_point: u64,
    pub uuid: Option<String>,
    pub fat_slice_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileIdentity {
    pub path: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub format: String,
    pub arch: String,
    pub bitness: u8,
    pub image_base: u64,
    pub pe: Option<PeIdentity>,
    pub elf: Option<ElfIdentity>,
    pub macho: Option<MachoIdentity>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveModuleHints {
    pub name: Option<String>,
    pub path: Option<String>,
    pub base_address: u64,
    pub size: Option<u64>,
    pub timestamp: Option<u32>,
    pub checksum: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LivePeHeader {
    pub machine: u16,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub checksum: u32,
    pub entry_point_rva: u32,
    pub debug_dir_rva: Option<u32>,
    pub debug_dir_size: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveCodeView {
    pub guid: String,
    pub age: u32,
    pub pdb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveElfHeader {
    pub class: u8,
    pub little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveElfNoteRange {
    pub vaddr: u64,
    pub memsz: u64,
}

pub fn normalize_guid(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn format_macho_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

fn extract_macho_uuid(macho: &goblin::mach::MachO<'_>) -> Option<String> {
    for lc in &macho.load_commands {
        if let CommandVariant::Uuid(cmd) = lc.command {
            return Some(format_macho_uuid(&cmd.uuid));
        }
    }
    None
}

fn build_macho_identity(
    macho: &goblin::mach::MachO<'_>,
    slice_offset: u64,
    fat_slice_offset: Option<u64>,
) -> (FileIdentity, BinaryImageLayout) {
    let layout = build_macho_layout(macho, slice_offset);
    let arch = goblin::mach::constants::cputype::get_arch_name_from_types(
        macho.header.cputype(),
        macho.header.cpusubtype(),
    )
    .unwrap_or("unknown")
    .to_string();
    let format = if macho.is_64 { "macho64" } else { "macho32" };
    let bitness = if macho.is_64 { 64 } else { 32 };
    let image_base = layout.image_base;
    let id = FileIdentity {
        path: String::new(),
        size_bytes: 0,
        sha256: String::new(),
        format: format.into(),
        arch: arch.clone(),
        bitness,
        image_base,
        pe: None,
        elf: None,
        macho: Some(MachoIdentity {
            is_64: macho.is_64,
            cputype: macho.header.cputype(),
            arch,
            filetype: macho.header.filetype,
            image_base,
            entry_point: macho.entry,
            uuid: extract_macho_uuid(macho),
            fat_slice_offset,
        }),
    };
    (id, layout)
}

pub fn extract_file_identity(path: &str) -> Result<(FileIdentity, BinaryImageLayout)> {
    let (resolved, bytes, sha256) = read_binary_bytes(path)?;
    let size_bytes = bytes.len();
    let mut result = match Object::parse(&bytes).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to parse binary '{}': {e}", resolved),
    })? {
        Object::PE(pe) => {
            let layout = build_pe_layout(&pe);
            let coff = &pe.header.coff_header;
            let opt = pe.header.optional_header.as_ref();
            let size_of_image = opt.map(|o| o.windows_fields.size_of_image).unwrap_or(0);
            let checksum = opt.map(|o| o.windows_fields.check_sum).unwrap_or(0);
            let entry_point_rva = opt
                .map(|o| o.standard_fields.address_of_entry_point)
                .unwrap_or(pe.entry);
            let (codeview_guid, codeview_age, pdb_path) = pe
                .debug_data
                .as_ref()
                .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
                .map(|cv| {
                    let guid = format_ms_guid(&cv.signature).to_ascii_uppercase();
                    let name = std::str::from_utf8(cv.filename)
                        .unwrap_or("")
                        .trim_end_matches('\0')
                        .to_string();
                    let pdb = if name.is_empty() { None } else { Some(name) };
                    (Some(guid), Some(cv.age), pdb)
                })
                .unwrap_or((None, None, None));
            let arch = pe_machine_name(coff.machine);
            let bitness = if pe.is_64 { 64 } else { 32 };
            let image_base = layout.image_base;
            let id = FileIdentity {
                path: resolved.clone(),
                size_bytes,
                sha256: sha256.clone(),
                format: if pe.is_64 { "pe32+" } else { "pe32" }.into(),
                arch: arch.clone(),
                bitness,
                image_base,
                pe: Some(PeIdentity {
                    machine: coff.machine,
                    machine_name: arch,
                    timestamp: coff.time_date_stamp,
                    size_of_image,
                    checksum,
                    entry_point_rva,
                    image_base,
                    codeview_guid,
                    codeview_age,
                    pdb_path,
                }),
                elf: None,
                macho: None,
            };
            (id, layout)
        }
        Object::Elf(elf) => {
            let layout = build_elf_layout(&elf);
            let mut build_id = None;
            if let Some(notes) = elf.iter_note_headers(&bytes) {
                for note in notes.flatten() {
                    if note.n_type == goblin::elf::note::NT_GNU_BUILD_ID && note.name == "GNU" {
                        build_id = Some(common::to_hex(note.desc));
                        break;
                    }
                }
            }
            let arch = goblin::elf::header::machine_to_str(elf.header.e_machine).to_string();
            let bitness = if elf.is_64 { 64 } else { 32 };
            let image_base = layout.image_base;
            let id = FileIdentity {
                path: resolved.clone(),
                size_bytes,
                sha256: sha256.clone(),
                format: if elf.is_64 { "elf64" } else { "elf32" }.into(),
                arch: arch.clone(),
                bitness,
                image_base,
                pe: None,
                elf: Some(ElfIdentity {
                    class: if elf.is_64 { 2 } else { 1 },
                    little_endian: elf.little_endian,
                    e_type: elf.header.e_type,
                    e_machine: elf.header.e_machine,
                    arch,
                    e_entry: elf.header.e_entry,
                    e_phnum: elf.header.e_phnum,
                    image_base,
                    build_id,
                }),
                macho: None,
            };
            (id, layout)
        }
        Object::Mach(Mach::Binary(macho)) => build_macho_identity(&macho, 0, None),
        Object::Mach(Mach::Fat(multi)) => {
            let (slice_offset, macho) = extract_fat_primary(&multi)?;
            build_macho_identity(&macho, slice_offset, Some(slice_offset))
        }
        _ => {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "File '{}' is not a supported PE, ELF, or Mach-O executable image",
                    resolved
                ),
            });
        }
    };
    result.0.path = resolved;
    result.0.size_bytes = size_bytes;
    result.0.sha256 = sha256;
    Ok(result)
}

fn read_u16(bytes: &[u8], offset: usize, le: bool) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(slice)
    } else {
        u16::from_be_bytes(slice)
    })
}

fn read_u32(bytes: &[u8], offset: usize, le: bool) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

fn read_u64(bytes: &[u8], offset: usize, le: bool) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(slice)
    } else {
        u64::from_be_bytes(slice)
    })
}

pub fn parse_live_pe_header(bytes: &[u8]) -> Option<LivePeHeader> {
    if bytes.get(0..2)? != b"MZ" {
        return None;
    }
    let e_lfanew = usize::try_from(read_u32(bytes, 0x3c, true)?).ok()?;
    if bytes.get(e_lfanew..e_lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew.checked_add(4)?;
    let machine = read_u16(bytes, coff, true)?;
    let timestamp = read_u32(bytes, coff.checked_add(4)?, true)?;
    let size_of_opt = usize::from(read_u16(bytes, coff.checked_add(16)?, true)?);
    let opt = coff.checked_add(20)?;
    if opt.checked_add(size_of_opt)? > bytes.len() {
        return None;
    }
    let magic = read_u16(bytes, opt, true)?;
    let (num_rva_off, dd_off) = match magic {
        0x10b => (92usize, 96usize),
        0x20b => (108usize, 112usize),
        _ => return None,
    };
    if size_of_opt < 68 {
        return None;
    }
    let entry_point_rva = read_u32(bytes, opt.checked_add(16)?, true)?;
    let size_of_image = read_u32(bytes, opt.checked_add(56)?, true)?;
    let checksum = read_u32(bytes, opt.checked_add(64)?, true)?;
    let mut debug_dir_rva = None;
    let mut debug_dir_size = None;
    if size_of_opt >= dd_off + 56 {
        let num_dirs = read_u32(bytes, opt.checked_add(num_rva_off)?, true)?;
        if num_dirs > 6 {
            let entry = opt.checked_add(dd_off + 6 * 8)?;
            let rva = read_u32(bytes, entry, true)?;
            let size = read_u32(bytes, entry.checked_add(4)?, true)?;
            if rva != 0 && size != 0 {
                debug_dir_rva = Some(rva);
                debug_dir_size = Some(size);
            }
        }
    }
    Some(LivePeHeader {
        machine,
        timestamp,
        size_of_image,
        checksum,
        entry_point_rva,
        debug_dir_rva,
        debug_dir_size,
    })
}

pub fn parse_live_pe_debug_directory(dir_bytes: &[u8]) -> Vec<(u32, u32, u32)> {
    let mut out = Vec::new();
    let entry_size = 28usize;
    let count = dir_bytes.len() / entry_size;
    for i in 0..count {
        let base = i * entry_size;
        let Some(entry_type) = read_u32(dir_bytes, base + 12, true) else {
            break;
        };
        let Some(size_of_data) = read_u32(dir_bytes, base + 16, true) else {
            break;
        };
        let Some(address_of_raw_data) = read_u32(dir_bytes, base + 20, true) else {
            break;
        };
        if entry_type == 2 && address_of_raw_data != 0 && size_of_data >= 24 {
            out.push((entry_type, address_of_raw_data, size_of_data));
        }
    }
    out
}

pub fn parse_rsds_codeview(bytes: &[u8]) -> Option<LiveCodeView> {
    if bytes.len() < 24 || bytes.get(0..4)? != b"RSDS" {
        return None;
    }
    let sig: [u8; 16] = bytes.get(4..20)?.try_into().ok()?;
    let guid = format_ms_guid(&sig).to_ascii_uppercase();
    let age = read_u32(bytes, 20, true)?;
    let tail = &bytes[24..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let pdb_path = std::str::from_utf8(&tail[..end])
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(LiveCodeView {
        guid,
        age,
        pdb_path,
    })
}

pub fn parse_live_elf_header(bytes: &[u8]) -> Option<(LiveElfHeader, Vec<LiveElfNoteRange>)> {
    if bytes.get(0..4)? != b"\x7fELF" || bytes.len() < 52 {
        return None;
    }
    let class = *bytes.get(4)?;
    let data = *bytes.get(5)?;
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (e_type, e_machine, e_entry, e_phoff, e_phentsize, e_phnum) = match class {
        1 => (
            read_u16(bytes, 16, le)?,
            read_u16(bytes, 18, le)?,
            u64::from(read_u32(bytes, 24, le)?),
            u64::from(read_u32(bytes, 28, le)?),
            read_u16(bytes, 42, le)?,
            read_u16(bytes, 44, le)?,
        ),
        2 => {
            if bytes.len() < 64 {
                return None;
            }
            (
                read_u16(bytes, 16, le)?,
                read_u16(bytes, 18, le)?,
                read_u64(bytes, 24, le)?,
                read_u64(bytes, 32, le)?,
                read_u16(bytes, 54, le)?,
                read_u16(bytes, 56, le)?,
            )
        }
        _ => return None,
    };
    let mut notes = Vec::new();
    let phent = usize::from(e_phentsize);
    let min_phent = if class == 2 { 56usize } else { 32usize };
    if phent >= min_phent && e_phnum <= 256 {
        if let Ok(phoff) = usize::try_from(e_phoff) {
            for idx in 0..usize::from(e_phnum) {
                let Some(base) = phoff.checked_add(idx.checked_mul(phent)?) else {
                    break;
                };
                if base.checked_add(phent).is_none_or(|end| end > bytes.len()) {
                    break;
                }
                let p_type = read_u32(bytes, base, le)?;
                if p_type == 4 {
                    let (vaddr, memsz) = if class == 2 {
                        (
                            read_u64(bytes, base + 16, le)?,
                            read_u64(bytes, base + 40, le)?,
                        )
                    } else {
                        (
                            u64::from(read_u32(bytes, base + 8, le)?),
                            u64::from(read_u32(bytes, base + 20, le)?),
                        )
                    };
                    if memsz > 0 {
                        notes.push(LiveElfNoteRange { vaddr, memsz });
                    }
                }
            }
        }
    }
    Some((
        LiveElfHeader {
            class,
            little_endian: le,
            e_type,
            e_machine,
            e_entry,
            e_phoff,
            e_phentsize,
            e_phnum,
        },
        notes,
    ))
}

fn align4(val: usize) -> Option<usize> {
    val.checked_add(3).map(|v| v & !3)
}

pub fn parse_gnu_build_id_from_note_bytes(bytes: &[u8], little_endian: bool) -> Option<String> {
    let mut offset = 0usize;
    while offset.checked_add(12)? <= bytes.len() {
        let namesz = usize::try_from(read_u32(bytes, offset, little_endian)?).ok()?;
        let descsz = usize::try_from(read_u32(bytes, offset + 4, little_endian)?).ok()?;
        let n_type = read_u32(bytes, offset + 8, little_endian)?;
        let name_start = offset + 12;
        let name_aligned = align4(namesz)?;
        let desc_start = name_start.checked_add(name_aligned)?;
        let desc_aligned = align4(descsz)?;
        let next = desc_start.checked_add(desc_aligned)?;
        if next > bytes.len() {
            break;
        }
        let name = bytes.get(name_start..name_start.checked_add(namesz)?)?;
        let trimmed_name = name.strip_suffix(b"\0").unwrap_or(name);
        if n_type == 3 && trimmed_name == b"GNU" && descsz > 0 {
            let desc = bytes.get(desc_start..desc_start.checked_add(descsz)?)?;
            return Some(common::to_hex(desc));
        }
        offset = next;
    }
    None
}

pub fn compare_file_to_file(primary: &FileIdentity, other: &FileIdentity) -> ComparisonResult {
    let sha_match = primary.sha256.eq_ignore_ascii_case(&other.sha256);
    let checks = vec![IdentityCheck {
        field: "sha256".into(),
        expected: json!(primary.sha256),
        observed: json!(other.sha256),
        matched: sha_match,
        source: "file_bytes".into(),
    }];
    let verdict = if sha_match {
        Verdict::Verified
    } else {
        Verdict::Mismatch
    };
    let summary = if sha_match {
        format!("Binary SHA-256 matches '{}'", other.path)
    } else {
        format!("Binary SHA-256 mismatches '{}'", other.path)
    };
    ComparisonResult {
        verdict,
        summary,
        checks,
        provenance: json!({
            "kind": "file",
            "compare_path": other.path,
            "compare_size_bytes": other.size_bytes,
            "compare_format": other.format,
        }),
    }
}

pub fn compare_file_to_pdb(primary: &FileIdentity, pdb_info: &Value) -> ComparisonResult {
    let pdb_path = pdb_info
        .get("pdb_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let Some(pe) = primary.pe.as_ref() else {
        return ComparisonResult {
            verdict: Verdict::Mismatch,
            summary: format!(
                "PDB '{}' comparison requires a PE binary, got {}",
                pdb_path, primary.format
            ),
            checks: vec![IdentityCheck {
                field: "format".into(),
                expected: json!("pe32/pe32+"),
                observed: json!(primary.format),
                matched: false,
                source: "file_header".into(),
            }],
            provenance: json!({
                "kind": "pdb",
                "pdb_path": pdb_path,
            }),
        };
    };
    let Some(expected_guid) = pe.codeview_guid.as_deref() else {
        return ComparisonResult {
            verdict: Verdict::Unverified,
            summary: "PE binary has no CodeView RSDS GUID to verify against PDB".into(),
            checks: Vec::new(),
            provenance: json!({
                "kind": "pdb",
                "pdb_path": pdb_path,
                "reason": "missing_pe_codeview",
            }),
        };
    };
    let Some(expected_age) = pe.codeview_age else {
        return ComparisonResult {
            verdict: Verdict::Unverified,
            summary: "PE binary has no CodeView age to verify against PDB".into(),
            checks: Vec::new(),
            provenance: json!({
                "kind": "pdb",
                "pdb_path": pdb_path,
                "reason": "missing_pe_codeview_age",
            }),
        };
    };
    let Some(observed_guid_raw) = pdb_info.get("guid").and_then(Value::as_str) else {
        return ComparisonResult {
            verdict: Verdict::Unverified,
            summary: format!("PDB '{}' did not report a GUID", pdb_path),
            checks: Vec::new(),
            provenance: json!({
                "kind": "pdb",
                "pdb_path": pdb_path,
                "reason": "missing_pdb_guid",
            }),
        };
    };
    let expected_norm = normalize_guid(expected_guid);
    let observed_norm = normalize_guid(observed_guid_raw);
    let guid_match = !expected_norm.is_empty() && expected_norm == observed_norm;
    let mut checks = vec![IdentityCheck {
        field: "codeview_guid".into(),
        expected: json!(expected_guid),
        observed: json!(observed_guid_raw.to_ascii_uppercase()),
        matched: guid_match,
        source: "pdb_header".into(),
    }];

    let observed_age = pdb_info
        .get("dbi_age")
        .and_then(Value::as_u64)
        .or_else(|| pdb_info.get("age").and_then(Value::as_u64));
    let age_match = match observed_age {
        Some(age) => {
            let matched = age == u64::from(expected_age);
            checks.push(IdentityCheck {
                field: "codeview_age".into(),
                expected: json!(expected_age),
                observed: json!(age),
                matched,
                source: if pdb_info.get("dbi_age").and_then(Value::as_u64).is_some() {
                    "pdb_dbi_age".into()
                } else {
                    "pdb_age".into()
                },
            });
            matched
        }
        None => {
            return ComparisonResult {
                verdict: Verdict::Unverified,
                summary: format!("PDB '{}' did not report age metadata", pdb_path),
                checks,
                provenance: json!({
                    "kind": "pdb",
                    "pdb_path": pdb_path,
                    "reason": "missing_pdb_age",
                }),
            };
        }
    };

    let verdict = if guid_match && age_match {
        Verdict::Verified
    } else {
        Verdict::Mismatch
    };
    let summary = if verdict == Verdict::Verified {
        format!("PE CodeView GUID and age match PDB '{}'", pdb_path)
    } else {
        format!("PE CodeView GUID/age mismatches PDB '{}'", pdb_path)
    };
    ComparisonResult {
        verdict,
        summary,
        checks,
        provenance: json!({
            "kind": "pdb",
            "pdb_path": pdb_path,
            "pdb_machine": pdb_info.get("machine"),
        }),
    }
}

pub fn compare_file_to_ida(primary: &FileIdentity, ida_meta: &Value) -> ComparisonResult {
    let idb_path = ida_meta.get("idb_path").cloned().unwrap_or(Value::Null);
    let image_base = ida_meta.get("image_base").cloned().unwrap_or(Value::Null);
    let mut checks = Vec::new();
    let observed_sha = ida_meta
        .get("input_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(ida_sha) = observed_sha else {
        return ComparisonResult {
            verdict: Verdict::Unverified,
            summary: "IDA database metadata did not report input_sha256".into(),
            checks,
            provenance: json!({
                "kind": "ida",
                "idb_path": idb_path,
                "image_base": image_base,
                "reason": "missing_input_sha256",
            }),
        };
    };

    let sha_match = primary.sha256.eq_ignore_ascii_case(ida_sha);
    checks.push(IdentityCheck {
        field: "input_sha256".into(),
        expected: json!(primary.sha256),
        observed: json!(ida_sha.to_ascii_lowercase()),
        matched: sha_match,
        source: "ida_metadata".into(),
    });
    if let Some(bitness) = ida_meta.get("bitness").and_then(Value::as_u64) {
        checks.push(IdentityCheck {
            field: "bitness".into(),
            expected: json!(primary.bitness),
            observed: json!(bitness),
            matched: bitness == u64::from(primary.bitness),
            source: "ida_metadata".into(),
        });
    }
    let verdict = if sha_match && checks.iter().all(|c| c.matched) {
        Verdict::Verified
    } else if !sha_match || checks.iter().any(|c| !c.matched) {
        Verdict::Mismatch
    } else {
        Verdict::Unverified
    };
    let summary = if verdict == Verdict::Verified {
        "IDA database input_sha256 matches binary".into()
    } else {
        "IDA database metadata mismatches binary".into()
    };
    ComparisonResult {
        verdict,
        summary,
        checks,
        provenance: json!({
            "kind": "ida",
            "idb_path": idb_path,
            "image_base": image_base,
            "ida_arch": ida_meta.get("arch").cloned().unwrap_or(Value::Null),
        }),
    }
}

pub fn compare_file_to_live_pe(
    primary: &FileIdentity,
    header: Option<&LivePeHeader>,
    codeview: Option<&LiveCodeView>,
    hints: &LiveModuleHints,
) -> ComparisonResult {
    let base_hex = format!("0x{:x}", hints.base_address);
    let Some(pe) = primary.pe.as_ref() else {
        return ComparisonResult {
            verdict: Verdict::Mismatch,
            summary: format!(
                "Live PE verification requires a PE binary, got {}",
                primary.format
            ),
            checks: vec![IdentityCheck {
                field: "format".into(),
                expected: json!("pe32/pe32+"),
                observed: json!(primary.format),
                matched: false,
                source: "file_header".into(),
            }],
            provenance: json!({
                "kind": "live_pe",
                "base_address": base_hex,
                "module_name": hints.name,
                "module_path": hints.path,
            }),
        };
    };

    let mut checks = Vec::new();
    if let Some(h) = header {
        checks.push(IdentityCheck {
            field: "machine".into(),
            expected: json!(pe.machine),
            observed: json!(h.machine),
            matched: h.machine == pe.machine,
            source: "live_pe_header".into(),
        });
        checks.push(IdentityCheck {
            field: "size_of_image".into(),
            expected: json!(pe.size_of_image),
            observed: json!(h.size_of_image),
            matched: h.size_of_image == pe.size_of_image,
            source: "live_pe_header".into(),
        });
        checks.push(IdentityCheck {
            field: "timestamp".into(),
            expected: json!(pe.timestamp),
            observed: json!(h.timestamp),
            matched: h.timestamp == pe.timestamp,
            source: "live_pe_header".into(),
        });
        checks.push(IdentityCheck {
            field: "entry_point_rva".into(),
            expected: json!(format!("0x{:x}", pe.entry_point_rva)),
            observed: json!(format!("0x{:x}", h.entry_point_rva)),
            matched: h.entry_point_rva == pe.entry_point_rva,
            source: "live_pe_header".into(),
        });
        checks.push(IdentityCheck {
            field: "checksum".into(),
            expected: json!(pe.checksum),
            observed: json!(h.checksum),
            matched: h.checksum == pe.checksum,
            source: "live_pe_header".into(),
        });
        if let (Some(exp_guid), Some(cv)) = (pe.codeview_guid.as_deref(), codeview) {
            let guid_matched = normalize_guid(exp_guid) == normalize_guid(&cv.guid);
            checks.push(IdentityCheck {
                field: "codeview_guid".into(),
                expected: json!(exp_guid),
                observed: json!(cv.guid),
                matched: guid_matched,
                source: "live_pe_codeview".into(),
            });
            if let Some(exp_age) = pe.codeview_age {
                checks.push(IdentityCheck {
                    field: "codeview_age".into(),
                    expected: json!(exp_age),
                    observed: json!(cv.age),
                    matched: cv.age == exp_age,
                    source: "live_pe_codeview".into(),
                });
            }
        }
    } else {
        if let Some(sz) = hints.size {
            checks.push(IdentityCheck {
                field: "size_of_image".into(),
                expected: json!(pe.size_of_image),
                observed: json!(sz),
                matched: sz == u64::from(pe.size_of_image),
                source: "module_listing".into(),
            });
        }
        if let Some(ts) = hints.timestamp {
            checks.push(IdentityCheck {
                field: "timestamp".into(),
                expected: json!(pe.timestamp),
                observed: json!(ts),
                matched: ts == pe.timestamp,
                source: "module_listing".into(),
            });
        }
        if let Some(cs) = hints.checksum {
            checks.push(IdentityCheck {
                field: "checksum".into(),
                expected: json!(pe.checksum),
                observed: json!(cs),
                matched: cs == pe.checksum,
                source: "module_listing".into(),
            });
        }
    }

    let any_mismatch = checks.iter().any(|c| !c.matched);
    let strong_cv = codeview.is_some()
        && pe.codeview_guid.is_some()
        && checks
            .iter()
            .any(|c| c.field == "codeview_guid" && c.matched);
    let strong_hdr = header.is_some()
        && [
            "machine",
            "size_of_image",
            "timestamp",
            "entry_point_rva",
            "checksum",
        ]
        .iter()
        .all(|f| checks.iter().any(|c| c.field == *f && c.matched));

    let verdict = if any_mismatch {
        Verdict::Mismatch
    } else if header.is_some() && (strong_cv || strong_hdr) {
        Verdict::Verified
    } else {
        Verdict::Unverified
    };

    let summary = match verdict {
        Verdict::Verified => format!("Live PE module at {base_hex} matches binary headers"),
        Verdict::Mismatch => format!("Live PE module at {base_hex} mismatches binary headers"),
        Verdict::Unverified => format!(
            "Live PE module at {base_hex} could not be strongly verified from memory headers"
        ),
    };

    ComparisonResult {
        verdict,
        summary,
        checks,
        provenance: json!({
            "kind": "live_pe",
            "base_address": base_hex,
            "module_name": hints.name,
            "module_path": hints.path,
            "header_read": header.is_some(),
            "codeview_read": codeview.is_some(),
        }),
    }
}

pub fn compare_file_to_live_elf(
    primary: &FileIdentity,
    header: Option<&LiveElfHeader>,
    build_id: Option<&str>,
    hints: &LiveModuleHints,
) -> ComparisonResult {
    let base_hex = format!("0x{:x}", hints.base_address);
    let Some(elf) = primary.elf.as_ref() else {
        return ComparisonResult {
            verdict: Verdict::Mismatch,
            summary: format!(
                "Live ELF verification requires an ELF binary, got {}",
                primary.format
            ),
            checks: vec![IdentityCheck {
                field: "format".into(),
                expected: json!("elf32/elf64"),
                observed: json!(primary.format),
                matched: false,
                source: "file_header".into(),
            }],
            provenance: json!({
                "kind": "live_elf",
                "base_address": base_hex,
                "module_name": hints.name,
                "module_path": hints.path,
            }),
        };
    };

    let mut checks = Vec::new();
    if let Some(h) = header {
        checks.push(IdentityCheck {
            field: "class".into(),
            expected: json!(elf.class),
            observed: json!(h.class),
            matched: h.class == elf.class,
            source: "live_elf_header".into(),
        });
        checks.push(IdentityCheck {
            field: "little_endian".into(),
            expected: json!(elf.little_endian),
            observed: json!(h.little_endian),
            matched: h.little_endian == elf.little_endian,
            source: "live_elf_header".into(),
        });
        checks.push(IdentityCheck {
            field: "e_machine".into(),
            expected: json!(elf.e_machine),
            observed: json!(h.e_machine),
            matched: h.e_machine == elf.e_machine,
            source: "live_elf_header".into(),
        });
        checks.push(IdentityCheck {
            field: "e_type".into(),
            expected: json!(elf.e_type),
            observed: json!(h.e_type),
            matched: h.e_type == elf.e_type,
            source: "live_elf_header".into(),
        });
        checks.push(IdentityCheck {
            field: "e_entry".into(),
            expected: json!(format!("0x{:x}", elf.e_entry)),
            observed: json!(format!("0x{:x}", h.e_entry)),
            matched: h.e_entry == elf.e_entry,
            source: "live_elf_header".into(),
        });
        checks.push(IdentityCheck {
            field: "e_phnum".into(),
            expected: json!(elf.e_phnum),
            observed: json!(h.e_phnum),
            matched: h.e_phnum == elf.e_phnum,
            source: "live_elf_header".into(),
        });
        if let (Some(exp_id), Some(obs_id)) = (elf.build_id.as_deref(), build_id) {
            checks.push(IdentityCheck {
                field: "build_id".into(),
                expected: json!(exp_id),
                observed: json!(obs_id),
                matched: exp_id.eq_ignore_ascii_case(obs_id),
                source: "live_elf_note".into(),
            });
        }
    }

    let any_mismatch = checks.iter().any(|c| !c.matched);
    let strong_build_id = elf.build_id.is_some()
        && build_id.is_some()
        && checks.iter().any(|c| c.field == "build_id" && c.matched);
    let strong_hdr = header.is_some()
        && elf.build_id.is_none()
        && [
            "class",
            "little_endian",
            "e_machine",
            "e_type",
            "e_entry",
            "e_phnum",
        ]
        .iter()
        .all(|f| checks.iter().any(|c| c.field == *f && c.matched));

    let verdict = if any_mismatch {
        Verdict::Mismatch
    } else if header.is_some() && (strong_build_id || strong_hdr) {
        Verdict::Verified
    } else {
        Verdict::Unverified
    };

    let summary = match verdict {
        Verdict::Verified => format!("Live ELF module at {base_hex} matches binary headers"),
        Verdict::Mismatch => format!("Live ELF module at {base_hex} mismatches binary headers"),
        Verdict::Unverified => format!(
            "Live ELF module at {base_hex} could not be strongly verified from memory headers"
        ),
    };

    ComparisonResult {
        verdict,
        summary,
        checks,
        provenance: json!({
            "kind": "live_elf",
            "base_address": base_hex,
            "module_name": hints.name,
            "module_path": hints.path,
            "header_read": header.is_some(),
            "build_id_read": build_id.is_some(),
        }),
    }
}

pub fn correlate_rva(
    layout: &BinaryImageLayout,
    rva: u64,
    live_base: Option<u64>,
    ida_image_base: Option<u64>,
) -> Value {
    let mut base = translate_rva_in_layout(layout, rva, live_base);
    if let Value::Object(ref mut map) = base {
        let runtime_va = map.get("runtime_va").cloned().unwrap_or(Value::Null);
        map.insert("live_va".into(), runtime_va);
        map.insert(
            "ida_ea".into(),
            match ida_image_base {
                Some(ida_base) => json!(format!("0x{:x}", ida_base.saturating_add(rva))),
                None => Value::Null,
            },
        );
    }
    base
}

pub fn file_offset_to_rva(layout: &BinaryImageLayout, file_offset: u64) -> Option<(u64, String)> {
    map_file_offset_to_rva(layout, file_offset).map(|(rva, sec)| (rva, sec.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn write_temp_bin(name: &str, bytes: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "umbra-identity-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn synthetic_pe64_with_codeview(
        timestamp: u32,
        guid_bytes: [u8; 16],
        age: u32,
        pdb_name: &str,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x600];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let pe = 0x80usize;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[pe + 8..pe + 12].copy_from_slice(&timestamp.to_le_bytes());
        buf[pe + 20..pe + 22].copy_from_slice(&0xf0u16.to_le_bytes());
        buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 64..opt + 68].copy_from_slice(&0x12345678u32.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let dd_debug = opt + 112 + 6 * 8;
        buf[dd_debug..dd_debug + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        buf[dd_debug + 4..dd_debug + 8].copy_from_slice(&28u32.to_le_bytes());

        let sec = opt + 0xf0;
        buf[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        buf[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

        let rsds_rva = 0x1120u32;
        let rsds_file = 0x320usize;
        let rsds_size = 24usize + pdb_name.len() + 1;

        let dbg_file = 0x300usize;
        buf[dbg_file + 4..dbg_file + 8].copy_from_slice(&timestamp.to_le_bytes());
        buf[dbg_file + 12..dbg_file + 16].copy_from_slice(&2u32.to_le_bytes());
        buf[dbg_file + 16..dbg_file + 20].copy_from_slice(&(rsds_size as u32).to_le_bytes());
        buf[dbg_file + 20..dbg_file + 24].copy_from_slice(&rsds_rva.to_le_bytes());
        buf[dbg_file + 24..dbg_file + 28].copy_from_slice(&(rsds_file as u32).to_le_bytes());

        buf[rsds_file..rsds_file + 4].copy_from_slice(b"RSDS");
        buf[rsds_file + 4..rsds_file + 20].copy_from_slice(&guid_bytes);
        buf[rsds_file + 20..rsds_file + 24].copy_from_slice(&age.to_le_bytes());
        buf[rsds_file + 24..rsds_file + 24 + pdb_name.len()].copy_from_slice(pdb_name.as_bytes());
        buf[rsds_file + 24 + pdb_name.len()] = 0;

        buf
    }

    fn synthetic_elf64_with_build_id(build_id: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x300];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let ph0 = 64usize;
        buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes());
        buf[ph0 + 24..ph0 + 32].copy_from_slice(&0u64.to_le_bytes());
        buf[ph0 + 32..ph0 + 40].copy_from_slice(&0x300u64.to_le_bytes());
        buf[ph0 + 40..ph0 + 48].copy_from_slice(&0x300u64.to_le_bytes());
        buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let note_off = 0x100usize;
        let note_len = 12 + 4 + ((build_id.len() + 3) & !3);
        let ph1 = ph0 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&4u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&4u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&(note_off as u64).to_le_bytes());
        buf[ph1 + 24..ph1 + 32].copy_from_slice(&(note_off as u64).to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&(note_len as u64).to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&(note_len as u64).to_le_bytes());
        buf[ph1 + 48..ph1 + 56].copy_from_slice(&4u64.to_le_bytes());

        buf[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
        buf[note_off + 4..note_off + 8].copy_from_slice(&(build_id.len() as u32).to_le_bytes());
        buf[note_off + 8..note_off + 12].copy_from_slice(&3u32.to_le_bytes());
        buf[note_off + 12..note_off + 16].copy_from_slice(b"GNU\0");
        buf[note_off + 16..note_off + 16 + build_id.len()].copy_from_slice(build_id);
        buf
    }

    fn synthetic_macho64_with_uuid(uuid: [u8; 16]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x300];
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        buf[8..12].copy_from_slice(&3u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&(72u32 + 24u32).to_le_bytes());
        buf[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes());

        let seg = 32usize;
        buf[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[seg + 4..seg + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[seg + 8..seg + 16].copy_from_slice(b"__TEXT\0\0");
        buf[seg + 24..seg + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[seg + 32..seg + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[seg + 40..seg + 48].copy_from_slice(&0u64.to_le_bytes());
        buf[seg + 48..seg + 56].copy_from_slice(&0x300u64.to_le_bytes());
        buf[seg + 56..seg + 60].copy_from_slice(&5u32.to_le_bytes());
        buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes());

        let lc_uuid = seg + 72;
        buf[lc_uuid..lc_uuid + 4].copy_from_slice(&0x1bu32.to_le_bytes());
        buf[lc_uuid + 4..lc_uuid + 8].copy_from_slice(&24u32.to_le_bytes());
        buf[lc_uuid + 8..lc_uuid + 24].copy_from_slice(&uuid);
        buf
    }

    #[test]
    fn pe_identity_live_header_and_pdb_ida_checks() {
        let guid = [
            0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let pe_bytes = synthetic_pe64_with_codeview(0x6500_0001, guid, 3, "probe.pdb");
        let pe_path = write_temp_bin("probe.exe", &pe_bytes);
        let (file_id, layout) = extract_file_identity(pe_path.to_str().unwrap()).unwrap();
        let pe = file_id.pe.as_ref().unwrap();
        assert_eq!(pe.machine, 0x8664);
        assert_eq!(pe.timestamp, 0x6500_0001);
        assert_eq!(pe.codeview_age, Some(3));
        assert_eq!(pe.pdb_path.as_deref(), Some("probe.pdb"));
        let expected_guid = pe.codeview_guid.clone().unwrap();

        let live_hdr = parse_live_pe_header(&pe_bytes[..0x200]).unwrap();
        assert_eq!(live_hdr.debug_dir_rva, Some(0x1100));
        let dirs = parse_live_pe_debug_directory(&pe_bytes[0x300..0x31c]);
        assert_eq!(dirs, vec![(2, 0x1120, 34)]);
        let live_cv = parse_rsds_codeview(&pe_bytes[0x320..0x342]).unwrap();
        assert_eq!(live_cv.guid, expected_guid);
        assert_eq!(live_cv.age, 3);

        let hints = LiveModuleHints {
            name: Some("probe.exe".into()),
            path: Some(file_id.path.clone()),
            base_address: 0x7ff7_1000_0000,
            size: Some(0x2000),
            timestamp: None,
            checksum: None,
        };
        let verified = compare_file_to_live_pe(&file_id, Some(&live_hdr), Some(&live_cv), &hints);
        assert_eq!(verified.verdict, Verdict::Verified);

        let mut bad_hdr = live_hdr.clone();
        bad_hdr.timestamp += 1;
        let mismatch = compare_file_to_live_pe(&file_id, Some(&bad_hdr), Some(&live_cv), &hints);
        assert_eq!(mismatch.verdict, Verdict::Mismatch);

        let unverified = compare_file_to_live_pe(&file_id, None, None, &hints);
        assert_eq!(unverified.verdict, Verdict::Unverified);

        let pdb_ok = compare_file_to_pdb(
            &file_id,
            &json!({
                "pdb_path": "probe.pdb",
                "guid": expected_guid.to_ascii_lowercase(),
                "age": 1,
                "dbi_age": 3
            }),
        );
        assert_eq!(pdb_ok.verdict, Verdict::Verified);

        let pdb_bad = compare_file_to_pdb(
            &file_id,
            &json!({
                "pdb_path": "probe.pdb",
                "guid": expected_guid.to_ascii_lowercase(),
                "age": 2,
                "dbi_age": 2
            }),
        );
        assert_eq!(pdb_bad.verdict, Verdict::Mismatch);

        let ida_ok = compare_file_to_ida(
            &file_id,
            &json!({
                "input_sha256": file_id.sha256.to_ascii_uppercase(),
                "bitness": 64,
                "image_base": "0x140000000"
            }),
        );
        assert_eq!(ida_ok.verdict, Verdict::Verified);

        let ida_unverified = compare_file_to_ida(&file_id, &json!({"input_sha256": null}));
        assert_eq!(ida_unverified.verdict, Verdict::Unverified);

        let corr = correlate_rva(
            &layout,
            0x1010,
            Some(0x7ff7_1000_0000),
            Some(0x0001_4000_0000),
        );
        assert_eq!(corr["live_va"], "0x7ff710001010");
        assert_eq!(corr["ida_ea"], "0x140001010");

        let _ = std::fs::remove_dir_all(pe_path.parent().unwrap());
    }

    #[test]
    fn elf_and_macho_identity_extraction_and_comparison() {
        let build_id = [0xdeu8, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78];
        let elf_bytes = synthetic_elf64_with_build_id(&build_id);
        let elf_path = write_temp_bin("probe.elf", &elf_bytes);
        let (elf_file, _) = extract_file_identity(elf_path.to_str().unwrap()).unwrap();
        assert_eq!(
            elf_file.elf.as_ref().unwrap().build_id.as_deref(),
            Some("deadbeef12345678")
        );
        let (live_hdr, notes) = parse_live_elf_header(&elf_bytes).unwrap();
        assert_eq!(notes.len(), 1);
        let note_start = notes[0].vaddr as usize;
        let note_end = note_start + notes[0].memsz as usize;
        let parsed_id =
            parse_gnu_build_id_from_note_bytes(&elf_bytes[note_start..note_end], true).unwrap();
        let hints = LiveModuleHints {
            name: Some("probe.elf".into()),
            path: Some(elf_file.path.clone()),
            base_address: 0x5555_5555_4000,
            size: None,
            timestamp: None,
            checksum: None,
        };
        let elf_ok = compare_file_to_live_elf(&elf_file, Some(&live_hdr), Some(&parsed_id), &hints);
        assert_eq!(elf_ok.verdict, Verdict::Verified);

        let elf_bad =
            compare_file_to_live_elf(&elf_file, Some(&live_hdr), Some("0011223344556677"), &hints);
        assert_eq!(elf_bad.verdict, Verdict::Mismatch);
        let _ = std::fs::remove_dir_all(elf_path.parent().unwrap());

        let uuid = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let macho_bytes = synthetic_macho64_with_uuid(uuid);
        let macho_path = write_temp_bin("probe.macho", &macho_bytes);
        let (macho_file, _) = extract_file_identity(macho_path.to_str().unwrap()).unwrap();
        assert_eq!(
            macho_file.macho.as_ref().unwrap().uuid.as_deref(),
            Some("01020304-0506-0708-090A-0B0C0D0E0F10")
        );
        let _ = std::fs::remove_dir_all(macho_path.parent().unwrap());
    }
}
