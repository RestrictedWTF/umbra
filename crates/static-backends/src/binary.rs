use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{default_page_limit, normalize_filter, paginate, validate_limit};
use crate::validate_existing_file;
use common::{DebugError, Result};
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_LOAD};
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_NULL};
use goblin::mach::constants::{VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
use goblin::mach::Mach;
use goblin::pe::characteristic::{IMAGE_FILE_DLL, IMAGE_FILE_EXECUTABLE_IMAGE};
use goblin::pe::dll_characteristic::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
};
use goblin::pe::header::{COFF_MACHINE_ARM64, COFF_MACHINE_X86, COFF_MACHINE_X86_64};
use goblin::pe::section_table::{
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
};
use goblin::Object;
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_BINARY_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_STRING_MIN_LEN: usize = 4;
const MAX_STRING_MIN_LEN: usize = 256;
const MAX_COLLECTED_STRINGS: usize = 100_000;

fn default_min_len() -> usize {
    DEFAULT_STRING_MIN_LEN
}

fn default_string_encoding() -> StringEncoding {
    StringEncoding::Both
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AddressBasis {
    FileOffset,
    Rva,
    Va,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectArgs {
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionsArgs {
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolPageArgs {
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StringsArgs {
    pub path: String,
    #[serde(default = "default_min_len")]
    pub min_len: usize,
    #[serde(default = "default_string_encoding")]
    pub encoding: StringEncoding,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TranslateAddressArgs {
    pub path: String,
    pub address: Address,
    pub from: AddressBasis,
    #[serde(default)]
    pub module_base: Option<Address>,
}

pub struct MappedSection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub raw_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub uninitialized: bool,
}

pub struct BinaryImageLayout {
    pub image_base: u64,
    pub header_bytes: u64,
    pub last_section_file_end: u64,
    pub sections: Vec<MappedSection>,
}

pub(crate) fn read_binary_bytes(path: &str) -> Result<(String, Vec<u8>, String)> {
    let resolved = validate_existing_file(path, "path")?;
    let meta = std::fs::metadata(&resolved).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to stat '{}': {e}", resolved.display()),
    })?;
    if meta.len() > MAX_BINARY_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Binary file '{}' exceeds {MAX_BINARY_BYTES} byte safety limit ({} bytes)",
                resolved.display(),
                meta.len()
            ),
        });
    }
    let bytes = std::fs::read(&resolved).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to read '{}': {e}", resolved.display()),
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = common::to_hex(&hasher.finalize());
    Ok((resolved.to_string_lossy().into_owned(), bytes, sha256))
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    (entropy * 10_000.0).round() / 10_000.0
}

pub(crate) fn format_permissions(r: bool, w: bool, x: bool) -> String {
    format!(
        "{}{}{}",
        if r { 'r' } else { '-' },
        if w { 'w' } else { '-' },
        if x { 'x' } else { '-' }
    )
}

fn slice_for_section(bytes: &[u8], file_offset: u64, raw_size: u64) -> &[u8] {
    let start = usize::try_from(file_offset).unwrap_or(usize::MAX);
    if start >= bytes.len() {
        return &[];
    }
    let len = usize::try_from(raw_size).unwrap_or(usize::MAX);
    let end = start.saturating_add(len).min(bytes.len());
    &bytes[start..end]
}

pub(crate) fn pe_machine_name(machine: u16) -> String {
    match machine {
        COFF_MACHINE_X86 => "x86".into(),
        COFF_MACHINE_X86_64 => "x64".into(),
        COFF_MACHINE_ARM64 => "arm64".into(),
        other => format!("0x{other:04x}"),
    }
}

fn pe_subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "unknown",
    }
}

pub(crate) fn format_ms_guid(raw: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
        u16::from_le_bytes([raw[6], raw[7]]),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

fn pe_characteristics_list(chars: u16) -> Vec<&'static str> {
    let mut out = Vec::new();
    if chars & IMAGE_FILE_EXECUTABLE_IMAGE != 0 {
        out.push("executable_image");
    }
    if chars & IMAGE_FILE_DLL != 0 {
        out.push("dll");
    }
    if chars & 0x0020 != 0 {
        out.push("large_address_aware");
    }
    if chars & 0x0200 != 0 {
        out.push("debug_stripped");
    }
    if chars & 0x1000 != 0 {
        out.push("system");
    }
    out
}

fn pe_dll_characteristics_list(dll_chars: u16) -> Vec<&'static str> {
    let mut out = Vec::new();
    if dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0 {
        out.push("high_entropy_va");
    }
    if dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0 {
        out.push("dynamic_base");
    }
    if dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY != 0 {
        out.push("force_integrity");
    }
    if dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0 {
        out.push("nx_compat");
    }
    if dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0 {
        out.push("guard_cf");
    }
    out
}

fn elf_type_name(et: u16) -> &'static str {
    match et {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        _ => "unknown",
    }
}

pub(crate) fn elf_image_base(elf: &goblin::elf::Elf<'_>) -> u64 {
    if elf.header.e_type == 3 {
        return 0;
    }
    elf.program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD)
        .map(|ph| ph.p_vaddr)
        .min()
        .unwrap_or(0)
}

pub(crate) fn build_pe_layout(pe: &goblin::pe::PE<'_>) -> BinaryImageLayout {
    let header_bytes = pe
        .header
        .optional_header
        .as_ref()
        .map(|o| u64::from(o.windows_fields.size_of_headers))
        .unwrap_or(0);
    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut last_file_end = header_bytes;
    for sec in &pe.sections {
        let name = sec.name().unwrap_or("<invalid>").to_string();
        let file_offset = u64::from(sec.pointer_to_raw_data);
        let raw_size = u64::from(sec.size_of_raw_data);
        if raw_size > 0 {
            last_file_end = last_file_end.max(file_offset.saturating_add(raw_size));
        }
        sections.push(MappedSection {
            name,
            virtual_address: u64::from(sec.virtual_address),
            virtual_size: u64::from(sec.virtual_size),
            file_offset,
            raw_size,
            readable: sec.characteristics & IMAGE_SCN_MEM_READ != 0,
            writable: sec.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            executable: sec.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            uninitialized: sec.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
                || raw_size == 0,
        });
    }
    BinaryImageLayout {
        image_base: pe.image_base,
        header_bytes,
        last_section_file_end: last_file_end,
        sections,
    }
}

pub(crate) fn build_elf_layout(elf: &goblin::elf::Elf<'_>) -> BinaryImageLayout {
    let image_base = elf_image_base(elf);
    let mut sections = Vec::with_capacity(elf.section_headers.len());
    let mut last_file_end = 0u64;
    let has_nonempty_sections = elf
        .section_headers
        .iter()
        .any(|shdr| shdr.sh_type != SHT_NULL && (shdr.sh_size > 0 || shdr.sh_addr > 0));
    if has_nonempty_sections {
        for shdr in &elf.section_headers {
            let name = elf
                .shdr_strtab
                .get_at(shdr.sh_name)
                .unwrap_or("")
                .to_string();
            let nobits = shdr.sh_type == SHT_NOBITS;
            let raw_size = if nobits { 0 } else { shdr.sh_size };
            let file_offset = if nobits { 0 } else { shdr.sh_offset };
            if !nobits && raw_size > 0 {
                last_file_end = last_file_end.max(file_offset.saturating_add(raw_size));
            }
            let rva = if shdr.sh_addr >= image_base {
                shdr.sh_addr - image_base
            } else {
                shdr.sh_addr
            };
            sections.push(MappedSection {
                name,
                virtual_address: rva,
                virtual_size: shdr.sh_size,
                file_offset,
                raw_size,
                readable: true,
                writable: shdr.sh_flags & u64::from(SHF_WRITE) != 0,
                executable: shdr.sh_flags & u64::from(SHF_EXECINSTR) != 0,
                uninitialized: nobits || raw_size == 0,
            });
        }
    } else {
        for (idx, ph) in elf
            .program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD)
            .enumerate()
        {
            if ph.p_filesz > 0 {
                last_file_end = last_file_end.max(ph.p_offset.saturating_add(ph.p_filesz));
            }
            let rva = if ph.p_vaddr >= image_base {
                ph.p_vaddr - image_base
            } else {
                ph.p_vaddr
            };
            sections.push(MappedSection {
                name: format!("PT_LOAD[{idx}]"),
                virtual_address: rva,
                virtual_size: ph.p_memsz,
                file_offset: ph.p_offset,
                raw_size: ph.p_filesz,
                readable: ph.p_flags & PF_R != 0,
                writable: ph.p_flags & PF_W != 0,
                executable: ph.p_flags & PF_X != 0,
                uninitialized: ph.p_filesz == 0,
            });
        }
    }
    BinaryImageLayout {
        image_base,
        header_bytes: u64::from(elf.header.e_ehsize),
        last_section_file_end: last_file_end,
        sections,
    }
}

pub(crate) fn extract_fat_primary<'a>(
    multi: &goblin::mach::MultiArch<'a>,
) -> Result<(u64, goblin::mach::MachO<'a>)> {
    let slice_offset = multi
        .arches()
        .ok()
        .and_then(|v| v.into_iter().next())
        .map(|a| u64::from(a.offset))
        .unwrap_or(0);
    match multi.get(0) {
        Ok(goblin::mach::SingleArch::MachO(macho)) => Ok((slice_offset, macho)),
        _ => Err(DebugError::NotSupported {
            message: "Mach-O fat archive slice could not be decoded".into(),
        }),
    }
}

pub(crate) fn build_macho_layout(
    macho: &goblin::mach::MachO<'_>,
    slice_offset: u64,
) -> BinaryImageLayout {
    let mut sections = Vec::new();
    let mut image_base = 0u64;
    let mut last_file_end = 0u64;
    for seg in &macho.segments {
        let seg_name = seg.name().unwrap_or("");
        if seg_name == "__TEXT" && image_base == 0 {
            image_base = seg.vmaddr;
        }
        if seg.filesize > 0 {
            last_file_end = last_file_end.max(
                slice_offset
                    .saturating_add(seg.fileoff)
                    .saturating_add(seg.filesize),
            );
        }
        let r = seg.initprot & VM_PROT_READ != 0;
        let w = seg.initprot & VM_PROT_WRITE != 0;
        let x = seg.initprot & VM_PROT_EXECUTE != 0;
        if let Ok(seg_sections) = seg.sections() {
            for (sect, _) in seg_sections {
                let name = match (sect.segname(), sect.name()) {
                    (Ok(sn), Ok(cn)) => format!("{sn},{cn}"),
                    _ => seg_name.to_string(),
                };
                let rva = if sect.addr >= image_base {
                    sect.addr - image_base
                } else {
                    sect.addr
                };
                let file_offset = if sect.offset == 0 {
                    0
                } else {
                    slice_offset.saturating_add(u64::from(sect.offset))
                };
                sections.push(MappedSection {
                    name,
                    virtual_address: rva,
                    virtual_size: sect.size,
                    file_offset,
                    raw_size: if sect.offset == 0 { 0 } else { sect.size },
                    readable: r,
                    writable: w,
                    executable: x,
                    uninitialized: sect.offset == 0 || sect.size == 0,
                });
            }
        }
    }
    BinaryImageLayout {
        image_base,
        header_bytes: 0,
        last_section_file_end: last_file_end,
        sections,
    }
}

fn parse_layout(bytes: &[u8]) -> Result<BinaryImageLayout> {
    parse_image_meta(bytes).map(|(_, _, _, layout, _)| layout)
}

pub(crate) fn translate_rva_in_layout(
    layout: &BinaryImageLayout,
    rva: u64,
    module_base: Option<u64>,
) -> Value {
    let image_va = layout.image_base.saturating_add(rva);
    let runtime_va = module_base.map(|b| format!("0x{:x}", b.saturating_add(rva)));
    if layout.header_bytes > 0 && rva < layout.header_bytes {
        return json!({
            "mapped": true,
            "region": "headers",
            "section": null,
            "rva": format!("0x{rva:x}"),
            "file_offset": format!("0x{rva:x}"),
            "image_va": format!("0x{image_va:x}"),
            "runtime_va": runtime_va,
            "unbacked_in_file": false
        });
    }
    for sec in &layout.sections {
        let span = sec.virtual_size.max(sec.raw_size);
        let end = sec.virtual_address.saturating_add(span);
        if rva >= sec.virtual_address && rva < end {
            let delta = rva - sec.virtual_address;
            let file_offset = if delta < sec.raw_size && !sec.uninitialized {
                Some(format!("0x{:x}", sec.file_offset.saturating_add(delta)))
            } else {
                None
            };
            return json!({
                "mapped": true,
                "region": "section",
                "section": sec.name,
                "permissions": format_permissions(sec.readable, sec.writable, sec.executable),
                "rva": format!("0x{rva:x}"),
                "file_offset": file_offset,
                "image_va": format!("0x{image_va:x}"),
                "runtime_va": runtime_va,
                "unbacked_in_file": file_offset.is_none()
            });
        }
    }
    json!({
        "mapped": false,
        "region": Value::Null,
        "section": Value::Null,
        "rva": format!("0x{rva:x}"),
        "file_offset": Value::Null,
        "image_va": format!("0x{image_va:x}"),
        "runtime_va": runtime_va,
        "unbacked_in_file": true
    })
}

pub(crate) fn map_file_offset_to_rva(
    layout: &BinaryImageLayout,
    file_offset: u64,
) -> Option<(u64, &str)> {
    if layout.header_bytes > 0 && file_offset < layout.header_bytes {
        return Some((file_offset, "headers"));
    }
    for sec in &layout.sections {
        if sec.raw_size == 0 || sec.uninitialized {
            continue;
        }
        let end = sec.file_offset.saturating_add(sec.raw_size);
        if file_offset >= sec.file_offset && file_offset < end {
            let delta = file_offset - sec.file_offset;
            return Some((sec.virtual_address.saturating_add(delta), sec.name.as_str()));
        }
    }
    None
}

fn inspect_pe(pe: &goblin::pe::PE<'_>, bytes: &[u8]) -> Value {
    let coff = &pe.header.coff_header;
    let opt = pe.header.optional_header.as_ref();
    let subsystem = opt
        .map(|o| pe_subsystem_name(o.windows_fields.subsystem))
        .unwrap_or("unknown");
    let dll_chars = opt
        .map(|o| o.windows_fields.dll_characteristics)
        .unwrap_or(0);
    let cert_count = pe.certificates.len();
    let cert_bytes: u64 = pe.certificates.iter().map(|c| u64::from(c.length)).sum();
    let codeview = pe.debug_data.as_ref().and_then(|d| {
        d.codeview_pdb70_debug_info.as_ref().map(|cv| {
            let raw_name = std::str::from_utf8(cv.filename)
                .unwrap_or("")
                .trim_end_matches('\0');
            json!({
                "pdb_path": raw_name,
                "guid": format_ms_guid(&cv.signature),
                "age": cv.age
            })
        })
    });
    let tls_callbacks = pe
        .tls_data
        .as_ref()
        .map(|t| {
            t.callbacks
                .iter()
                .map(|cb| format!("0x{cb:x}"))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let layout = build_pe_layout(pe);
    let file_len = bytes.len() as u64;
    let overlay = if file_len > layout.last_section_file_end {
        Some(json!({
            "offset": format!("0x{:x}", layout.last_section_file_end),
            "size": file_len - layout.last_section_file_end
        }))
    } else {
        None
    };
    let entry_rva = u64::from(pe.entry);
    json!({
        "format": if pe.is_64 { "pe32+" } else { "pe32" },
        "arch": pe_machine_name(coff.machine),
        "endianness": "little",
        "is_64": pe.is_64,
        "is_lib": pe.is_lib,
        "is_dotnet": pe.clr_data.is_some(),
        "subsystem": subsystem,
        "timestamp": coff.time_date_stamp,
        "image_base": format!("0x{:x}", pe.image_base),
        "entry_point_rva": format!("0x{:x}", entry_rva),
        "entry_point_va": format!("0x{:x}", pe.image_base.saturating_add(entry_rva)),
        "characteristics": pe_characteristics_list(coff.characteristics),
        "dll_characteristics": pe_dll_characteristics_list(dll_chars),
        "security_posture": {
            "aslr": dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
            "high_entropy_va": dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0,
            "nx_compat": dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
            "guard_cf": dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0,
            "force_integrity": dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY != 0
        },
        "rich_header_present": pe.header.rich_header.is_some(),
        "codeview": codeview,
        "authenticode_certs": {
            "present": cert_count > 0,
            "count": cert_count,
            "total_bytes": cert_bytes
        },
        "tls_callback_count": tls_callbacks.len(),
        "tls_callbacks": tls_callbacks,
        "overlay": overlay,
        "counts": {
            "sections": pe.sections.len(),
            "imports": pe.imports.len(),
            "exports": pe.exports.len(),
            "libraries": pe.libraries.len()
        }
    })
}

fn inspect_elf(elf: &goblin::elf::Elf<'_>, bytes: &[u8]) -> Value {
    let mut build_id = None;
    if let Some(notes) = elf.iter_note_headers(bytes) {
        for note in notes.flatten() {
            if note.n_type == goblin::elf::note::NT_GNU_BUILD_ID && note.name == "GNU" {
                build_id = Some(common::to_hex(note.desc));
                break;
            }
        }
    }
    let image_base = elf_image_base(elf);
    let imports_count = elf.dynsyms.iter().filter(|s| s.is_import()).count();
    let exports_count = elf
        .dynsyms
        .iter()
        .filter(|s| !s.is_import() && s.st_shndx != 0 && s.st_name != 0)
        .count();
    json!({
        "format": if elf.is_64 { "elf64" } else { "elf32" },
        "arch": goblin::elf::header::machine_to_str(elf.header.e_machine),
        "endianness": if elf.little_endian { "little" } else { "big" },
        "is_64": elf.is_64,
        "is_lib": elf.is_lib,
        "elf_type": elf_type_name(elf.header.e_type),
        "is_pie": elf.header.e_type == 3,
        "image_base": format!("0x{image_base:x}"),
        "entry_point": format!("0x{:x}", elf.entry),
        "soname": elf.soname,
        "interpreter": elf.interpreter,
        "build_id": build_id,
        "rpaths": elf.rpaths,
        "runpaths": elf.runpaths,
        "counts": {
            "program_headers": elf.program_headers.len(),
            "sections": elf.section_headers.len(),
            "imports": imports_count,
            "exports": exports_count,
            "libraries": elf.libraries.len()
        }
    })
}

fn inspect_macho(macho: &goblin::mach::MachO<'_>) -> Value {
    let imp_count = macho.imports().map(|v| v.len()).unwrap_or(0);
    let exp_count = macho.exports().map(|v| v.len()).unwrap_or(0);
    let section_count: usize = macho.segments.iter().map(|s| s.nsects as usize).sum();
    json!({
        "format": if macho.is_64 { "macho64" } else { "macho32" },
        "arch": goblin::mach::constants::cputype::get_arch_name_from_types(
            macho.header.cputype(),
            macho.header.cpusubtype(),
        )
        .unwrap_or("unknown"),
        "endianness": if macho.little_endian { "little" } else { "big" },
        "is_64": macho.is_64,
        "filetype": macho.header.filetype,
        "entry_point": format!("0x{:x}", macho.entry),
        "counts": {
            "segments": macho.segments.len(),
            "sections": section_count,
            "imports": imp_count,
            "exports": exp_count,
            "libraries": macho.libs.len()
        }
    })
}

fn inspect_fat_macho(multi: &goblin::mach::MultiArch<'_>) -> Value {
    let slices: Vec<Value> = multi
        .arches()
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            json!({
                "cputype": a.cputype(),
                "offset": a.offset,
                "size": a.size
            })
        })
        .collect();
    let first = extract_fat_primary(multi)
        .ok()
        .map(|(_, macho)| inspect_macho(&macho));
    json!({
        "format": "macho_fat",
        "slice_count": multi.narches,
        "slices": slices,
        "primary_slice": first
    })
}

fn macho_imports(macho: &goblin::mach::MachO<'_>) -> (Vec<String>, Vec<Value>) {
    let libs = macho.libs.iter().map(|s| (*s).to_string()).collect();
    let imps = macho
        .imports()
        .unwrap_or_default()
        .into_iter()
        .map(|imp| {
            json!({
                "library": imp.dylib,
                "name": imp.name,
                "ordinal": Value::Null,
                "address": format!("0x{:x}", imp.address),
                "is_lazy": imp.is_lazy,
                "is_weak": imp.is_weak
            })
        })
        .collect();
    (libs, imps)
}

fn macho_exports(macho: &goblin::mach::MachO<'_>) -> Vec<Value> {
    macho
        .exports()
        .unwrap_or_default()
        .into_iter()
        .map(|exp| {
            json!({
                "name": exp.name,
                "ordinal": Value::Null,
                "rva": format!("0x{:x}", exp.offset),
                "reexport": Value::Null
            })
        })
        .collect()
}

fn op_inspect(args: InspectArgs) -> Result<Value> {
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let size_bytes = bytes.len();
    let parsed = match Object::parse(&bytes) {
        Ok(Object::PE(pe)) => inspect_pe(&pe, &bytes),
        Ok(Object::Elf(elf)) => inspect_elf(&elf, &bytes),
        Ok(Object::Mach(Mach::Binary(macho))) => inspect_macho(&macho),
        Ok(Object::Mach(Mach::Fat(multi))) => inspect_fat_macho(&multi),
        Ok(Object::Archive(archive)) => json!({
            "format": "archive",
            "member_count": archive.len(),
            "members": archive.members().into_iter().take(64).collect::<Vec<_>>()
        }),
        Ok(Object::COFF(coff)) => json!({
            "format": "coff",
            "arch": pe_machine_name(coff.header.machine),
            "sections": coff.sections.len()
        }),
        Ok(Object::TE(te)) => json!({
            "format": "te",
            "arch": pe_machine_name(te.header.machine),
            "sections": te.sections.len()
        }),
        Ok(_) | Err(_) => json!({ "format": "unknown" }),
    };

    let mut out = serde_json::Map::new();
    out.insert("path".into(), json!(path));
    out.insert("size_bytes".into(), json!(size_bytes));
    out.insert("sha256".into(), json!(sha256));
    if let Value::Object(map) = parsed {
        for (k, v) in map {
            out.insert(k, v);
        }
    }
    Ok(Value::Object(out))
}

fn op_sections(args: SectionsArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let layout = parse_layout(&bytes)?;
    let records: Vec<Value> = layout
        .sections
        .iter()
        .map(|sec| {
            let slice = slice_for_section(&bytes, sec.file_offset, sec.raw_size);
            let entropy = shannon_entropy(slice);
            let mut anomalies = Vec::new();
            if sec.writable && sec.executable {
                anomalies.push("rwx");
            }
            if entropy >= 7.0 {
                anomalies.push("high_entropy");
            }
            if sec.raw_size == 0 && sec.virtual_size > 0 {
                anomalies.push("uninitialized");
            }
            json!({
                "name": sec.name,
                "virtual_address": format!("0x{:x}", sec.virtual_address),
                "virtual_size": sec.virtual_size,
                "file_offset": format!("0x{:x}", sec.file_offset),
                "raw_size": sec.raw_size,
                "permissions": format_permissions(sec.readable, sec.writable, sec.executable),
                "entropy": entropy,
                "anomalies": anomalies
            })
        })
        .collect();
    let (sections, total, truncated) = paginate(records, args.offset, limit);
    Ok(json!({
        "path": path,
        "sha256": sha256,
        "image_base": format!("0x{:x}", layout.image_base),
        "sections": sections,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

fn op_imports(args: SymbolPageArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let (libraries, raw_imports): (Vec<String>, Vec<Value>) =
        match Object::parse(&bytes).map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to parse binary: {e}"),
        })? {
            Object::PE(pe) => (
                pe.libraries.into_iter().map(str::to_string).collect(),
                pe.imports
                    .into_iter()
                    .map(|imp| {
                        json!({
                            "library": imp.dll,
                            "name": imp.name,
                            "ordinal": imp.ordinal,
                            "rva": format!("0x{:x}", imp.rva)
                        })
                    })
                    .collect(),
            ),
            Object::Elf(elf) => {
                let libs: Vec<String> = elf.libraries.into_iter().map(str::to_string).collect();
                let imps = elf
                    .dynsyms
                    .iter()
                    .filter(|sym| sym.is_import())
                    .filter_map(|sym| {
                        let name = elf.dynstrtab.get_at(sym.st_name)?;
                        if name.is_empty() {
                            return None;
                        }
                        Some(json!({
                            "library": Value::Null,
                            "name": name,
                            "ordinal": Value::Null,
                            "rva": format!("0x{:x}", sym.st_value)
                        }))
                    })
                    .collect();
                (libs, imps)
            }
            Object::Mach(Mach::Binary(macho)) => macho_imports(&macho),
            Object::Mach(Mach::Fat(multi)) => {
                let (_, macho) = extract_fat_primary(&multi)?;
                macho_imports(&macho)
            }
            _ => {
                return Err(DebugError::InvalidParameter {
                    message: "File is not a supported PE, ELF, or Mach-O binary".into(),
                });
            }
        };

    let filtered: Vec<Value> = if let Some(ref f) = filter {
        raw_imports
            .into_iter()
            .filter(|item| {
                let lib = item["library"].as_str().unwrap_or("");
                let name = item["name"].as_str().unwrap_or("");
                lib.to_ascii_lowercase().contains(f) || name.to_ascii_lowercase().contains(f)
            })
            .collect()
    } else {
        raw_imports
    };
    let (imports, total, truncated) = paginate(filtered, args.offset, limit);
    Ok(json!({
        "path": path,
        "sha256": sha256,
        "libraries": libraries,
        "imports": imports,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

fn op_exports(args: SymbolPageArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let raw_exports: Vec<Value> =
        match Object::parse(&bytes).map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to parse binary: {e}"),
        })? {
            Object::PE(pe) => {
                let ord_base = pe
                    .export_data
                    .as_ref()
                    .map(|e| e.export_directory_table.ordinal_base)
                    .unwrap_or(1);
                pe.exports
                    .into_iter()
                    .enumerate()
                    .map(|(i, exp)| {
                        let reexport = exp.reexport.map(|r| format!("{r:?}"));
                        json!({
                            "name": exp.name,
                            "ordinal": ord_base.saturating_add(i as u32),
                            "rva": format!("0x{:x}", exp.rva),
                            "reexport": reexport
                        })
                    })
                    .collect()
            }
            Object::Elf(elf) => {
                let image_base = elf_image_base(&elf);
                elf.dynsyms
                    .iter()
                    .filter(|sym| !sym.is_import() && sym.st_shndx != 0 && sym.st_name != 0)
                    .filter_map(|sym| {
                        let name = elf.dynstrtab.get_at(sym.st_name)?;
                        if name.is_empty() {
                            return None;
                        }
                        let rva = sym.st_value.saturating_sub(image_base);
                        Some(json!({
                            "name": name,
                            "ordinal": Value::Null,
                            "rva": format!("0x{rva:x}"),
                            "reexport": Value::Null
                        }))
                    })
                    .collect()
            }
            Object::Mach(Mach::Binary(macho)) => macho_exports(&macho),
            Object::Mach(Mach::Fat(multi)) => {
                let (_, macho) = extract_fat_primary(&multi)?;
                macho_exports(&macho)
            }
            _ => {
                return Err(DebugError::InvalidParameter {
                    message: "File is not a supported PE, ELF, or Mach-O binary".into(),
                });
            }
        };

    let filtered: Vec<Value> = if let Some(ref f) = filter {
        raw_exports
            .into_iter()
            .filter(|item| {
                item["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(f)
            })
            .collect()
    } else {
        raw_exports
    };
    let (exports, total, truncated) = paginate(filtered, args.offset, limit);
    Ok(json!({
        "path": path,
        "sha256": sha256,
        "exports": exports,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t'
}

fn scan_strings(
    bytes: &[u8],
    min_len: usize,
    encoding: StringEncoding,
    filter: Option<&str>,
    layout: Option<&BinaryImageLayout>,
) -> (Vec<Value>, bool) {
    let mut hits = Vec::new();

    let mut push_hit = |offset: usize, enc: &str, text: String| -> bool {
        if hits.len() >= MAX_COLLECTED_STRINGS {
            return true;
        }
        if let Some(f) = filter {
            if !text.to_ascii_lowercase().contains(f) {
                return false;
            }
        }
        let mapped = layout.and_then(|l| map_file_offset_to_rva(l, offset as u64));
        hits.push(json!({
            "offset": format!("0x{offset:x}"),
            "rva": mapped.map(|(r, _)| format!("0x{r:x}")),
            "section": mapped.map(|(_, s)| s),
            "encoding": enc,
            "value": text
        }));
        false
    };

    if matches!(encoding, StringEncoding::Ascii | StringEncoding::Both) {
        let mut start = None;
        for (i, &b) in bytes.iter().enumerate() {
            if is_printable_ascii(b) {
                if start.is_none() {
                    start = Some(i);
                }
            } else if let Some(s) = start.take() {
                if i - s >= min_len {
                    if let Ok(text) = std::str::from_utf8(&bytes[s..i]) {
                        if push_hit(s, "ascii", text.to_string()) {
                            return (hits, true);
                        }
                    }
                }
            }
        }
        if let Some(s) = start {
            if bytes.len() - s >= min_len {
                if let Ok(text) = std::str::from_utf8(&bytes[s..]) {
                    if push_hit(s, "ascii", text.to_string()) {
                        return (hits, true);
                    }
                }
            }
        }
    }

    if matches!(encoding, StringEncoding::Utf16 | StringEncoding::Both) && bytes.len() >= 2 {
        for parity in [0usize, 1usize] {
            let mut start: Option<usize> = None;
            let mut chars = String::new();
            let mut i = parity;
            while i + 1 < bytes.len() {
                let lo = bytes[i];
                let hi = bytes[i + 1];
                if hi == 0 && is_printable_ascii(lo) {
                    if start.is_none() {
                        start = Some(i);
                    }
                    chars.push(lo as char);
                } else if let Some(s) = start.take() {
                    if chars.len() >= min_len {
                        if push_hit(s, "utf16le", std::mem::take(&mut chars)) {
                            return (hits, true);
                        }
                    } else {
                        chars.clear();
                    }
                }
                i += 2;
            }
            if let Some(s) = start {
                if chars.len() >= min_len && push_hit(s, "utf16le", chars) {
                    return (hits, true);
                }
            }
        }
    }

    (hits, false)
}

fn op_strings(args: StringsArgs) -> Result<Value> {
    if args.min_len < 2 || args.min_len > MAX_STRING_MIN_LEN {
        return Err(DebugError::InvalidParameter {
            message: format!("min_len must be between 2 and {MAX_STRING_MIN_LEN}"),
        });
    }
    let limit = validate_limit(args.limit)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let layout = parse_layout(&bytes).ok();
    let (hits, scan_capped) = scan_strings(
        &bytes,
        args.min_len,
        args.encoding,
        filter.as_deref(),
        layout.as_ref(),
    );
    let (strings, total, truncated) = paginate(hits, args.offset, limit);
    Ok(json!({
        "path": path,
        "sha256": sha256,
        "strings": strings,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated,
        "scan_capped": scan_capped
    }))
}

fn op_translate_address(args: TranslateAddressArgs) -> Result<Value> {
    let (path, bytes, sha256) = read_binary_bytes(&args.path)?;
    let layout = parse_layout(&bytes)?;
    let module_base = args.module_base.map(|m| m.0);
    let result = match args.from {
        AddressBasis::Rva => translate_rva_in_layout(&layout, args.address.0, module_base),
        AddressBasis::Va => {
            let base = module_base.unwrap_or(layout.image_base);
            if args.address.0 < base {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Virtual address 0x{:x} is below base address 0x{base:x}",
                        args.address.0
                    ),
                });
            }
            translate_rva_in_layout(&layout, args.address.0 - base, module_base)
        }
        AddressBasis::FileOffset => {
            if let Some((rva, _)) = map_file_offset_to_rva(&layout, args.address.0) {
                translate_rva_in_layout(&layout, rva, module_base)
            } else {
                let region = if args.address.0 < bytes.len() as u64
                    && args.address.0 >= layout.last_section_file_end
                {
                    "overlay"
                } else {
                    "unmapped"
                };
                json!({
                    "mapped": false,
                    "region": region,
                    "section": Value::Null,
                    "rva": Value::Null,
                    "file_offset": format!("0x{:x}", args.address.0),
                    "image_va": Value::Null,
                    "runtime_va": Value::Null,
                    "unbacked_in_file": false
                })
            }
        }
    };
    let mut out = serde_json::Map::new();
    out.insert("path".into(), json!(path));
    out.insert("sha256".into(), json!(sha256));
    out.insert(
        "image_base".into(),
        json!(format!("0x{:x}", layout.image_base)),
    );
    if let Value::Object(map) = result {
        for (k, v) in map {
            out.insert(k, v);
        }
    }
    Ok(Value::Object(out))
}

pub(crate) struct ExecutableSlice {
    pub path: String,
    pub sha256: String,
    pub format: &'static str,
    pub detected_arch: String,
    pub default_x86_arch: Option<disassembler::Arch>,
    pub image_base: u64,
    pub entry_point_rva: u64,
    pub rva: u64,
    pub image_va: u64,
    pub file_offset: u64,
    pub section: Option<String>,
    pub bytes: Vec<u8>,
}

fn macho_image_meta(
    macho: &goblin::mach::MachO<'_>,
    slice_offset: u64,
) -> (
    &'static str,
    String,
    Option<disassembler::Arch>,
    BinaryImageLayout,
    u64,
) {
    let layout = build_macho_layout(macho, slice_offset);
    let arch = goblin::mach::constants::cputype::get_arch_name_from_types(
        macho.header.cputype(),
        macho.header.cpusubtype(),
    )
    .unwrap_or("unknown")
    .to_string();
    let x86 = match macho.header.cputype() {
        goblin::mach::constants::cputype::CPU_TYPE_X86 => Some(disassembler::Arch::X86),
        goblin::mach::constants::cputype::CPU_TYPE_X86_64 => Some(disassembler::Arch::X64),
        _ => None,
    };
    let format = if macho.is_64 { "macho64" } else { "macho32" };
    let entry_rva = macho.entry.saturating_sub(layout.image_base);
    (format, arch, x86, layout, entry_rva)
}

pub(crate) fn parse_image_meta(
    bytes: &[u8],
) -> Result<(
    &'static str,
    String,
    Option<disassembler::Arch>,
    BinaryImageLayout,
    u64,
)> {
    match Object::parse(bytes).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to parse binary: {e}"),
    })? {
        Object::PE(pe) => {
            let layout = build_pe_layout(&pe);
            let arch = pe_machine_name(pe.header.coff_header.machine);
            let x86 = match pe.header.coff_header.machine {
                COFF_MACHINE_X86 => Some(disassembler::Arch::X86),
                COFF_MACHINE_X86_64 => Some(disassembler::Arch::X64),
                _ => None,
            };
            let format = if pe.is_64 { "pe32+" } else { "pe32" };
            let entry_rva = u64::from(pe.entry);
            Ok((format, arch, x86, layout, entry_rva))
        }
        Object::Elf(elf) => {
            let layout = build_elf_layout(&elf);
            let arch = goblin::elf::header::machine_to_str(elf.header.e_machine).to_string();
            let x86 = match elf.header.e_machine {
                goblin::elf::header::EM_386 => Some(disassembler::Arch::X86),
                goblin::elf::header::EM_X86_64 => Some(disassembler::Arch::X64),
                _ => None,
            };
            let format = if elf.is_64 { "elf64" } else { "elf32" };
            let entry_rva = elf.entry.saturating_sub(layout.image_base);
            Ok((format, arch, x86, layout, entry_rva))
        }
        Object::Mach(Mach::Binary(macho)) => Ok(macho_image_meta(&macho, 0)),
        Object::Mach(Mach::Fat(multi)) => {
            let (slice_offset, macho) = extract_fat_primary(&multi)?;
            Ok(macho_image_meta(&macho, slice_offset))
        }
        _ => Err(DebugError::InvalidParameter {
            message: "File is not a supported PE, ELF, or Mach-O executable image".into(),
        }),
    }
}

pub(crate) fn extract_executable_slice(
    path: &str,
    address: Option<Address>,
    from: Option<AddressBasis>,
    byte_len: usize,
) -> Result<ExecutableSlice> {
    let (resolved, bytes, sha256) = read_binary_bytes(path)?;
    let (format, detected_arch, default_x86_arch, layout, entry_point_rva) =
        parse_image_meta(&bytes)?;
    let rva = match address {
        None => entry_point_rva,
        Some(addr) => match from.unwrap_or(AddressBasis::Va) {
            AddressBasis::Rva => addr.0,
            AddressBasis::Va => {
                if addr.0 < layout.image_base {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "Virtual address 0x{:x} is below image base 0x{:x}",
                            addr.0, layout.image_base
                        ),
                    });
                }
                addr.0 - layout.image_base
            }
            AddressBasis::FileOffset => map_file_offset_to_rva(&layout, addr.0)
                .map(|(r, _)| r)
                .ok_or_else(|| DebugError::InvalidParameter {
                    message: format!(
                        "File offset 0x{:x} does not map into any image section or header",
                        addr.0
                    ),
                })?,
        },
    };

    let (file_offset, max_span, section) = if layout.header_bytes > 0 && rva < layout.header_bytes {
        (
            rva,
            layout.header_bytes.saturating_sub(rva),
            Some("headers".to_string()),
        )
    } else if let Some(sec) = layout.sections.iter().find(|s| {
        let span = s.virtual_size.max(s.raw_size);
        rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span)
    }) {
        let delta = rva - sec.virtual_address;
        if delta >= sec.raw_size || sec.uninitialized {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "RVA 0x{rva:x} in section '{}' has no backed bytes in file",
                    sec.name
                ),
            });
        }
        (
            sec.file_offset.saturating_add(delta),
            sec.raw_size.saturating_sub(delta),
            Some(sec.name.clone()),
        )
    } else {
        return Err(DebugError::InvalidParameter {
            message: format!("RVA 0x{rva:x} does not map into any binary section"),
        });
    };

    let start = usize::try_from(file_offset).unwrap_or(usize::MAX);
    if start >= bytes.len() {
        return Err(DebugError::InvalidParameter {
            message: format!("Resolved file offset 0x{file_offset:x} exceeds file size"),
        });
    }
    let avail = usize::try_from(max_span)
        .unwrap_or(usize::MAX)
        .min(bytes.len() - start)
        .min(byte_len);
    Ok(ExecutableSlice {
        path: resolved,
        sha256,
        format,
        detected_arch,
        default_x86_arch,
        image_base: layout.image_base,
        entry_point_rva,
        rva,
        image_va: layout.image_base.saturating_add(rva),
        file_offset,
        section,
        bytes: bytes[start..start + avail].to_vec(),
    })
}

pub fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "inspect" => op_inspect(serde_json::from_value(arguments)?),
        "sections" => op_sections(serde_json::from_value(arguments)?),
        "imports" => op_imports(serde_json::from_value(arguments)?),
        "exports" => op_exports(serde_json::from_value(arguments)?),
        "strings" => op_strings(serde_json::from_value(arguments)?),
        "translate_address" => op_translate_address(serde_json::from_value(arguments)?),
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.binary operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "inspect",
            description: "Inspect PE, ELF, or Mach-O binary headers, hashes, security flags, debug IDs, TLS callbacks, and overlays without launching IDA.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only file inspection and SHA-256 hashing.",
            prerequisites: "Readable target file path.",
            limitations: Some("Files larger than 256 MiB are rejected."),
            schema: schemars::schema_for!(InspectArgs).to_value(),
        },
        OperationEntry {
            operation: "sections",
            description: "List PE, ELF, or Mach-O sections with permissions, Shannon entropy, and structural anomalies (RWX, high entropy, uninitialized).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only section parsing and entropy calculation.",
            prerequisites: "Readable PE, ELF, or Mach-O binary.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(SectionsArgs).to_value(),
        },
        OperationEntry {
            operation: "imports",
            description: "List imported shared libraries and symbols with optional substring filter and pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only import table parsing.",
            prerequisites: "Readable PE, ELF, or Mach-O binary.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(SymbolPageArgs).to_value(),
        },
        OperationEntry {
            operation: "exports",
            description: "List exported symbols, ordinals, RVAs, and forwarders with optional substring filter and pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only export table parsing.",
            prerequisites: "Readable PE, ELF, or Mach-O binary.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(SymbolPageArgs).to_value(),
        },
        OperationEntry {
            operation: "strings",
            description: "Extract bounded printable ASCII and UTF-16LE strings with file offsets and mapped RVAs.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only file scan for printable strings.",
            prerequisites: "Readable target file path.",
            limitations: Some("Collects at most 100000 matching strings and returns pages up to 500."),
            schema: schemars::schema_for!(StringsArgs).to_value(),
        },
        OperationEntry {
            operation: "translate_address",
            description: "Translate between file offset, RVA, image VA, and optional live module VA using parsed section headers.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only address calculation; never modifies binaries or sessions.",
            prerequisites: "Readable PE, ELF, or Mach-O binary.",
            limitations: Some("Requires explicit module_base to compute runtime_va or resolve live VA values."),
            schema: schemars::schema_for!(TranslateAddressArgs).to_value(),
        },
    ]
}

#[cfg(test)]
pub(crate) fn synthetic_thin_macho_x64(code: &[u8]) -> Vec<u8> {
    let text_offset = 0x200usize;
    let total_len = text_offset + code.len().max(0x200);
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    buf[8..12].copy_from_slice(&3u32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&(72u32 + 80 + 24).to_le_bytes());

    let seg = 32usize;
    buf[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[seg + 4..seg + 8].copy_from_slice(&(72u32 + 80).to_le_bytes());
    buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
    buf[seg + 24..seg + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[seg + 32..seg + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[seg + 40..seg + 48].copy_from_slice(&0u64.to_le_bytes());
    buf[seg + 48..seg + 56].copy_from_slice(&(total_len as u64).to_le_bytes());
    buf[seg + 56..seg + 60].copy_from_slice(&7u32.to_le_bytes());
    buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes());
    buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes());

    let sect = seg + 72;
    buf[sect..sect + 6].copy_from_slice(b"__text");
    buf[sect + 16..sect + 22].copy_from_slice(b"__TEXT");
    buf[sect + 32..sect + 40].copy_from_slice(&0x1_0000_0200u64.to_le_bytes());
    buf[sect + 40..sect + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    buf[sect + 48..sect + 52].copy_from_slice(&(text_offset as u32).to_le_bytes());
    buf[sect + 64..sect + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

    let main_cmd = sect + 80;
    buf[main_cmd..main_cmd + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    buf[main_cmd + 4..main_cmd + 8].copy_from_slice(&24u32.to_le_bytes());
    buf[main_cmd + 8..main_cmd + 16].copy_from_slice(&(text_offset as u64).to_le_bytes());

    buf[text_offset..text_offset + code.len()].copy_from_slice(code);
    buf
}

#[cfg(test)]
pub(crate) fn synthetic_fat_macho_x64(code: &[u8]) -> Vec<u8> {
    let thin = synthetic_thin_macho_x64(code);
    let slice_offset = 0x1000usize;
    let mut fat = vec![0u8; slice_offset + thin.len()];
    fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[12..16].copy_from_slice(&3u32.to_be_bytes());
    fat[16..20].copy_from_slice(&(slice_offset as u32).to_be_bytes());
    fat[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
    fat[24..28].copy_from_slice(&12u32.to_be_bytes());
    fat[slice_offset..slice_offset + thin.len()].copy_from_slice(&thin);
    fat
}

#[cfg(test)]
pub(crate) fn synthetic_sectionless_elf64_x64(e_type: u16, code: &[u8]) -> Vec<u8> {
    let image_base = if e_type == 3 { 0u64 } else { 0x40_0000u64 };
    let text_offset = 0x1000usize;
    let text_rva = 0x1000u64;
    let entry_va = image_base + text_rva;
    let code_span = code.len().max(0x40) as u64;
    let mut elf = vec![0u8; text_offset + code_span as usize];

    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&e_type.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_va.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = 64usize;
    elf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p0 + 4..p0 + 8].copy_from_slice(&PF_R.to_le_bytes());
    elf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
    elf[p0 + 16..p0 + 24].copy_from_slice(&image_base.to_le_bytes());
    elf[p0 + 24..p0 + 32].copy_from_slice(&image_base.to_le_bytes());
    elf[p0 + 32..p0 + 40].copy_from_slice(&0x200u64.to_le_bytes());
    elf[p0 + 40..p0 + 48].copy_from_slice(&0x200u64.to_le_bytes());
    elf[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    let p1 = p0 + 56;
    elf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p1 + 4..p1 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    elf[p1 + 8..p1 + 16].copy_from_slice(&(text_offset as u64).to_le_bytes());
    elf[p1 + 16..p1 + 24].copy_from_slice(&entry_va.to_le_bytes());
    elf[p1 + 24..p1 + 32].copy_from_slice(&entry_va.to_le_bytes());
    elf[p1 + 32..p1 + 40].copy_from_slice(&code_span.to_le_bytes());
    elf[p1 + 40..p1 + 48].copy_from_slice(&code_span.to_le_bytes());
    elf[p1 + 48..p1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[text_offset..text_offset + code.len()].copy_from_slice(code);
    elf
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn shannon_entropy_handles_uniform_and_random_like_data() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0u8; 256]), 0.0);
        let all_bytes: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all_bytes) - 8.0).abs() < 0.001);
    }

    #[test]
    fn self_binary_parses_sections_and_translates_addresses() {
        let exe = std::env::current_exe().unwrap();
        let exe_str = exe.to_string_lossy().into_owned();
        let inspected = dispatch("inspect", json!({ "path": exe_str })).unwrap();
        assert!(inspected["sha256"].as_str().unwrap().len() == 64);
        assert!(inspected["counts"]["sections"].as_u64().unwrap() >= 1);

        let secs = dispatch("sections", json!({ "path": exe_str, "limit": 5 })).unwrap();
        let first_sec = &secs["sections"][0];
        let rva = first_sec["virtual_address"].as_str().unwrap();
        let translated = dispatch(
            "translate_address",
            json!({ "path": exe_str, "address": rva, "from": "rva", "module_base": "0x7ff700000000" }),
        )
        .unwrap();
        assert_eq!(translated["mapped"], true);
        assert!(translated["runtime_va"]
            .as_str()
            .unwrap()
            .starts_with("0x7ff7"));

        let strs = dispatch(
            "strings",
            json!({ "path": exe_str, "min_len": 6, "limit": 10 }),
        )
        .unwrap();
        assert!(!strs["strings"].as_array().unwrap().is_empty());
    }

    fn write_temp_bin(name: &str, bytes: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "umbra_bin_test_{}_{}_{}",
            std::process::id(),
            name,
            bytes.len()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, bytes).unwrap();
        file
    }

    #[test]
    fn rejects_missing_file_and_invalid_pagination() {
        assert!(dispatch("inspect", json!({ "path": "" })).is_err());
        assert!(dispatch("inspect", json!({ "path": "Z:\\missing\\no_such_bin.exe" })).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(dispatch("sections", json!({ "path": exe, "limit": 0 })).is_err());
        assert!(dispatch("sections", json!({ "path": exe, "limit": 501 })).is_err());
    }

    #[test]
    fn universal_macho_uses_slice_relative_to_file_offsets() {
        let code = [0x90u8, 0xc3, 0x90, 0xc3];
        let thin_path = write_temp_bin("thin.macho", &synthetic_thin_macho_x64(&code));
        let fat_path = write_temp_bin("fat.macho", &synthetic_fat_macho_x64(&code));

        let thin_tr = dispatch(
            "translate_address",
            json!({
                "path": thin_path,
                "address": "0x100000200",
                "from": "va"
            }),
        )
        .unwrap();
        assert_eq!(thin_tr["mapped"], true);
        assert_eq!(thin_tr["file_offset"], "0x200");

        let fat_tr = dispatch(
            "translate_address",
            json!({
                "path": fat_path,
                "address": "0x100000200",
                "from": "va"
            }),
        )
        .unwrap();
        assert_eq!(fat_tr["mapped"], true);
        assert_eq!(fat_tr["rva"], "0x200");
        assert_eq!(fat_tr["file_offset"], "0x1200");

        let rev_tr = dispatch(
            "translate_address",
            json!({
                "path": fat_path,
                "address": "0x1200",
                "from": "file_offset"
            }),
        )
        .unwrap();
        assert_eq!(rev_tr["mapped"], true);
        assert_eq!(rev_tr["image_va"], "0x100000200");

        let fat_secs = dispatch("sections", json!({ "path": fat_path })).unwrap();
        assert_eq!(fat_secs["sections"][0]["file_offset"], "0x1200");
        let _ = std::fs::remove_dir_all(thin_path.parent().unwrap());
        let _ = std::fs::remove_dir_all(fat_path.parent().unwrap());
    }

    #[test]
    fn sectionless_elf_maps_pt_load_segments() {
        let code = [0x90u8, 0xc3];
        for (e_type, entry_va) in [(2u16, "0x401000"), (3u16, "0x1000")] {
            let path = write_temp_bin(
                &format!("nosect_{e_type}.elf"),
                &synthetic_sectionless_elf64_x64(e_type, &code),
            );
            let inspected = dispatch("inspect", json!({ "path": &path })).unwrap();
            assert_eq!(inspected["counts"]["sections"], 0);
            assert_eq!(inspected["counts"]["program_headers"], 2);

            let tr = dispatch(
                "translate_address",
                json!({
                    "path": &path,
                    "address": entry_va,
                    "from": "va"
                }),
            )
            .unwrap();
            assert_eq!(tr["mapped"], true);
            assert_eq!(tr["file_offset"], "0x1000");

            let secs = dispatch("sections", json!({ "path": &path })).unwrap();
            assert_eq!(secs["sections"].as_array().unwrap().len(), 2);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
