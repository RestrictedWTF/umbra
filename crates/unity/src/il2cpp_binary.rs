use crate::il2cpp_meta::ParsedMetadata;
use crate::simd::{scan_u64_eq, scan_u64_in_range, SimdBackend};
use common::{DebugError, Result};
use disassembler::capstone_engine::disassemble_bytes as capstone_disassemble;
use disassembler::iced_engine::{analyze_bytes as iced_analyze, IcedSyntax};
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_LOAD};
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_NULL};
use goblin::mach::constants::{VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
use goblin::mach::Mach;
use goblin::pe::header::{COFF_MACHINE_ARM64, COFF_MACHINE_X86, COFF_MACHINE_X86_64};
use goblin::pe::section_table::{
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
};
use goblin::Object;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_BINARY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const SENTINEL_FIELD_OFFSET: u32 = 0x6767_6767;
const MAX_PLAUSIBLE_FIELD_OFFSET: u32 = 0x0100_0000;

#[derive(Clone, Debug, Serialize)]
pub struct BinarySection {
    pub name: String,
    pub va: u64,
    pub rva: u64,
    pub file_offset: u64,
    pub size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub is_bss: bool,
}

pub struct LoadedBinary {
    pub path: PathBuf,
    pub sha256: String,
    pub data: Vec<u8>,
    pub format: &'static str,
    pub arch: &'static str,
    pub pointer_size: usize,
    pub image_base: u64,
    pub sections: Vec<BinarySection>,
    pub init_sections: Vec<String>,
    pub is_windows_abi: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistrationDiscovery {
    pub code_registration: Option<u64>,
    pub metadata_registration: Option<u64>,
    pub provenance: &'static str,
    pub codegen_modules_matched: usize,
    pub code_reg_layout: Option<&'static str>,
    pub meta_reg_layout: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ResolvedMethod {
    pub va: u64,
    pub rva: u64,
    pub file_offset: Option<u64>,
    pub provenance: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResolvedFieldOffset {
    pub offset: Option<u32>,
    pub provenance: &'static str,
    pub suspicious_raw: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct CodeGenModuleEntry {
    pub name: String,
    pub module_va: u64,
    pub method_pointer_count: u64,
    pub method_pointers_va: u64,
}

#[derive(Clone, Debug)]
pub struct ResolvedImageData {
    pub binary_identity: Value,
    pub registrations: RegistrationDiscovery,
    pub codegen_modules: BTreeMap<usize, CodeGenModuleEntry>,
    pub method_addrs: Vec<Option<ResolvedMethod>>,
    pub method_va_index: Vec<(u64, u32)>,
    pub field_offsets: Vec<Option<ResolvedFieldOffset>>,
    pub type_ptrs: Vec<u64>,
    pub suspicious_field_offsets_rejected: usize,
}

impl LoadedBinary {
    pub fn load(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).map_err(|e| DebugError::InvalidParameter {
            message: format!("binary_path not accessible '{}': {e}", path.display()),
        })?;
        if !meta.is_file() {
            return Err(DebugError::InvalidParameter {
                message: format!("binary_path is not a file: '{}'", path.display()),
            });
        }
        if meta.len() > MAX_BINARY_BYTES {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "binary exceeds {} MiB limit ({} bytes)",
                    MAX_BINARY_BYTES / (1024 * 1024),
                    meta.len()
                ),
            });
        }
        let data = fs::read(path)?;
        Self::from_bytes(path.to_path_buf(), data)
    }

    pub fn from_bytes(path: PathBuf, data: Vec<u8>) -> Result<Self> {
        let sha256 = common::to_hex(&Sha256::digest(&data));
        let obj = Object::parse(&data).map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed parsing binary '{}': {e}", path.display()),
        })?;
        match obj {
            Object::PE(pe) => {
                let image_base = pe.image_base;
                let (arch, ptr_size) = match pe.header.coff_header.machine {
                    COFF_MACHINE_X86_64 => ("x64", 8),
                    COFF_MACHINE_X86 => ("x86", 4),
                    COFF_MACHINE_ARM64 => ("arm64", 8),
                    other => {
                        return Err(DebugError::NotSupported {
                            message: format!("Unsupported PE machine 0x{other:x}"),
                        });
                    }
                };
                let mut sections = Vec::with_capacity(pe.sections.len());
                let mut init_sections = Vec::new();
                for s in &pe.sections {
                    let name = s.name().unwrap_or("").to_string();
                    let rva = s.virtual_address as u64;
                    let va = image_base.wrapping_add(rva);
                    let raw_size = s.size_of_raw_data as u64;
                    let vsize = s.virtual_size as u64;
                    let size = vsize.max(raw_size);
                    let ch = s.characteristics;
                    let is_bss = (ch & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0 && raw_size == 0;
                    if name.starts_with(".CRT$XC") || name == ".CRT" {
                        init_sections.push(name.clone());
                    }
                    sections.push(BinarySection {
                        name,
                        va,
                        rva,
                        file_offset: s.pointer_to_raw_data as u64,
                        size,
                        readable: (ch & IMAGE_SCN_MEM_READ) != 0,
                        writable: (ch & IMAGE_SCN_MEM_WRITE) != 0,
                        executable: (ch & IMAGE_SCN_MEM_EXECUTE) != 0,
                        is_bss,
                    });
                }
                Ok(Self {
                    path,
                    sha256,
                    data,
                    format: "pe",
                    arch,
                    pointer_size: ptr_size,
                    image_base,
                    sections,
                    init_sections,
                    is_windows_abi: true,
                })
            }
            Object::Elf(elf) => {
                let arch = match elf.header.e_machine {
                    goblin::elf::header::EM_X86_64 => "x64",
                    goblin::elf::header::EM_386 => "x86",
                    goblin::elf::header::EM_AARCH64 => "arm64",
                    goblin::elf::header::EM_ARM => "arm",
                    other => {
                        return Err(DebugError::NotSupported {
                            message: format!("Unsupported ELF e_machine {other}"),
                        });
                    }
                };
                let ptr_size = if elf.is_64 { 8 } else { 4 };
                let image_base = elf
                    .program_headers
                    .iter()
                    .filter(|ph| ph.p_type == PT_LOAD)
                    .map(|ph| ph.p_vaddr)
                    .min()
                    .unwrap_or(0);
                let mut sections = Vec::new();
                let mut init_sections = Vec::new();
                if elf.section_headers.is_empty() {
                    for (i, ph) in elf.program_headers.iter().enumerate() {
                        if ph.p_type != PT_LOAD {
                            continue;
                        }
                        sections.push(BinarySection {
                            name: format!("LOAD{i}"),
                            va: ph.p_vaddr,
                            rva: ph.p_vaddr.saturating_sub(image_base),
                            file_offset: ph.p_offset,
                            size: ph.p_memsz.max(ph.p_filesz),
                            readable: (ph.p_flags & PF_R) != 0,
                            writable: (ph.p_flags & PF_W) != 0,
                            executable: (ph.p_flags & PF_X) != 0,
                            is_bss: ph.p_filesz == 0 && ph.p_memsz > 0,
                        });
                    }
                } else {
                    for sh in &elf.section_headers {
                        if sh.sh_type == SHT_NULL || sh.sh_size == 0 || sh.sh_addr == 0 {
                            continue;
                        }
                        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
                        if name == ".init_array" || name == ".ctors" {
                            init_sections.push(name.clone());
                        }
                        sections.push(BinarySection {
                            name,
                            va: sh.sh_addr,
                            rva: sh.sh_addr.saturating_sub(image_base),
                            file_offset: sh.sh_offset,
                            size: sh.sh_size,
                            readable: true,
                            writable: (sh.sh_flags as u32 & SHF_WRITE) != 0,
                            executable: (sh.sh_flags as u32 & SHF_EXECINSTR) != 0,
                            is_bss: sh.sh_type == SHT_NOBITS,
                        });
                    }
                }
                Ok(Self {
                    path,
                    sha256,
                    data,
                    format: "elf",
                    arch,
                    pointer_size: ptr_size,
                    image_base,
                    sections,
                    init_sections,
                    is_windows_abi: false,
                })
            }
            Object::Mach(mach) => {
                let (macho, slice_offset) = match mach {
                    Mach::Binary(m) => (m, 0usize),
                    Mach::Fat(fat) => {
                        let arches = fat.arches().map_err(|e| DebugError::InvalidParameter {
                            message: format!("Failed reading fat Mach-O arches: {e}"),
                        })?;
                        let chosen = arches
                            .iter()
                            .find(|a| a.cputype() == goblin::mach::cputype::CPU_TYPE_ARM64)
                            .or_else(|| {
                                arches
                                    .iter()
                                    .find(|a| a.cputype() == goblin::mach::cputype::CPU_TYPE_X86_64)
                            })
                            .or_else(|| arches.first())
                            .ok_or_else(|| DebugError::InvalidParameter {
                                message: "Fat Mach-O contains no slices".to_string(),
                            })?;
                        let off = chosen.offset as usize;
                        let end = off.checked_add(chosen.size as usize).ok_or_else(|| {
                            DebugError::InvalidParameter {
                                message: "Fat Mach-O slice bounds overflow".to_string(),
                            }
                        })?;
                        let slice =
                            data.get(off..end)
                                .ok_or_else(|| DebugError::InvalidParameter {
                                    message: "Fat Mach-O slice exceeds file size".to_string(),
                                })?;
                        let parsed = goblin::mach::MachO::parse(slice, 0).map_err(|e| {
                            DebugError::InvalidParameter {
                                message: format!("Failed parsing Mach-O slice: {e}"),
                            }
                        })?;
                        (parsed, off)
                    }
                };
                let (arch, ptr_size) = match macho.header.cputype() {
                    goblin::mach::cputype::CPU_TYPE_ARM64 => ("arm64", 8),
                    goblin::mach::cputype::CPU_TYPE_X86_64 => ("x64", 8),
                    goblin::mach::cputype::CPU_TYPE_X86 => ("x86", 4),
                    goblin::mach::cputype::CPU_TYPE_ARM => ("arm", 4),
                    other => {
                        return Err(DebugError::NotSupported {
                            message: format!("Unsupported Mach-O cputype {other}"),
                        });
                    }
                };
                let image_base = macho
                    .segments
                    .iter()
                    .find(|s| s.name().unwrap_or("") == "__TEXT")
                    .map(|s| s.vmaddr)
                    .unwrap_or(0);
                let mut sections = Vec::new();
                let mut init_sections = Vec::new();
                for seg in &macho.segments {
                    let seg_r = (seg.initprot & VM_PROT_READ) != 0;
                    let seg_w = (seg.initprot & VM_PROT_WRITE) != 0;
                    let seg_x = (seg.initprot & VM_PROT_EXECUTE) != 0;
                    if let Ok(secs) = seg.sections() {
                        for (sec, _) in secs {
                            let name = sec.name().unwrap_or("").to_string();
                            if name == "__mod_init_func" {
                                init_sections.push(name.clone());
                            }
                            sections.push(BinarySection {
                                name,
                                va: sec.addr,
                                rva: sec.addr.saturating_sub(image_base),
                                file_offset: (slice_offset as u64)
                                    .saturating_add(sec.offset as u64),
                                size: sec.size,
                                readable: seg_r,
                                writable: seg_w,
                                executable: seg_x,
                                is_bss: sec.offset == 0 && sec.size > 0,
                            });
                        }
                    }
                }
                Ok(Self {
                    path,
                    sha256,
                    data,
                    format: "macho",
                    arch,
                    pointer_size: ptr_size,
                    image_base,
                    sections,
                    init_sections,
                    is_windows_abi: false,
                })
            }
            _ => Err(DebugError::NotSupported {
                message: "Unsupported binary format (expected PE, ELF, or Mach-O)".to_string(),
            }),
        }
    }

    pub fn identity_json(&self) -> Value {
        json!({
            "path": self.path.display().to_string(),
            "sha256": self.sha256,
            "size_bytes": self.data.len(),
            "format": self.format,
            "arch": self.arch,
            "pointer_size": self.pointer_size,
            "image_base": format!("0x{:x}", self.image_base),
        })
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            if s.is_bss {
                continue;
            }
            let end = s.va.checked_add(s.size)?;
            if va >= s.va && va < end {
                let delta = va - s.va;
                let off = s.file_offset.checked_add(delta)?;
                let idx = usize::try_from(off).ok()?;
                if idx < self.data.len() {
                    return Some(idx);
                }
            }
        }
        None
    }

    pub fn rva_to_offset(&self, rva: u64) -> Option<usize> {
        self.va_to_offset(self.image_base.wrapping_add(rva))
    }

    pub fn offset_to_va(&self, off: u64) -> Option<u64> {
        for s in &self.sections {
            if s.is_bss {
                continue;
            }
            let end = s.file_offset.checked_add(s.size)?;
            if off >= s.file_offset && off < end {
                return Some(s.va.wrapping_add(off - s.file_offset));
            }
        }
        None
    }

    pub fn is_exec_va(&self, va: u64) -> bool {
        self.sections.iter().any(|s| {
            s.executable
                && s.va
                    .checked_add(s.size)
                    .is_some_and(|end| va >= s.va && va < end)
        })
    }

    pub fn is_data_va(&self, va: u64) -> bool {
        self.sections.iter().any(|s| {
            !s.is_bss
                && s.readable
                && s.va
                    .checked_add(s.size)
                    .is_some_and(|end| va >= s.va && va < end)
        })
    }

    pub fn exec_ranges(&self) -> Vec<(u64, u64)> {
        self.sections
            .iter()
            .filter(|s| s.executable && s.size > 0)
            .filter_map(|s| s.va.checked_add(s.size).map(|end| (s.va, end)))
            .collect()
    }

    pub fn read_bytes_at_va(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_offset(va)?;
        let end = off.checked_add(len)?;
        self.data.get(off..end)
    }

    pub fn read_u32_va(&self, va: u64) -> Option<u32> {
        let b = self.read_bytes_at_va(va, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64_va(&self, va: u64) -> Option<u64> {
        let b = self.read_bytes_at_va(va, 8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_ptr_va(&self, va: u64) -> Option<u64> {
        if self.pointer_size == 8 {
            self.read_u64_va(va)
        } else {
            self.read_u32_va(va).map(u64::from)
        }
    }

    pub fn read_cstr_va(&self, va: u64, max_len: usize) -> Option<String> {
        let off = self.va_to_offset(va)?;
        let tail = self.data.get(off..)?;
        let bounded = &tail[..tail.len().min(max_len)];
        let end = memchr::memchr(0, bounded)?;
        let s = std::str::from_utf8(&bounded[..end]).ok()?;
        Some(s.to_string())
    }
}

fn validate_meta_reg(
    bin: &LoadedBinary,
    meta_va: u64,
    type_count: usize,
    field_count: usize,
) -> Option<(&'static str, u64, u64)> {
    let p = bin.pointer_size as u64;
    if !bin.is_data_va(meta_va) || type_count == 0 {
        return None;
    }
    let tc = type_count as u64;
    let tcnt = bin.read_ptr_va(meta_va + 6 * p)?;
    let tptr = bin.read_ptr_va(meta_va + 7 * p)?;
    let focnt_10 = bin.read_ptr_va(meta_va + 10 * p)?;
    let foptr_11 = bin.read_ptr_va(meta_va + 11 * p)?;
    let scnt_12 = bin.read_ptr_va(meta_va + 12 * p)?;
    let sptr_13 = bin.read_ptr_va(meta_va + 13 * p)?;
    let tcnt_ok = tcnt <= (type_count.max(field_count).saturating_mul(64) as u64).max(10_000_000);
    if focnt_10 == tc && scnt_12 == tc && tcnt_ok && (tcnt == 0 || bin.is_data_va(tptr)) {
        if bin.is_data_va(foptr_11) {
            return Some(("v24_plus_slot11", foptr_11, tptr));
        }
        if bin.is_data_va(sptr_13) {
            return Some(("v24_plus_slot13", sptr_13, tptr));
        }
    }
    for (field_off_cnt_off, field_off_ptr_off, types_cnt_off, types_ptr_off) in
        [(8 * p, 9 * p, 6 * p, 7 * p), (10 * p, 11 * p, 6 * p, 7 * p)]
    {
        let focnt = bin.read_ptr_va(meta_va + field_off_cnt_off).unwrap_or(0);
        let foptr = bin.read_ptr_va(meta_va + field_off_ptr_off).unwrap_or(0);
        let tcnt = bin.read_ptr_va(meta_va + types_cnt_off).unwrap_or(0);
        let tptr = bin.read_ptr_va(meta_va + types_ptr_off).unwrap_or(0);
        if focnt == tc && bin.is_data_va(foptr) && (tcnt == 0 || bin.is_data_va(tptr)) {
            return Some(("compact_meta", foptr, tptr));
        }
    }
    None
}

fn try_read_codegen_modules(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    code_va: u64,
    count_off: u64,
    ptr_off: u64,
) -> Option<BTreeMap<usize, CodeGenModuleEntry>> {
    let p = bin.pointer_size as u64;
    let img_count = meta.images.len();
    if img_count == 0 {
        return None;
    }
    let cnt = bin.read_ptr_va(code_va + count_off)? as usize;
    let arr_va = bin.read_ptr_va(code_va + ptr_off)?;
    if cnt != img_count || !bin.is_data_va(arr_va) {
        return None;
    }
    let mut name_to_img = HashMap::with_capacity(img_count);
    for (idx, img) in meta.images.iter().enumerate() {
        name_to_img.insert(meta.name_at(img.name_index).to_string(), idx);
    }
    let mut matched = BTreeMap::new();
    for i in 0..cnt {
        let mod_va = bin.read_ptr_va(arr_va + (i as u64) * p)?;
        if !bin.is_data_va(mod_va) {
            return None;
        }
        let name_ptr = bin.read_ptr_va(mod_va)?;
        let mod_name = bin.read_cstr_va(name_ptr, 256)?;
        let method_ptr_count = bin.read_ptr_va(mod_va + p)?;
        let method_ptrs_va = bin.read_ptr_va(mod_va + 2 * p)?;
        if method_ptr_count > 0 && !bin.is_data_va(method_ptrs_va) {
            return None;
        }
        if let Some(&img_idx) = name_to_img.get(&mod_name) {
            matched.insert(
                img_idx,
                CodeGenModuleEntry {
                    name: mod_name,
                    module_va: mod_va,
                    method_pointer_count: method_ptr_count,
                    method_pointers_va: method_ptrs_va,
                },
            );
        }
    }
    if matched.is_empty() {
        None
    } else {
        Some(matched)
    }
}

struct CodeRegistration {
    va: u64,
    layout: &'static str,
    modules: BTreeMap<usize, CodeGenModuleEntry>,
    method_pointers: Option<(u64, u64)>,
}

struct RegistrationMatches {
    code: Option<CodeRegistration>,
    metadata: Option<(u64, &'static str)>,
    provenance: &'static str,
}

fn validate_code_reg(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    code_va: u64,
) -> Option<CodeRegistration> {
    let p = bin.pointer_size as u64;
    if !bin.is_data_va(code_va) {
        return None;
    }
    for (layout, cnt_off, ptr_off) in [
        ("v29_to_v39_modules", 15 * p, 16 * p),
        ("v24_2_to_v27_modules", 14 * p, 15 * p),
        ("v27_modules", 13 * p, 14 * p),
        ("v31_modules", 16 * p, 17 * p),
        ("compact_modules", 0, p),
    ] {
        if let Some(modules) = try_read_codegen_modules(bin, meta, code_va, cnt_off, ptr_off) {
            return Some(CodeRegistration {
                va: code_va,
                layout,
                modules,
                method_pointers: None,
            });
        }
    }
    let m_count = bin.read_ptr_va(code_va)?;
    let m_ptrs = bin.read_ptr_va(code_va + p)?;
    if m_count > 0
        && m_count <= (meta.methods.len() as u64).saturating_mul(2).max(16)
        && bin.is_data_va(m_ptrs)
    {
        let first_fn = bin.read_ptr_va(m_ptrs).unwrap_or(0);
        if first_fn == 0 || bin.is_exec_va(first_fn) {
            return Some(CodeRegistration {
                va: code_va,
                layout: "pre_v24_2_method_pointers",
                modules: BTreeMap::new(),
                method_pointers: Some((m_count, m_ptrs)),
            });
        }
    }
    None
}

fn extract_init_candidates(bin: &LoadedBinary) -> Vec<u64> {
    let mut funcs = Vec::new();
    let p = bin.pointer_size as u64;
    for sec in &bin.sections {
        if sec.is_bss || !bin.init_sections.iter().any(|n| n == &sec.name) {
            continue;
        }
        let Some(bytes) = bin.read_bytes_at_va(sec.va, sec.size.min(64 * 1024) as usize) else {
            continue;
        };
        let mut off = 0usize;
        while off + bin.pointer_size <= bytes.len() {
            let ptr = if p == 8 {
                u64::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ])
            } else {
                u64::from(u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]))
            };
            if ptr != 0 && bin.is_exec_va(ptr) {
                funcs.push(ptr);
            }
            off += bin.pointer_size;
        }
    }
    funcs
}

fn discover_via_iced(bin: &LoadedBinary, meta: &ParsedMetadata) -> Option<RegistrationMatches> {
    let bitness = if bin.arch == "x64" { 64 } else { 32 };
    let mut candidates = extract_init_candidates(bin);
    for sec in &bin.sections {
        if sec.executable && sec.size <= 4 * 1024 * 1024 {
            if let Some(bytes) = bin.read_bytes_at_va(sec.va, sec.size as usize) {
                if bytes.len() <= 64 * 1024 && !candidates.contains(&sec.va) {
                    candidates.push(sec.va);
                }
            }
        }
    }

    for fn_va in candidates {
        let Some(bytes) = bin.read_bytes_at_va(fn_va, 128) else {
            continue;
        };
        let Ok(analysis) = iced_analyze(bytes, fn_va, bitness, IcedSyntax::Intel, 32, true, true)
        else {
            continue;
        };
        let mut rcx_va: Option<u64> = None;
        let mut rdx_va: Option<u64> = None;
        let mut rdi_va: Option<u64> = None;
        let mut rsi_va: Option<u64> = None;
        let mut arg_vas = Vec::new();
        for insn in &analysis.instructions {
            if let Some(tgt) = insn.ip_rel_target {
                let target_va = tgt.0;
                if bin.is_data_va(target_va) {
                    let writes_rcx = insn
                        .used_registers
                        .iter()
                        .any(|r| r.register == "rcx" && r.access == "write");
                    let writes_rdx = insn
                        .used_registers
                        .iter()
                        .any(|r| r.register == "rdx" && r.access == "write");
                    let writes_rdi = insn
                        .used_registers
                        .iter()
                        .any(|r| r.register == "rdi" && r.access == "write");
                    let writes_rsi = insn
                        .used_registers
                        .iter()
                        .any(|r| r.register == "rsi" && r.access == "write");
                    if writes_rcx {
                        rcx_va = Some(target_va);
                    } else if writes_rdx {
                        rdx_va = Some(target_va);
                    } else if writes_rdi {
                        rdi_va = Some(target_va);
                    } else if writes_rsi {
                        rsi_va = Some(target_va);
                    }
                    arg_vas.push(target_va);
                }
            }
            if insn.flow_control == "call" || insn.flow_control == "uncond_branch" {
                let pair = if bin.is_windows_abi {
                    (rcx_va, rdx_va)
                } else {
                    (rdi_va, rsi_va)
                };
                if let (Some(c_va), Some(m_va)) = pair {
                    if let (Some((layout, _, _)), Some(code)) = (
                        validate_meta_reg(bin, m_va, meta.type_defs.len(), meta.fields.len()),
                        validate_code_reg(bin, meta, c_va),
                    ) {
                        return Some(RegistrationMatches {
                            code: Some(code),
                            metadata: Some((m_va, layout)),
                            provenance: "codegen_register_iced",
                        });
                    }
                }
            }
        }
        if arg_vas.len() >= 2 {
            for &c_va in &arg_vas {
                for &m_va in &arg_vas {
                    if c_va == m_va {
                        continue;
                    }
                    if let (Some((layout, _, _)), Some(code)) = (
                        validate_meta_reg(bin, m_va, meta.type_defs.len(), meta.fields.len()),
                        validate_code_reg(bin, meta, c_va),
                    ) {
                        return Some(RegistrationMatches {
                            code: Some(code),
                            metadata: Some((m_va, layout)),
                            provenance: "codegen_register_iced",
                        });
                    }
                }
            }
        }
    }
    None
}

fn parse_arm64_imm(text: &str) -> Option<u64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn discover_via_capstone_arm64(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
) -> Option<RegistrationMatches> {
    let candidates = extract_init_candidates(bin);
    for fn_va in candidates {
        let Some(bytes) = bin.read_bytes_at_va(fn_va, 192) else {
            continue;
        };
        let Ok(dis) = capstone_disassemble(bytes, fn_va, "arm64", None, 48, false, true) else {
            continue;
        };
        let mut pages: HashMap<String, u64> = HashMap::new();
        let mut regs: HashMap<String, u64> = HashMap::new();
        for insn in &dis.instructions {
            let parts: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
            if insn.mnemonic == "adrp" && parts.len() == 2 {
                if let Some(page) = parse_arm64_imm(parts[1]) {
                    pages.insert(parts[0].to_string(), page);
                    regs.insert(parts[0].to_string(), page);
                }
            } else if insn.mnemonic == "add" && parts.len() == 3 {
                if let (Some(&base), Some(imm)) = (pages.get(parts[1]), parse_arm64_imm(parts[2])) {
                    regs.insert(parts[0].to_string(), base.wrapping_add(imm));
                }
            } else if insn.mnemonic == "bl" || insn.mnemonic == "b" {
                if let (Some(&c_va), Some(&m_va)) = (regs.get("x0"), regs.get("x1")) {
                    if let (Some((layout, _, _)), Some(code)) = (
                        validate_meta_reg(bin, m_va, meta.type_defs.len(), meta.fields.len()),
                        validate_code_reg(bin, meta, c_va),
                    ) {
                        return Some(RegistrationMatches {
                            code: Some(code),
                            metadata: Some((m_va, layout)),
                            provenance: "codegen_register_capstone",
                        });
                    }
                }
            }
        }
    }
    None
}

fn discover_via_simd_scan(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    backend: SimdBackend,
) -> RegistrationMatches {
    let p = bin.pointer_size as u64;
    let tc = meta.type_defs.len() as u64;
    let ic = meta.images.len() as u64;
    let mut found_meta: Option<(u64, &'static str)> = None;
    let mut found_code = None;

    for sec in &bin.sections {
        if sec.is_bss || !sec.readable || sec.executable {
            continue;
        }
        let Some(bytes) = bin.read_bytes_at_va(sec.va, sec.size as usize) else {
            continue;
        };
        if found_meta.is_none() && tc > 0 {
            let hits = if p == 8 {
                scan_u64_eq(backend, bytes, tc, 8)
            } else {
                Vec::new()
            };
            for off in hits {
                let hit_va = sec.va.wrapping_add(off as u64);
                for back in [10 * p, 12 * p, 8 * p] {
                    if let Some(cand) = hit_va.checked_sub(back) {
                        if let Some((layout, _, _)) =
                            validate_meta_reg(bin, cand, meta.type_defs.len(), meta.fields.len())
                        {
                            found_meta = Some((cand, layout));
                            break;
                        }
                    }
                }
                if found_meta.is_some() {
                    break;
                }
            }
        }

        if found_code.is_none() && ic > 0 && p == 8 {
            let hits = scan_u64_eq(backend, bytes, ic, 8);
            for off in hits {
                let hit_va = sec.va.wrapping_add(off as u64);
                for back in [15 * p, 14 * p, 13 * p, 16 * p, 0] {
                    if let Some(cand) = hit_va.checked_sub(back) {
                        if let Some(code) = validate_code_reg(bin, meta, cand) {
                            found_code = Some(code);
                            break;
                        }
                    }
                }
                if found_code.is_some() {
                    break;
                }
            }
        }

        if found_code.is_none() && p == 8 && !meta.methods.is_empty() {
            let exec_ranges = bin.exec_ranges();
            if let Some(&(elo, ehi)) = exec_ranges.first() {
                let exec_ptrs = scan_u64_in_range(backend, bytes, elo, ehi);
                if !exec_ptrs.is_empty() {
                    let first_ptr_va = sec.va.wrapping_add(exec_ptrs[0] as u64);
                    let ref_hits = scan_u64_eq(backend, bytes, first_ptr_va, 8);
                    for off in ref_hits {
                        let ref_va = sec.va.wrapping_add(off as u64);
                        if let Some(cand) = ref_va.checked_sub(p) {
                            if let Some(code) = validate_code_reg(bin, meta, cand) {
                                found_code = Some(code);
                                break;
                            }
                        }
                    }
                }
            }
        }

        if found_meta.is_some() && found_code.is_some() {
            break;
        }
    }

    let provenance = if found_code.is_some() || found_meta.is_some() {
        "simd_pointer_scan"
    } else {
        "unresolved"
    };
    RegistrationMatches {
        code: found_code,
        metadata: found_meta,
        provenance,
    }
}

pub fn resolve_binary_metadata(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    backend: SimdBackend,
    code_reg_override: Option<u64>,
    meta_reg_override: Option<u64>,
) -> ResolvedImageData {
    let matches = if code_reg_override.is_some() || meta_reg_override.is_some() {
        RegistrationMatches {
            code: code_reg_override.and_then(|va| validate_code_reg(bin, meta, va)),
            metadata: meta_reg_override.and_then(|va| {
                validate_meta_reg(bin, va, meta.type_defs.len(), meta.fields.len())
                    .map(|(layout, _, _)| (va, layout))
            }),
            provenance: "manual_override",
        }
    } else {
        let pair = match bin.arch {
            "x64" | "x86" => discover_via_iced(bin, meta),
            "arm64" => discover_via_capstone_arm64(bin, meta),
            _ => None,
        };
        pair.unwrap_or_else(|| discover_via_simd_scan(bin, meta, backend))
    };
    let code_va = code_reg_override.or_else(|| matches.code.as_ref().map(|code| code.va));
    let meta_va = meta_reg_override.or_else(|| matches.metadata.map(|(va, _)| va));
    let meta_layout = matches.metadata.map(|(_, layout)| layout);
    let (code_layout, codegen_modules, pre_ptrs) = match matches.code {
        Some(code) => (Some(code.layout), code.modules, code.method_pointers),
        None => (None, BTreeMap::new(), None),
    };

    let p = bin.pointer_size as u64;
    let mut method_addrs = vec![None; meta.methods.len()];
    let mut method_va_index = Vec::new();

    if !codegen_modules.is_empty() {
        for (img_idx, mod_entry) in &codegen_modules {
            let Some(img) = meta.images.get(*img_idx) else {
                continue;
            };
            if img.type_start < 0 {
                continue;
            }
            let tstart = img.type_start as usize;
            let tend = tstart
                .saturating_add(img.type_count as usize)
                .min(meta.type_defs.len());
            for td in &meta.type_defs[tstart.min(meta.type_defs.len())..tend] {
                if td.method_start < 0 {
                    continue;
                }
                let mstart = td.method_start as usize;
                let mend = mstart
                    .saturating_add(td.method_count as usize)
                    .min(meta.methods.len());
                for mi in mstart.min(meta.methods.len())..mend {
                    let md = &meta.methods[mi];
                    let rid = md.token & 0x00FF_FFFF;
                    if rid == 0 {
                        continue;
                    }
                    let slot = (rid - 1) as u64;
                    if slot >= mod_entry.method_pointer_count {
                        continue;
                    }
                    if let Some(addr) = bin.read_ptr_va(mod_entry.method_pointers_va + slot * p) {
                        if addr != 0 && bin.is_exec_va(addr) {
                            let rva = addr.wrapping_sub(bin.image_base);
                            let file_offset = bin.va_to_offset(addr).map(|o| o as u64);
                            method_addrs[mi] = Some(ResolvedMethod {
                                va: addr,
                                rva,
                                file_offset,
                                provenance: "native_table",
                            });
                            method_va_index.push((addr, mi as u32));
                        }
                    }
                }
            }
        }
    } else if let Some((mcount, mptrs_va)) = pre_ptrs {
        let n = (mcount as usize).min(meta.methods.len());
        for (mi, slot) in method_addrs.iter_mut().enumerate().take(n) {
            if let Some(addr) = bin.read_ptr_va(mptrs_va + (mi as u64) * p) {
                if addr != 0 && bin.is_exec_va(addr) {
                    let rva = addr.wrapping_sub(bin.image_base);
                    let file_offset = bin.va_to_offset(addr).map(|o| o as u64);
                    *slot = Some(ResolvedMethod {
                        va: addr,
                        rva,
                        file_offset,
                        provenance: "native_table",
                    });
                    method_va_index.push((addr, mi as u32));
                }
            }
        }
    }

    method_va_index.sort_unstable_by_key(|&(va, _)| va);

    let mut field_offsets = vec![None; meta.fields.len()];
    let mut suspicious_field_offsets_rejected = 0usize;
    let mut type_ptrs = Vec::new();

    if let Some(mv) = meta_va {
        if let Some((_, field_off_arr_va, types_arr_va)) =
            validate_meta_reg(bin, mv, meta.type_defs.len(), meta.fields.len())
        {
            for (ti, td) in meta.type_defs.iter().enumerate() {
                if td.field_start < 0 || td.field_count == 0 {
                    continue;
                }
                let Some(type_field_ptr) = bin.read_ptr_va(field_off_arr_va + (ti as u64) * p)
                else {
                    continue;
                };
                if type_field_ptr == 0 || !bin.is_data_va(type_field_ptr) {
                    continue;
                }
                let fs = td.field_start as usize;
                for local_fi in 0..td.field_count as usize {
                    let fi = fs + local_fi;
                    if fi >= field_offsets.len() {
                        break;
                    }
                    let Some(raw) = bin.read_u32_va(type_field_ptr + (local_fi as u64) * 4) else {
                        continue;
                    };
                    if raw == SENTINEL_FIELD_OFFSET || raw > MAX_PLAUSIBLE_FIELD_OFFSET {
                        suspicious_field_offsets_rejected += 1;
                        field_offsets[fi] = Some(ResolvedFieldOffset {
                            offset: None,
                            provenance: "unresolved",
                            suspicious_raw: Some(raw),
                        });
                    } else {
                        field_offsets[fi] = Some(ResolvedFieldOffset {
                            offset: Some(raw),
                            provenance: "native_table",
                            suspicious_raw: None,
                        });
                    }
                }
            }

            if types_arr_va != 0 && bin.is_data_va(types_arr_va) {
                let tcnt = bin.read_ptr_va(mv + 6 * p).unwrap_or(0).min(2_000_000) as usize;
                type_ptrs.reserve(tcnt);
                for i in 0..tcnt {
                    type_ptrs.push(bin.read_ptr_va(types_arr_va + (i as u64) * p).unwrap_or(0));
                }
            }
        }
    }

    ResolvedImageData {
        binary_identity: bin.identity_json(),
        registrations: RegistrationDiscovery {
            code_registration: code_va,
            metadata_registration: meta_va,
            provenance: matches.provenance,
            codegen_modules_matched: codegen_modules.len(),
            code_reg_layout: code_layout,
            meta_reg_layout: meta_layout,
        },
        codegen_modules,
        method_addrs,
        method_va_index,
        field_offsets,
        type_ptrs,
        suspicious_field_offsets_rejected,
    }
}

pub fn decode_type_name(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    type_ptrs: &[u64],
    type_index: i32,
    depth: usize,
) -> (String, String) {
    if type_index < 0 || depth > 8 {
        return ("object".to_string(), "Il2CppObject*".to_string());
    }
    let Some(&t_va) = type_ptrs.get(type_index as usize) else {
        return (format!("type#{type_index}"), "Il2CppObject*".to_string());
    };
    if t_va == 0 || !bin.is_data_va(t_va) {
        return (format!("type#{type_index}"), "Il2CppObject*".to_string());
    }
    let Some(data_val) = bin.read_ptr_va(t_va) else {
        return (format!("type#{type_index}"), "Il2CppObject*".to_string());
    };
    let meta_off = t_va + bin.pointer_size as u64;
    let Some(bits) = bin.read_u32_va(meta_off) else {
        return (format!("type#{type_index}"), "Il2CppObject*".to_string());
    };
    let type_enum = ((bits >> 16) & 0xff) as u8;
    match type_enum {
        0x01 => ("void".into(), "void".into()),
        0x02 => ("bool".into(), "bool".into()),
        0x03 => ("char".into(), "uint16_t".into()),
        0x04 => ("sbyte".into(), "int8_t".into()),
        0x05 => ("byte".into(), "uint8_t".into()),
        0x06 => ("short".into(), "int16_t".into()),
        0x07 => ("ushort".into(), "uint16_t".into()),
        0x08 => ("int".into(), "int32_t".into()),
        0x09 => ("uint".into(), "uint32_t".into()),
        0x0a => ("long".into(), "int64_t".into()),
        0x0b => ("ulong".into(), "uint64_t".into()),
        0x0c => ("float".into(), "float".into()),
        0x0d => ("double".into(), "double".into()),
        0x0e => ("string".into(), "Il2CppString*".into()),
        0x0f => ("void*".into(), "void*".into()),
        0x10 => ("ref".into(), "void*".into()),
        0x11 => {
            let td_idx = data_val as usize;
            if let Some(td) = meta.type_defs.get(td_idx) {
                let cs = meta.type_full_name(td_idx);
                let cname = sanitize_c_ident(&cs);
                let _ = td;
                (cs, format!("{cname}_o"))
            } else {
                (format!("valuetype#{td_idx}"), "Il2CppObject*".into())
            }
        }
        0x12 => {
            let td_idx = data_val as usize;
            if meta.type_defs.get(td_idx).is_some() {
                let cs = meta.type_full_name(td_idx);
                let cname = sanitize_c_ident(&cs);
                (cs, format!("{cname}_o*"))
            } else {
                (format!("class#{td_idx}"), "Il2CppObject*".into())
            }
        }
        0x13 => ("T".into(), "Il2CppObject*".into()),
        0x14 => ("Array".into(), "Il2CppArray*".into()),
        0x15 => ("GenericInst".into(), "Il2CppObject*".into()),
        0x18 => ("IntPtr".into(), "intptr_t".into()),
        0x19 => ("UIntPtr".into(), "uintptr_t".into()),
        0x1c => ("object".into(), "Il2CppObject*".into()),
        0x1d => ("object[]".into(), "Il2CppArray*".into()),
        0x1e => ("M".into(), "Il2CppObject*".into()),
        other => (format!("il2cpp_t_0x{other:02x}"), "Il2CppObject*".into()),
    }
}

pub fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        return "unnamed".to_string();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

pub struct DisassemblyOptions {
    pub byte_len: usize,
    pub max_instructions: usize,
    pub stop_at_ret: bool,
}

pub fn disassemble_resolved_method(
    bin: &LoadedBinary,
    meta: &ParsedMetadata,
    va_index: &[(u64, u32)],
    method_idx: usize,
    va: u64,
    options: DisassemblyOptions,
) -> Result<Value> {
    let DisassemblyOptions {
        byte_len,
        max_instructions,
        stop_at_ret,
    } = options;
    let next_va = match va_index.binary_search_by_key(&va, |&(addr, _)| addr) {
        Ok(pos) => va_index.get(pos + 1).map(|&(a, _)| a).filter(|&a| a > va),
        Err(pos) => va_index.get(pos).map(|&(a, _)| a).filter(|&a| a > va),
    };
    let capped_len = match next_va {
        Some(n) => (n - va).min(byte_len as u64) as usize,
        None => byte_len,
    };
    let bytes =
        bin.read_bytes_at_va(va, capped_len)
            .ok_or_else(|| DebugError::InvalidParameter {
                message: format!("Method VA 0x{va:x} is not readable in binary"),
            })?;
    let va_lookup = |target: u64| -> Option<String> {
        let pos = va_index.binary_search_by_key(&target, |&(a, _)| a).ok()?;
        let mi = va_index[pos].1 as usize;
        let md = meta.methods.get(mi)?;
        let type_name = if md.declaring_type >= 0 {
            meta.type_full_name(md.declaring_type as usize)
        } else {
            String::new()
        };
        let mname = meta.name_at(md.name_index);
        if type_name.is_empty() {
            Some(mname.to_string())
        } else {
            Some(format!("{type_name}::{mname}"))
        }
    };

    let md = &meta.methods[method_idx];
    let owner = if md.declaring_type >= 0 {
        meta.type_full_name(md.declaring_type as usize)
    } else {
        String::new()
    };
    let mname = meta.name_at(md.name_index);

    if bin.arch == "x64" || bin.arch == "x86" {
        let bitness = if bin.arch == "x64" { 64 } else { 32 };
        let res = iced_analyze(
            bytes,
            va,
            bitness,
            IcedSyntax::Intel,
            max_instructions,
            false,
            stop_at_ret,
        )?;
        let insns: Vec<Value> = res
            .instructions
            .into_iter()
            .map(|ins| {
                let target_method = ins.branch_target.and_then(|t| va_lookup(t.0));
                json!({
                    "address": format!("0x{:x}", ins.address.0),
                    "hex": ins.hex,
                    "length": ins.length,
                    "text": ins.text,
                    "flow_control": ins.flow_control,
                    "branch_target": ins.branch_target.map(|t| format!("0x{:x}", t.0)),
                    "ip_rel_target": ins.ip_rel_target.map(|t| format!("0x{:x}", t.0)),
                    "target_method": target_method,
                })
            })
            .collect();
        Ok(json!({
            "method_index": method_idx,
            "full_name": format!("{owner}::{mname}"),
            "arch": bin.arch,
            "decoder": "iced-x86",
            "va": format!("0x{va:x}"),
            "rva": format!("0x{:x}", va.wrapping_sub(bin.image_base)),
            "bytes_read": bytes.len(),
            "bytes_decoded": res.bytes_decoded,
            "stopped_at_ret": res.stopped_at_ret,
            "next_method_va": next_va.map(|a| format!("0x{a:x}")),
            "instructions": insns,
        }))
    } else {
        let res = capstone_disassemble(
            bytes,
            va,
            bin.arch,
            None,
            max_instructions,
            false,
            stop_at_ret,
        )?;
        let insns: Vec<Value> = res
            .instructions
            .into_iter()
            .map(|ins| {
                let target_method = if ins.mnemonic == "bl" || ins.mnemonic == "b" {
                    parse_arm64_imm(&ins.operands).and_then(va_lookup)
                } else {
                    None
                };
                json!({
                    "address": format!("0x{:x}", ins.address.0),
                    "hex": ins.hex,
                    "length": ins.length,
                    "text": format!("{} {}", ins.mnemonic, ins.operands).trim().to_string(),
                    "target_method": target_method,
                })
            })
            .collect();
        Ok(json!({
            "method_index": method_idx,
            "full_name": format!("{owner}::{mname}"),
            "arch": bin.arch,
            "decoder": "capstone",
            "va": format!("0x{va:x}"),
            "rva": format!("0x{:x}", va.wrapping_sub(bin.image_base)),
            "bytes_read": bytes.len(),
            "bytes_decoded": res.bytes_decoded,
            "stopped_at_ret": res.stopped_at_ret,
            "next_method_va": next_va.map(|a| format!("0x{a:x}")),
            "instructions": insns,
        }))
    }
}
