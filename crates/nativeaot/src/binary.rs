use common::{DebugError, Result};
use goblin::Object;
use memchr::memchr_iter;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const MAX_SECTION_ALLOC: usize = 256 * 1024 * 1024;
const MAX_VERSION_STRINGS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
}

impl BinaryFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::MachO => "macho",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArch {
    X64,
    X86,
    Arm64,
    Unknown,
}

impl BinaryArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Arm64 => "arm64",
            Self::Unknown => "unknown",
        }
    }

    pub fn ptr_size(self) -> usize {
        match self {
            Self::X86 => 4,
            _ => 8,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ImageSection {
    pub name: String,
    pub va: u64,
    pub virtual_size: u64,
    pub raw_offset: usize,
    pub raw_size: usize,
    pub is_exec: bool,
    pub is_read: bool,
    pub is_write: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeAotFingerprint {
    pub likely_nativeaot: bool,
    pub has_debug_header_export: bool,
    pub has_managed_section: bool,
    pub has_hydrated_section: bool,
    pub dotnet_version: Option<String>,
    pub version_candidates: Vec<String>,
}

struct ParsedImage {
    format: BinaryFormat,
    arch: BinaryArch,
    image_base: u64,
    sections: Vec<ImageSection>,
    symbols: HashMap<String, u64>,
    exports: Vec<(String, u64)>,
    reloc_vas: Vec<u64>,
    function_ranges: HashMap<u64, u64>,
}

pub struct VirtualImage {
    pub path: String,
    pub file_size: u64,
    pub sha256: String,
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub image_base: u64,
    pub ptr_size: usize,
    pub sections: Vec<ImageSection>,
    pub symbols: HashMap<String, u64>,
    pub exports: Vec<(String, u64)>,
    pub reloc_vas: Vec<u64>,
    pub function_ranges: HashMap<u64, u64>,
    pub function_starts: HashSet<u64>,
    pub fingerprint: NativeAotFingerprint,
}

impl VirtualImage {
    pub fn load_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read binary '{}': {e}", path.display()),
        })?;
        Self::from_bytes(path.to_string_lossy().into_owned(), &bytes)
    }

    pub fn from_bytes(path: String, bytes: &[u8]) -> Result<Self> {
        let file_size = bytes.len() as u64;
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let sha256 = format!("{:x}", hasher.finalize());

        let obj = Object::parse(bytes).map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to parse binary '{path}': {e}"),
        })?;

        let ParsedImage {
            format,
            arch,
            image_base,
            sections,
            symbols,
            exports,
            reloc_vas,
            function_ranges,
        } = match obj {
            Object::PE(pe) => parse_pe(&pe, bytes),
            Object::Elf(elf) => parse_elf(&elf, bytes),
            Object::Mach(goblin::mach::Mach::Binary(macho)) => parse_macho(&macho, bytes),
            _ => {
                return Err(DebugError::NotSupported {
                    message: format!("Unsupported binary container format in '{path}'"),
                });
            }
        };
        let function_starts: HashSet<u64> = function_ranges.keys().copied().collect();

        let ptr_size = arch.ptr_size();
        let has_debug_header_export = exports
            .iter()
            .any(|(name, _)| name == "DotNetRuntimeDebugHeader")
            || symbols.contains_key("DotNetRuntimeDebugHeader");
        let has_managed_section = sections
            .iter()
            .any(|s| s.name == ".managed" || s.name == "__managed" || s.name == "managed");
        let has_hydrated_section = sections
            .iter()
            .any(|s| s.name == "hydrated" || s.name == ".hydrated");
        let version_candidates = scan_dotnet_versions(bytes);
        let dotnet_version = version_candidates.first().cloned();
        let likely_nativeaot =
            has_debug_header_export || has_managed_section || has_hydrated_section;

        let fingerprint = NativeAotFingerprint {
            likely_nativeaot,
            has_debug_header_export,
            has_managed_section,
            has_hydrated_section,
            dotnet_version,
            version_candidates,
        };

        Ok(Self {
            path,
            file_size,
            sha256,
            format,
            arch,
            image_base,
            ptr_size,
            sections,
            symbols,
            exports,
            reloc_vas,
            function_ranges,
            function_starts,
            fingerprint,
        })
    }

    pub fn is_function_start(&self, va: u64) -> bool {
        self.function_starts.contains(&va)
    }

    pub fn function_end_va(&self, start_va: u64) -> Option<u64> {
        self.function_ranges.get(&start_va).copied()
    }

    pub fn follow_stubs(&self, mut va: u64) -> u64 {
        if self.arch != BinaryArch::X64 || va == 0 {
            return va;
        }
        for _ in 0..3 {
            let Some(head) = self.read_bytes(va, 9) else {
                break;
            };
            if head[0] == 0x48
                && head[1] == 0x83
                && head[2] == 0xC1
                && head[3] == 0x08
                && head[4] == 0xE9
            {
                let Some(t) = self.read_relptr32(va + 5).map(|x| x.wrapping_add(4)) else {
                    break;
                };
                if !self.is_exec_va(t) || t == va {
                    break;
                }
                va = t;
            } else if head[0] == 0xE9
                && (self.function_starts.is_empty() || !self.is_function_start(va))
            {
                let Some(t) = self.read_relptr32(va + 1).map(|x| x.wrapping_add(4)) else {
                    break;
                };
                if !self.is_exec_va(t) || t == va {
                    break;
                }
                va = t;
            } else {
                break;
            }
        }
        va
    }

    pub fn image_va_bounds(&self) -> (u64, u64) {
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;
        for s in &self.sections {
            if s.virtual_size == 0 {
                continue;
            }
            min_va = min_va.min(s.va);
            max_va = max_va.max(s.va.saturating_add(s.virtual_size));
        }
        if min_va == u64::MAX {
            (0, 0)
        } else {
            (min_va, max_va)
        }
    }

    pub fn section_containing(&self, va: u64) -> Option<&ImageSection> {
        self.sections.iter().find(|s| {
            let end = s.va.saturating_add(s.data.len() as u64);
            va >= s.va && va < end
        })
    }

    pub fn section_mut_containing(&mut self, va: u64) -> Option<&mut ImageSection> {
        self.sections.iter_mut().find(|s| {
            let end = s.va.saturating_add(s.data.len() as u64);
            va >= s.va && va < end
        })
    }

    pub fn read_bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        let sec = self.section_containing(va)?;
        let off = (va - sec.va) as usize;
        let end = off.checked_add(len)?;
        sec.data.get(off..end)
    }

    pub fn write_bytes(&mut self, va: u64, bytes: &[u8]) -> bool {
        let Some(sec) = self.section_mut_containing(va) else {
            return false;
        };
        let off = (va - sec.va) as usize;
        let Some(end) = off.checked_add(bytes.len()) else {
            return false;
        };
        if end > sec.data.len() {
            return false;
        }
        sec.data[off..end].copy_from_slice(bytes);
        true
    }

    pub fn read_u8(&self, va: u64) -> Option<u8> {
        self.read_bytes(va, 1).map(|b| b[0])
    }

    pub fn read_u16(&self, va: u64) -> Option<u16> {
        let b = self.read_bytes(va, 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&self, va: u64) -> Option<u32> {
        let b = self.read_bytes(va, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32(&self, va: u64) -> Option<i32> {
        let b = self.read_bytes(va, 4)?;
        Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&self, va: u64) -> Option<u64> {
        let b = self.read_bytes(va, 8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }

    pub fn read_ptr(&self, va: u64) -> Option<u64> {
        if self.ptr_size == 4 {
            self.read_u32(va).map(|v| v as u64)
        } else {
            self.read_u64(va)
        }
    }

    pub fn read_relptr32(&self, va: u64) -> Option<u64> {
        let delta = self.read_i32(va)? as i64;
        Some((va as i64).wrapping_add(delta) as u64)
    }

    pub fn va_to_rva(&self, va: u64) -> u64 {
        va.wrapping_sub(self.image_base)
    }

    pub fn rva_to_va(&self, rva: u64) -> u64 {
        self.image_base.wrapping_add(rva)
    }

    pub fn file_offset_to_va(&self, file_offset: u64) -> Option<u64> {
        for s in &self.sections {
            let start = s.raw_offset as u64;
            let end = start.saturating_add(s.raw_size as u64);
            if s.raw_size > 0 && file_offset >= start && file_offset < end {
                return Some(s.va.saturating_add(file_offset - start));
            }
        }
        None
    }

    pub fn va_to_file_offset(&self, va: u64) -> Option<u64> {
        for s in &self.sections {
            let end = s.va.saturating_add(s.raw_size as u64);
            if s.raw_size > 0 && va >= s.va && va < end {
                return Some((s.raw_offset as u64).saturating_add(va - s.va));
            }
        }
        None
    }

    pub fn is_exec_va(&self, va: u64) -> bool {
        self.section_containing(va).is_some_and(|s| s.is_exec)
    }

    pub fn is_valid_va(&self, va: u64) -> bool {
        self.section_containing(va).is_some()
    }

    pub fn is_non_exec_data_va(&self, va: u64) -> bool {
        self.section_containing(va)
            .is_some_and(|s| s.is_read && !s.is_exec)
    }

    pub fn read_slice_clamped(&self, start_va: u64, end_va: u64) -> Option<&[u8]> {
        if end_va < start_va {
            return None;
        }
        let len = (end_va - start_va) as usize;
        self.read_bytes(start_va, len)
    }
}

fn parse_pe(pe: &goblin::pe::PE<'_>, bytes: &[u8]) -> ParsedImage {
    let arch = match pe.header.coff_header.machine {
        goblin::pe::header::COFF_MACHINE_X86_64 => BinaryArch::X64,
        goblin::pe::header::COFF_MACHINE_X86 => BinaryArch::X86,
        goblin::pe::header::COFF_MACHINE_ARM64 => BinaryArch::Arm64,
        _ => BinaryArch::Unknown,
    };
    let image_base = pe.image_base;
    let mut sections = Vec::with_capacity(pe.sections.len());
    for s in &pe.sections {
        let name = s.name().unwrap_or("").trim_end_matches('\0').to_string();
        let va = image_base.saturating_add(s.virtual_address as u64);
        let raw_offset = s.pointer_to_raw_data as usize;
        let raw_size = s.size_of_raw_data as usize;
        let vsize = (s.virtual_size as usize)
            .max(raw_size)
            .min(MAX_SECTION_ALLOC);
        let mut data = vec![0u8; vsize];
        if raw_size > 0 && raw_offset < bytes.len() {
            let copy_len = raw_size.min(bytes.len() - raw_offset).min(vsize);
            data[..copy_len].copy_from_slice(&bytes[raw_offset..raw_offset + copy_len]);
        }
        let ch = s.characteristics;
        let is_exec = (ch & 0x2000_0000) != 0;
        let is_read = (ch & 0x4000_0000) != 0 || is_exec;
        let is_write = (ch & 0x8000_0000) != 0;
        sections.push(ImageSection {
            name,
            va,
            virtual_size: vsize as u64,
            raw_offset,
            raw_size,
            is_exec,
            is_read,
            is_write,
            data,
        });
    }

    let mut symbols = HashMap::new();
    let mut exports = Vec::new();
    for exp in &pe.exports {
        if let Some(name) = exp.name {
            let va = image_base.saturating_add(exp.rva as u64);
            exports.push((name.to_string(), va));
            symbols.entry(name.to_string()).or_insert(va);
        }
    }

    let reloc_vas = parse_pe_base_relocs(pe, bytes, image_base);
    let function_ranges = parse_pe_pdata(pe, bytes, image_base);
    ParsedImage {
        format: BinaryFormat::Pe,
        arch,
        image_base,
        sections,
        symbols,
        exports,
        reloc_vas,
        function_ranges,
    }
}

fn parse_pe_pdata(pe: &goblin::pe::PE<'_>, bytes: &[u8], image_base: u64) -> HashMap<u64, u64> {
    let mut out = HashMap::new();
    let Some(opt) = pe.header.optional_header.as_ref() else {
        return out;
    };
    let Some(dir) = opt.data_directories.get_exception_table() else {
        return out;
    };
    if dir.virtual_address == 0 || dir.size < 12 {
        return out;
    }
    let Some(mut cur) = pe_rva_to_file_offset(pe, dir.virtual_address as u64) else {
        return out;
    };
    let Some(end) = cur.checked_add(dir.size as usize) else {
        return out;
    };
    let limit = end.min(bytes.len());
    while cur + 12 <= limit {
        let begin_rva = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap());
        let end_rva = u32::from_le_bytes(bytes[cur + 4..cur + 8].try_into().unwrap());
        if begin_rva > 0 && end_rva > begin_rva {
            out.insert(
                image_base.saturating_add(begin_rva as u64),
                image_base.saturating_add(end_rva as u64),
            );
        }
        cur += 12;
    }
    out
}

fn parse_pe_base_relocs(pe: &goblin::pe::PE<'_>, bytes: &[u8], image_base: u64) -> Vec<u64> {
    let Some(opt) = pe.header.optional_header.as_ref() else {
        return Vec::new();
    };
    let Some(dir) = opt.data_directories.get_base_relocation_table() else {
        return Vec::new();
    };
    if dir.virtual_address == 0 || dir.size == 0 {
        return Vec::new();
    }
    let Some(mut cur_off) = pe_rva_to_file_offset(pe, dir.virtual_address as u64) else {
        return Vec::new();
    };
    let Some(end_off) = cur_off.checked_add(dir.size as usize) else {
        return Vec::new();
    };
    let limit = end_off.min(bytes.len());
    let mut out = Vec::new();
    while cur_off + 8 <= limit {
        let page_rva = u32::from_le_bytes(bytes[cur_off..cur_off + 4].try_into().unwrap());
        let block_size =
            u32::from_le_bytes(bytes[cur_off + 4..cur_off + 8].try_into().unwrap()) as usize;
        if block_size < 8 || cur_off + block_size > limit {
            break;
        }
        let mut p = cur_off + 8;
        while p + 2 <= cur_off + block_size {
            let entry = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
            let typ = entry >> 12;
            let off = (entry & 0x0FFF) as u64;
            if typ == 10 || typ == 3 {
                out.push(
                    image_base
                        .saturating_add(page_rva as u64)
                        .saturating_add(off),
                );
            }
            p += 2;
        }
        cur_off += block_size;
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn pe_rva_to_file_offset(pe: &goblin::pe::PE<'_>, rva: u64) -> Option<usize> {
    for s in &pe.sections {
        let start = s.virtual_address as u64;
        let raw_size = s.size_of_raw_data as u64;
        let span = (s.virtual_size as u64).max(raw_size);
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta < raw_size {
                return Some((s.pointer_to_raw_data as usize).saturating_add(delta as usize));
            }
            return None;
        }
    }
    None
}

fn parse_elf(elf: &goblin::elf::Elf<'_>, bytes: &[u8]) -> ParsedImage {
    let arch = match elf.header.e_machine {
        goblin::elf::header::EM_X86_64 => BinaryArch::X64,
        goblin::elf::header::EM_386 => BinaryArch::X86,
        goblin::elf::header::EM_AARCH64 => BinaryArch::Arm64,
        _ => BinaryArch::Unknown,
    };
    let mut image_base = u64::MAX;
    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        if sh.sh_addr == 0 || sh.sh_size == 0 {
            continue;
        }
        image_base = image_base.min(sh.sh_addr);
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let raw_offset = sh.sh_offset as usize;
        let raw_size = if sh.sh_type == goblin::elf::section_header::SHT_NOBITS {
            0
        } else {
            sh.sh_size as usize
        };
        let vsize = (sh.sh_size as usize).min(MAX_SECTION_ALLOC);
        let mut data = vec![0u8; vsize];
        if raw_size > 0 && raw_offset < bytes.len() {
            let copy_len = raw_size.min(bytes.len() - raw_offset).min(vsize);
            data[..copy_len].copy_from_slice(&bytes[raw_offset..raw_offset + copy_len]);
        }
        let is_exec = (sh.sh_flags & goblin::elf::section_header::SHF_EXECINSTR as u64) != 0;
        let is_write = (sh.sh_flags & goblin::elf::section_header::SHF_WRITE as u64) != 0;
        let is_read = (sh.sh_flags & goblin::elf::section_header::SHF_ALLOC as u64) != 0 || is_exec;
        sections.push(ImageSection {
            name,
            va: sh.sh_addr,
            virtual_size: vsize as u64,
            raw_offset,
            raw_size,
            is_exec,
            is_read,
            is_write,
            data,
        });
    }
    if image_base == u64::MAX {
        image_base = 0;
    }

    let mut symbols = HashMap::new();
    let mut exports = Vec::new();
    for sym in elf.syms.iter() {
        if sym.st_value == 0 {
            continue;
        }
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() {
                symbols.entry(name.to_string()).or_insert(sym.st_value);
            }
        }
    }
    for sym in elf.dynsyms.iter() {
        if sym.st_value == 0 {
            continue;
        }
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                exports.push((name.to_string(), sym.st_value));
                symbols.entry(name.to_string()).or_insert(sym.st_value);
            }
        }
    }

    ParsedImage {
        format: BinaryFormat::Elf,
        arch,
        image_base,
        sections,
        symbols,
        exports,
        reloc_vas: Vec::new(),
        function_ranges: HashMap::new(),
    }
}

fn parse_macho(macho: &goblin::mach::MachO<'_>, bytes: &[u8]) -> ParsedImage {
    let arch = match macho.header.cputype() {
        goblin::mach::cputype::CPU_TYPE_X86_64 => BinaryArch::X64,
        goblin::mach::cputype::CPU_TYPE_X86 => BinaryArch::X86,
        goblin::mach::cputype::CPU_TYPE_ARM64 => BinaryArch::Arm64,
        _ => BinaryArch::Unknown,
    };
    let mut image_base = u64::MAX;
    let mut sections = Vec::new();
    for seg in &macho.segments {
        let max_prot = seg.maxprot;
        let is_exec = (max_prot & 0x04) != 0;
        let is_read = (max_prot & 0x01) != 0 || is_exec;
        let is_write = (max_prot & 0x02) != 0;
        if let Ok(secs) = seg.sections() {
            for (sec, _) in secs {
                if sec.size == 0 || sec.addr == 0 {
                    continue;
                }
                image_base = image_base.min(sec.addr);
                let name = sec.name().unwrap_or("").to_string();
                let raw_offset = sec.offset as usize;
                let vsize = (sec.size as usize).min(MAX_SECTION_ALLOC);
                let raw_size = if raw_offset == 0 { 0 } else { vsize };
                let mut data = vec![0u8; vsize];
                if raw_size > 0 && raw_offset < bytes.len() {
                    let copy_len = raw_size.min(bytes.len() - raw_offset).min(vsize);
                    data[..copy_len].copy_from_slice(&bytes[raw_offset..raw_offset + copy_len]);
                }
                sections.push(ImageSection {
                    name,
                    va: sec.addr,
                    virtual_size: vsize as u64,
                    raw_offset,
                    raw_size,
                    is_exec,
                    is_read,
                    is_write,
                    data,
                });
            }
        }
    }
    if image_base == u64::MAX {
        image_base = 0;
    }

    let mut symbols = HashMap::new();
    let mut exports = Vec::new();
    if let Ok(exps) = macho.exports() {
        for exp in exps {
            let va = image_base.saturating_add(exp.offset);
            let clean = exp.name.trim_start_matches('_').to_string();
            exports.push((exp.name.clone(), va));
            symbols.entry(exp.name).or_insert(va);
            symbols.entry(clean).or_insert(va);
        }
    }

    ParsedImage {
        format: BinaryFormat::MachO,
        arch,
        image_base,
        sections,
        symbols,
        exports,
        reloc_vas: Vec::new(),
        function_ranges: HashMap::new(),
    }
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

fn scan_dotnet_versions(bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for plus in memchr_iter(b'+', bytes) {
        if found.len() >= MAX_VERSION_STRINGS {
            break;
        }
        if plus + 41 <= bytes.len() && bytes[plus + 1..plus + 41].iter().all(|&b| is_lower_hex(b)) {
            let after_ok = plus + 41 == bytes.len() || !bytes[plus + 41].is_ascii_alphanumeric();
            if after_ok {
                if let Some(s) = extract_version_prefix_ascii(bytes, plus) {
                    if !found.contains(&s) {
                        found.push(s);
                    }
                }
            }
        }
        if plus + 82 <= bytes.len() && bytes.get(plus + 1) == Some(&0) {
            let mut ok = true;
            for i in 0..40 {
                let lo = bytes[plus + 2 + i * 2];
                let hi = bytes[plus + 3 + i * 2];
                if hi != 0 || !is_lower_hex(lo) {
                    ok = false;
                    break;
                }
            }
            if ok {
                if let Some(s) = extract_version_prefix_utf16(bytes, plus) {
                    if !found.contains(&s) {
                        found.push(s);
                    }
                }
            }
        }
    }
    found
}

fn extract_version_prefix_ascii(bytes: &[u8], plus: usize) -> Option<String> {
    let mut start = plus;
    let limit = plus.saturating_sub(48);
    while start > limit {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-') {
            start -= 1;
        } else {
            break;
        }
    }
    let ver = std::str::from_utf8(&bytes[start..plus]).ok()?;
    if !looks_like_semver(ver) {
        return None;
    }
    let commit = std::str::from_utf8(&bytes[plus + 1..plus + 41]).ok()?;
    Some(format!("{ver}+{commit}"))
}

fn extract_version_prefix_utf16(bytes: &[u8], plus: usize) -> Option<String> {
    let mut chars = Vec::new();
    let mut pos = plus;
    for _ in 0..48 {
        if pos < 2 {
            break;
        }
        let lo = bytes[pos - 2];
        let hi = bytes[pos - 1];
        if hi != 0 {
            break;
        }
        if lo.is_ascii_alphanumeric() || matches!(lo, b'.' | b'-') {
            chars.push(lo);
            pos -= 2;
        } else {
            break;
        }
    }
    chars.reverse();
    let ver = std::str::from_utf8(&chars).ok()?;
    if !looks_like_semver(ver) {
        return None;
    }
    let mut commit = String::with_capacity(40);
    for i in 0..40 {
        commit.push(bytes[plus + 2 + i * 2] as char);
    }
    Some(format!("{ver}+{commit}"))
}

fn looks_like_semver(ver: &str) -> bool {
    let main = ver.split('-').next().unwrap_or(ver);
    let parts: Vec<&str> = main.split('.').collect();
    if parts.len() < 3 || parts.len() > 4 {
        return false;
    }
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let major: u32 = parts[0].parse().unwrap_or(0);
    (5..=25).contains(&major)
}
