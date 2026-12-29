use crate::simd::{FoldMatcher, SimdBackend, TrigramSignature};
use common::{DebugError, Result};
use memchr::memchr;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

pub const IL2CPP_METADATA_MAGIC: u32 = 0xFAB1_1BAF;
const MAX_METADATA_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TableRange {
    pub offset: u32,
    pub size: u32,
    pub count: Option<u32>,
}

impl TableRange {
    pub fn end(self) -> Option<usize> {
        usize::try_from(self.offset)
            .ok()?
            .checked_add(usize::try_from(self.size).ok()?)
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TableHealth {
    pub valid_tables: usize,
    pub out_of_bounds_tables: Vec<String>,
    pub encrypted_or_binary_literals: usize,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ImageRecord {
    pub name_index: u32,
    pub assembly_index: i32,
    pub type_start: i32,
    pub type_count: u32,
    pub token: u32,
}

#[derive(Clone, Debug)]
pub struct TypeRecord {
    pub name_index: u32,
    pub namespace_index: u32,
    pub byval_type_index: i32,
    pub declaring_type_index: i32,
    pub parent_index: i32,
    pub generic_container_index: i32,
    pub flags: u32,
    pub field_start: i32,
    pub method_start: i32,
    pub property_start: i32,
    pub nested_types_start: i32,
    pub interfaces_start: i32,
    pub method_count: u16,
    pub property_count: u16,
    pub field_count: u16,
    pub nested_type_count: u16,
    pub interfaces_count: u16,
    pub bitfield: u32,
    pub token: u32,
}

impl TypeRecord {
    pub fn is_value_type(&self) -> bool {
        (self.bitfield & 0x1) != 0
    }

    pub fn is_enum(&self) -> bool {
        (self.bitfield & 0x2) != 0
    }

    pub fn is_interface(&self) -> bool {
        (self.flags & 0x0000_0020) != 0
    }

    pub fn is_abstract(&self) -> bool {
        (self.flags & 0x0000_0080) != 0
    }

    pub fn is_sealed(&self) -> bool {
        (self.flags & 0x0000_0100) != 0
    }

    pub fn kind_label(&self) -> &'static str {
        if self.is_enum() {
            "enum"
        } else if self.is_interface() {
            "interface"
        } else if self.is_value_type() {
            "struct"
        } else {
            "class"
        }
    }
}

#[derive(Clone, Debug)]
pub struct MethodRecord {
    pub name_index: u32,
    pub declaring_type: i32,
    pub return_type: i32,
    pub parameter_start: i32,
    pub generic_container_index: i32,
    pub token: u32,
    pub flags: u16,
    pub iflags: u16,
    pub slot: u16,
    pub parameter_count: u16,
}

impl MethodRecord {
    pub fn is_static(&self) -> bool {
        (self.flags & 0x0010) != 0
    }

    pub fn is_virtual(&self) -> bool {
        (self.flags & 0x0040) != 0
    }
}

#[derive(Clone, Debug)]
pub struct FieldRecord {
    pub name_index: u32,
    pub type_index: i32,
    pub token: u32,
}

#[derive(Clone, Debug)]
pub struct ParamRecord {
    pub name_index: u32,
    pub token: u32,
    pub type_index: i32,
}

#[derive(Clone, Debug)]
pub struct PropRecord {
    pub name_index: u32,
    pub get: i32,
    pub set: i32,
    pub attrs: u32,
    pub token: u32,
}

#[derive(Clone, Debug)]
pub struct StringLiteralRecord {
    pub length: u32,
    pub data_index: u32,
}

#[derive(Clone, Debug)]
pub struct HeaderTables {
    pub string_literal: TableRange,
    pub string_literal_data: TableRange,
    pub string: TableRange,
    pub events: TableRange,
    pub properties: TableRange,
    pub methods: TableRange,
    pub param_default_values: TableRange,
    pub field_default_values: TableRange,
    pub field_param_default_data: TableRange,
    pub field_marshaled_sizes: TableRange,
    pub parameters: TableRange,
    pub fields: TableRange,
    pub generic_parameters: TableRange,
    pub generic_constraints: TableRange,
    pub generic_containers: TableRange,
    pub nested_types: TableRange,
    pub interfaces: TableRange,
    pub vtable_methods: TableRange,
    pub interface_offsets: TableRange,
    pub type_definitions: TableRange,
    pub images: TableRange,
    pub assemblies: TableRange,
    pub layout_name: &'static str,
    pub is_v39_triples: bool,
}

pub struct ParsedMetadata {
    pub path: PathBuf,
    pub sha256: String,
    pub data: Vec<u8>,
    pub version: u32,
    pub provenance: &'static str,
    pub tables: HeaderTables,
    pub table_health: TableHealth,
    pub images: Vec<ImageRecord>,
    pub type_defs: Vec<TypeRecord>,
    pub methods: Vec<MethodRecord>,
    pub fields: Vec<FieldRecord>,
    pub params: Vec<ParamRecord>,
    pub props: Vec<PropRecord>,
    pub nested_types: Vec<i32>,
    pub interfaces: Vec<i32>,
    pub string_literals: Vec<StringLiteralRecord>,
    pub byval_to_type_def: HashMap<i32, usize>,
    pub image_for_type: Vec<Option<usize>>,
    pub assembly_signatures: Vec<TrigramSignature>,
    pub str_pool_signature: TrigramSignature,
    pub type_stride: usize,
    pub method_stride: usize,
    pub image_stride: usize,
    pub prop_stride: usize,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    read_u32_le(buf, off).map(|v| v as i32)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i16_le(buf: &[u8], off: usize) -> Option<i16> {
    read_u16_le(buf, off).map(|v| v as i16)
}

fn read_range(buf: &[u8], off: usize) -> Option<TableRange> {
    Some(TableRange {
        offset: read_u32_le(buf, off)?,
        size: read_u32_le(buf, off + 4)?,
        count: None,
    })
}

fn read_triple(buf: &[u8], index: usize) -> Option<TableRange> {
    let off = 8usize.checked_add(index.checked_mul(12)?)?;
    Some(TableRange {
        offset: read_u32_le(buf, off)?,
        size: read_u32_le(buf, off + 4)?,
        count: Some(read_u32_le(buf, off + 8)?),
    })
}

fn slice_table(data: &[u8], r: TableRange) -> Option<&[u8]> {
    let start = usize::try_from(r.offset).ok()?;
    let end = r.end()?;
    data.get(start..end)
}

fn looks_like_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn name_from_pool(pool: &[u8], idx: u32) -> Option<&str> {
    let start = usize::try_from(idx).ok()?;
    let tail = pool.get(start..)?;
    let end = memchr(0, tail).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok()
}

fn build_v39_triple_tables(data: &[u8]) -> Option<HeaderTables> {
    if data.len() < 380 {
        return None;
    }
    Some(HeaderTables {
        string_literal: read_triple(data, 0)?,
        string_literal_data: read_triple(data, 1)?,
        string: read_triple(data, 2)?,
        events: read_triple(data, 3)?,
        properties: read_triple(data, 4)?,
        methods: read_triple(data, 5)?,
        param_default_values: read_triple(data, 6)?,
        field_default_values: read_triple(data, 7)?,
        field_param_default_data: read_triple(data, 8)?,
        field_marshaled_sizes: read_triple(data, 9)?,
        parameters: read_triple(data, 10)?,
        fields: read_triple(data, 11)?,
        generic_parameters: read_triple(data, 12)?,
        generic_constraints: read_triple(data, 13)?,
        generic_containers: read_triple(data, 14)?,
        nested_types: read_triple(data, 15)?,
        interfaces: read_triple(data, 16)?,
        vtable_methods: read_triple(data, 17)?,
        interface_offsets: read_triple(data, 18)?,
        type_definitions: read_triple(data, 19)?,
        images: read_triple(data, 20)?,
        assemblies: read_triple(data, 21)?,
        layout_name: "v39_triples",
        is_v39_triples: true,
    })
}

fn build_header_tables(data: &[u8], pre_v29_rgctx: bool) -> Option<HeaderTables> {
    if data.len() < 200 {
        return None;
    }
    let images_off = if pre_v29_rgctx { 184 } else { 168 };
    let assemblies_off = if pre_v29_rgctx { 192 } else { 176 };
    Some(HeaderTables {
        string_literal: read_range(data, 8)?,
        string_literal_data: read_range(data, 16)?,
        string: read_range(data, 24)?,
        events: read_range(data, 32)?,
        properties: read_range(data, 40)?,
        methods: read_range(data, 48)?,
        param_default_values: read_range(data, 56)?,
        field_default_values: read_range(data, 64)?,
        field_param_default_data: read_range(data, 72)?,
        field_marshaled_sizes: read_range(data, 80)?,
        parameters: read_range(data, 88)?,
        fields: read_range(data, 96)?,
        generic_parameters: read_range(data, 104)?,
        generic_constraints: read_range(data, 112)?,
        generic_containers: read_range(data, 120)?,
        nested_types: read_range(data, 128)?,
        interfaces: read_range(data, 136)?,
        vtable_methods: read_range(data, 144)?,
        interface_offsets: read_range(data, 152)?,
        type_definitions: read_range(data, 160)?,
        images: read_range(data, images_off)?,
        assemblies: read_range(data, assemblies_off)?,
        layout_name: if pre_v29_rgctx {
            "v21_to_v27_rgctx"
        } else {
            "v29_to_v35"
        },
        is_v39_triples: false,
    })
}

fn check_table_health(data: &[u8], tables: &HeaderTables) -> TableHealth {
    let entries = [
        ("string_literal", tables.string_literal),
        ("string_literal_data", tables.string_literal_data),
        ("string", tables.string),
        ("events", tables.events),
        ("properties", tables.properties),
        ("methods", tables.methods),
        ("param_default_values", tables.param_default_values),
        ("field_default_values", tables.field_default_values),
        ("field_param_default_data", tables.field_param_default_data),
        ("field_marshaled_sizes", tables.field_marshaled_sizes),
        ("parameters", tables.parameters),
        ("fields", tables.fields),
        ("generic_parameters", tables.generic_parameters),
        ("generic_constraints", tables.generic_constraints),
        ("generic_containers", tables.generic_containers),
        ("nested_types", tables.nested_types),
        ("interfaces", tables.interfaces),
        ("vtable_methods", tables.vtable_methods),
        ("interface_offsets", tables.interface_offsets),
        ("type_definitions", tables.type_definitions),
        ("images", tables.images),
        ("assemblies", tables.assemblies),
    ];
    let mut valid_tables = 0usize;
    let mut out_of_bounds_tables = Vec::new();
    let mut warnings = Vec::new();
    for (name, r) in entries {
        match r.end() {
            Some(end) if end <= data.len() => valid_tables += 1,
            _ => {
                out_of_bounds_tables.push(name.to_string());
                warnings.push(format!(
                    "table '{name}' (offset=0x{:x}, size={}) exceeds file length {}",
                    r.offset,
                    r.size,
                    data.len()
                ));
            }
        }
    }
    TableHealth {
        valid_tables,
        out_of_bounds_tables,
        encrypted_or_binary_literals: 0,
        warnings,
    }
}

fn score_images(table: &[u8], pool: &[u8], stride: usize) -> Option<(usize, usize)> {
    if table.is_empty() {
        return Some((0, 0));
    }
    if stride < 16 || !table.len().is_multiple_of(stride) {
        return None;
    }
    let count = table.len() / stride;
    let sample = count.min(32);
    let mut ok = 0usize;
    for i in 0..sample {
        let base = i * stride;
        let name_idx = read_u32_le(table, base)?;
        if let Some(s) = name_from_pool(pool, name_idx) {
            if looks_like_ident(s) {
                ok += 1;
            }
        }
    }
    Some((ok, sample))
}

fn exact_stride(table: &[u8], range: TableRange) -> Option<usize> {
    let c = range.count? as usize;
    if c == 0 || table.is_empty() || !table.len().is_multiple_of(c) {
        return None;
    }
    Some(table.len() / c)
}

fn pick_image_stride(table: &[u8], pool: &[u8], version: u32, range: TableRange) -> usize {
    if let Some(s) = exact_stride(table, range) {
        return s;
    }
    let preferred: &[usize] = if version >= 24 {
        &[40, 36, 32, 28, 44]
    } else {
        &[28, 32, 40, 36]
    };
    let mut best = (0usize, preferred[0]);
    for &stride in preferred {
        if let Some((ok, sample)) = score_images(table, pool, stride) {
            if sample > 0 && ok == sample {
                return stride;
            }
            if ok > best.0 {
                best = (ok, stride);
            }
        }
    }
    best.1
}

fn pick_method_stride(
    table: &[u8],
    pool: &[u8],
    version: u32,
    range: TableRange,
    type_count: usize,
) -> usize {
    if let Some(s) = exact_stride(table, range) {
        return s;
    }
    let preferred: &[usize] = if version >= 24 {
        &[32, 40, 44, 28, 36]
    } else {
        &[44, 40, 32, 36]
    };
    let mut best = (0usize, preferred[0]);
    for &stride in preferred {
        if table.is_empty() {
            return preferred[0];
        }
        if !table.len().is_multiple_of(stride) {
            continue;
        }
        let count = table.len() / stride;
        let sample = count.min(64);
        let mut ok = 0usize;
        for i in 0..sample {
            let base = i * stride;
            let name_ok = read_u32_le(table, base)
                .and_then(|idx| name_from_pool(pool, idx))
                .is_some_and(looks_like_ident);
            let decl_ok = read_i32_le(table, base + 4)
                .is_some_and(|d| d >= 0 && (type_count == 0 || (d as usize) < type_count));
            if name_ok && decl_ok {
                ok += 1;
            }
        }
        if sample > 0 && ok == sample {
            return stride;
        }
        if ok > best.0 {
            best = (ok, stride);
        }
    }
    best.1
}

fn pick_type_stride(
    table: &[u8],
    pool: &[u8],
    version: u32,
    range: TableRange,
    fields_len: usize,
    methods_len: usize,
) -> usize {
    if let Some(s) = exact_stride(table, range) {
        return s;
    }
    let preferred: &[usize] = if version >= 27 {
        &[88, 82, 92, 104, 108, 84, 80, 96]
    } else if version >= 24 {
        &[92, 88, 104, 108, 96]
    } else {
        &[108, 104, 92, 88]
    };
    let mut best = (0usize, preferred[0]);
    for &stride in preferred {
        if table.is_empty() {
            return preferred[0];
        }
        if !table.len().is_multiple_of(stride) {
            continue;
        }
        let count = table.len() / stride;
        let sample = count.min(64);
        let mut ok = 0usize;
        for i in 0..sample {
            let base = i * stride;
            let name_ok = read_u32_le(table, base)
                .and_then(|idx| name_from_pool(pool, idx))
                .is_some_and(looks_like_ident);
            let ns_ok = read_u32_le(table, base + 4)
                .and_then(|idx| name_from_pool(pool, idx))
                .is_some_and(|s| s.is_empty() || looks_like_ident(s));
            let fs_off = if stride >= 104 {
                40
            } else if stride == 82 {
                26
            } else {
                32
            };
            let (f_ok, m_ok) = if stride >= 82 {
                let fs = read_i32_le(table, base + fs_off).unwrap_or(-1);
                let ms = read_i32_le(table, base + fs_off + 4).unwrap_or(-1);
                let fc = read_u16_le(table, base + stride - 20).unwrap_or(0) as usize;
                let mc = read_u16_le(table, base + stride - 24).unwrap_or(0) as usize;
                let f_valid = fs < 0 || (fs as usize).saturating_add(fc) <= fields_len.max(fc);
                let m_valid = ms < 0 || (ms as usize).saturating_add(mc) <= methods_len.max(mc);
                (f_valid, m_valid)
            } else {
                (true, true)
            };
            if name_ok && ns_ok && f_ok && m_ok {
                ok += 1;
            }
        }
        if sample > 0 && ok == sample {
            return stride;
        }
        if ok > best.0 {
            best = (ok, stride);
        }
    }
    best.1
}

fn parse_images(table: &[u8], stride: usize, v39_packed_td: bool) -> Vec<ImageRecord> {
    if stride < 16 || table.is_empty() {
        return Vec::new();
    }
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * stride;
        let name_index = read_u32_le(table, base).unwrap_or(0);
        let assembly_index = read_i32_le(table, base + 4).unwrap_or(-1);
        let (type_start, type_count, token) = if stride == 36 && v39_packed_td {
            let ts = read_u16_le(table, base + 8).unwrap_or(0) as i32;
            let tc = read_u16_le(table, base + 10).unwrap_or(0) as u32;
            (ts, tc, 0u32)
        } else {
            let ts = read_i32_le(table, base + 8).unwrap_or(0);
            let tc = read_u32_le(table, base + 12).unwrap_or(0);
            let tok = if stride >= 24 {
                read_u32_le(table, base + 20).unwrap_or(0)
            } else {
                0
            };
            (ts, tc, tok)
        };
        out.push(ImageRecord {
            name_index,
            assembly_index,
            type_start,
            type_count,
            token,
        });
    }
    out
}

fn parse_fields(table: &[u8]) -> Vec<FieldRecord> {
    let stride = 12usize;
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * stride;
        out.push(FieldRecord {
            name_index: read_u32_le(table, base).unwrap_or(0),
            type_index: read_i32_le(table, base + 4).unwrap_or(-1),
            token: read_u32_le(table, base + 8).unwrap_or(0),
        });
    }
    out
}

fn parse_params(table: &[u8]) -> Vec<ParamRecord> {
    let stride = 12usize;
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * stride;
        out.push(ParamRecord {
            name_index: read_u32_le(table, base).unwrap_or(0),
            token: read_u32_le(table, base + 4).unwrap_or(0),
            type_index: read_i32_le(table, base + 8).unwrap_or(-1),
        });
    }
    out
}

fn parse_props(table: &[u8], version: u32, range: TableRange) -> (Vec<PropRecord>, usize) {
    let stride = exact_stride(table, range).unwrap_or({
        if version >= 24 && table.len().is_multiple_of(20) {
            20usize
        } else if table.len().is_multiple_of(24) {
            24usize
        } else {
            20usize
        }
    });
    if stride < 16 {
        return (Vec::new(), stride);
    }
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * stride;
        let token_off = if stride >= 24 { 20 } else { 16 };
        out.push(PropRecord {
            name_index: read_u32_le(table, base).unwrap_or(0),
            get: read_i32_le(table, base + 4).unwrap_or(-1),
            set: read_i32_le(table, base + 8).unwrap_or(-1),
            attrs: read_u32_le(table, base + 12).unwrap_or(0),
            token: read_u32_le(table, base + token_off).unwrap_or(0),
        });
    }
    (out, stride)
}

fn parse_methods(table: &[u8], stride: usize, v39_packed_td: bool) -> Vec<MethodRecord> {
    if stride < 28 || table.is_empty() {
        return Vec::new();
    }
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * stride;
        let name_index = read_u32_le(table, base).unwrap_or(0);
        let (declaring_type, return_type, parameter_start, generic_container_index) =
            if v39_packed_td && stride == 32 {
                let decl_raw = read_u16_le(table, base + 4).unwrap_or(u16::MAX);
                let decl = if decl_raw == u16::MAX {
                    -1
                } else {
                    decl_raw as i32
                };
                let ret = read_i32_le(table, base + 6).unwrap_or(-1);
                let pstart = read_i32_le(table, base + 14).unwrap_or(-1);
                let gc = read_i16_le(table, base + 18).unwrap_or(-1) as i32;
                (decl, ret, pstart, gc)
            } else {
                (
                    read_i32_le(table, base + 4).unwrap_or(-1),
                    read_i32_le(table, base + 8).unwrap_or(-1),
                    read_i32_le(table, base + 12).unwrap_or(-1),
                    read_i32_le(table, base + 16).unwrap_or(-1),
                )
            };
        let tail = base + stride - 12;
        let token = read_u32_le(table, tail).unwrap_or(0);
        let flags = read_u16_le(table, tail + 4).unwrap_or(0);
        let iflags = read_u16_le(table, tail + 6).unwrap_or(0);
        let slot = read_u16_le(table, tail + 8).unwrap_or(0);
        let parameter_count = read_u16_le(table, tail + 10).unwrap_or(0);
        out.push(MethodRecord {
            name_index,
            declaring_type,
            return_type,
            parameter_start,
            generic_container_index,
            token,
            flags,
            iflags,
            slot,
            parameter_count,
        });
    }
    out
}

fn parse_types(table: &[u8], stride: usize, is_v39_triples: bool) -> Vec<TypeRecord> {
    if stride < 64 || table.is_empty() {
        return Vec::new();
    }
    let count = table.len() / stride;
    let mut out = Vec::with_capacity(count);
    let old_layout = stride >= 104;
    let v39_compact_82 = is_v39_triples && stride == 82;
    for i in 0..count {
        let base = i * stride;
        let tail = base + stride;
        let name_index = read_u32_le(table, base).unwrap_or(0);
        let namespace_index = read_u32_le(table, base + 4).unwrap_or(0);
        if v39_compact_82 {
            out.push(TypeRecord {
                name_index,
                namespace_index,
                byval_type_index: read_i32_le(table, base + 8).unwrap_or(-1),
                declaring_type_index: read_i32_le(table, base + 12).unwrap_or(-1),
                parent_index: read_i32_le(table, base + 16).unwrap_or(-1),
                generic_container_index: read_i16_le(table, base + 20).unwrap_or(-1) as i32,
                flags: read_u32_le(table, base + 22).unwrap_or(0),
                field_start: read_i32_le(table, base + 26).unwrap_or(-1),
                method_start: read_i32_le(table, base + 30).unwrap_or(-1),
                property_start: read_i32_le(table, base + 38).unwrap_or(-1),
                nested_types_start: read_i32_le(table, base + 42).unwrap_or(-1),
                interfaces_start: read_i32_le(table, base + 46).unwrap_or(-1),
                method_count: read_u16_le(table, tail - 24).unwrap_or(0),
                property_count: read_u16_le(table, tail - 22).unwrap_or(0),
                field_count: read_u16_le(table, tail - 20).unwrap_or(0),
                nested_type_count: read_u16_le(table, tail - 16).unwrap_or(0),
                interfaces_count: read_u16_le(table, tail - 12).unwrap_or(0),
                bitfield: read_u32_le(table, tail - 8).unwrap_or(0),
                token: read_u32_le(table, tail - 4).unwrap_or(0),
            });
            continue;
        }
        let (
            byval_off,
            decl_off,
            parent_off,
            gc_off,
            flags_off,
            field_off,
            method_off,
            prop_off,
            nested_off,
            iface_off,
        ) = if old_layout {
            (12, 16, 20, 28, 36, 40, 44, 52, 56, 60)
        } else {
            (8, 12, 16, 24, 28, 32, 36, 44, 48, 52)
        };
        let (
            field_start,
            method_start,
            prop_start,
            nested_start,
            iface_start,
            method_count,
            prop_count,
            field_count,
            nested_count,
            iface_count,
            bitfield,
            token,
        ) = if stride == 88 || stride == 92 {
            (
                read_i32_le(table, base + 32).unwrap_or(-1),
                read_i32_le(table, base + 36).unwrap_or(-1),
                read_i32_le(table, base + 44).unwrap_or(-1),
                read_i32_le(table, base + 48).unwrap_or(-1),
                read_i32_le(table, base + 52).unwrap_or(-1),
                read_u16_le(table, tail - 24).unwrap_or(0),
                read_u16_le(table, tail - 22).unwrap_or(0),
                read_u16_le(table, tail - 20).unwrap_or(0),
                read_u16_le(table, tail - 16).unwrap_or(0),
                read_u16_le(table, tail - 14).unwrap_or(0),
                read_u32_le(table, tail - 8).unwrap_or(0),
                read_u32_le(table, tail - 4).unwrap_or(0),
            )
        } else {
            (
                read_i32_le(table, base + field_off).unwrap_or(-1),
                read_i32_le(table, base + method_off).unwrap_or(-1),
                read_i32_le(table, base + prop_off).unwrap_or(-1),
                read_i32_le(table, base + nested_off).unwrap_or(-1),
                read_i32_le(table, base + iface_off).unwrap_or(-1),
                read_u16_le(table, tail - 24).unwrap_or(0),
                read_u16_le(table, tail - 22).unwrap_or(0),
                read_u16_le(table, tail - 20).unwrap_or(0),
                read_u16_le(table, tail - 16).unwrap_or(0),
                read_u16_le(table, tail - 14).unwrap_or(0),
                read_u32_le(table, tail - 8).unwrap_or(0),
                read_u32_le(table, tail - 4).unwrap_or(0),
            )
        };
        out.push(TypeRecord {
            name_index,
            namespace_index,
            byval_type_index: read_i32_le(table, base + byval_off).unwrap_or(-1),
            declaring_type_index: read_i32_le(table, base + decl_off).unwrap_or(-1),
            parent_index: read_i32_le(table, base + parent_off).unwrap_or(-1),
            generic_container_index: read_i32_le(table, base + gc_off).unwrap_or(-1),
            flags: read_u32_le(table, base + flags_off).unwrap_or(0),
            field_start,
            method_start,
            property_start: prop_start,
            nested_types_start: nested_start,
            interfaces_start: iface_start,
            method_count,
            property_count: prop_count,
            field_count,
            nested_type_count: nested_count,
            interfaces_count: iface_count,
            bitfield,
            token,
        });
    }
    out
}

fn parse_i32_list(table: &[u8]) -> Vec<i32> {
    let count = table.len() / 4;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(read_i32_le(table, i * 4).unwrap_or(-1));
    }
    out
}

fn parse_string_literals(
    table: &[u8],
    data_slice: &[u8],
    is_v39_triples: bool,
    range: TableRange,
) -> (Vec<StringLiteralRecord>, usize) {
    if is_v39_triples && exact_stride(table, range) == Some(4) {
        let count = table.len() / 4;
        if count <= 1 {
            return (Vec::new(), 0);
        }
        let mut out = Vec::with_capacity(count - 1);
        let mut invalid_utf8 = 0usize;
        for i in 0..count - 1 {
            let o0 = read_u32_le(table, i * 4).unwrap_or(0);
            let o1 = read_u32_le(table, (i + 1) * 4).unwrap_or(o0);
            let len = o1.saturating_sub(o0);
            if let Some(end) = (o0 as usize).checked_add(len as usize) {
                if let Some(slice) = data_slice.get(o0 as usize..end) {
                    if std::str::from_utf8(slice).is_err() {
                        invalid_utf8 += 1;
                    }
                }
            }
            out.push(StringLiteralRecord {
                length: len,
                data_index: o0,
            });
        }
        return (out, invalid_utf8);
    }

    let count = table.len() / 8;
    let mut out = Vec::with_capacity(count);
    if count == 0 {
        return (out, 0);
    }
    let mut invalid_utf8 = 0usize;
    for i in 0..count {
        let length = read_u32_le(table, i * 8).unwrap_or(0);
        let data_index = read_u32_le(table, i * 8 + 4).unwrap_or(0);
        if let Some(end) = (data_index as usize).checked_add(length as usize) {
            if let Some(slice) = data_slice.get(data_index as usize..end) {
                if std::str::from_utf8(slice).is_err() {
                    invalid_utf8 += 1;
                }
            }
        }
        out.push(StringLiteralRecord { length, data_index });
    }
    (out, invalid_utf8)
}

impl ParsedMetadata {
    pub fn load(path: &Path, backend: SimdBackend) -> Result<Self> {
        let meta = fs::metadata(path).map_err(|e| DebugError::InvalidParameter {
            message: format!("metadata_path not accessible '{}': {e}", path.display()),
        })?;
        if !meta.is_file() {
            return Err(DebugError::InvalidParameter {
                message: format!("metadata_path is not a file: '{}'", path.display()),
            });
        }
        if meta.len() > MAX_METADATA_BYTES {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "metadata file exceeds {} MiB limit ({} bytes)",
                    MAX_METADATA_BYTES / (1024 * 1024),
                    meta.len()
                ),
            });
        }
        let data = fs::read(path)?;
        Self::from_bytes(path.to_path_buf(), data, backend)
    }

    pub fn from_bytes(path: PathBuf, data: Vec<u8>, backend: SimdBackend) -> Result<Self> {
        if data.len() < 200 {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "global-metadata.dat is truncated ({} bytes; expected >= 200)",
                    data.len()
                ),
            });
        }
        let magic = read_u32_le(&data, 0).unwrap_or(0);
        if magic != IL2CPP_METADATA_MAGIC {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "Invalid global-metadata.dat magic 0x{magic:08x} (expected 0x{IL2CPP_METADATA_MAGIC:08x})"
                ),
            });
        }
        let version = read_u32_le(&data, 4).unwrap_or(0);
        if !(16..=45).contains(&version) {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "Unsupported IL2CPP metadata version {version} (expected 16..=45)"
                ),
            });
        }

        let sha256 = common::to_hex(&Sha256::digest(&data));
        let first_off = read_u32_le(&data, 8).unwrap_or(0);
        let (tables, mut table_health, provenance) = if version >= 38 && first_off == 380 {
            let t = build_v39_triple_tables(&data).ok_or_else(|| DebugError::InvalidParameter {
                message: "v39 global-metadata.dat truncated before end of 380-byte header"
                    .to_string(),
            })?;
            let h = check_table_health(&data, &t);
            (t, h, "metadata_v39_triples")
        } else {
            let default_pre_v29 = version < 29;
            let primary_tables = build_header_tables(&data, default_pre_v29).unwrap();
            let alt_tables = build_header_tables(&data, !default_pre_v29).unwrap();
            let primary_health = check_table_health(&data, &primary_tables);
            let alt_health = check_table_health(&data, &alt_tables);

            let str_pool_primary = slice_table(&data, primary_tables.string).unwrap_or(&[]);
            let img_tbl_primary = slice_table(&data, primary_tables.images).unwrap_or(&[]);
            let img_tbl_alt = slice_table(&data, alt_tables.images).unwrap_or(&[]);

            let primary_img_stride = pick_image_stride(
                img_tbl_primary,
                str_pool_primary,
                version,
                primary_tables.images,
            );
            let alt_img_stride =
                pick_image_stride(img_tbl_alt, str_pool_primary, version, alt_tables.images);
            let primary_score = score_images(img_tbl_primary, str_pool_primary, primary_img_stride)
                .unwrap_or((0, 0));
            let alt_score =
                score_images(img_tbl_alt, str_pool_primary, alt_img_stride).unwrap_or((0, 0));

            let use_alt = (alt_health.out_of_bounds_tables.len()
                < primary_health.out_of_bounds_tables.len()
                && alt_score.0 >= primary_score.0)
                || (primary_score.1 > 0 && primary_score.0 == 0 && alt_score.0 > 0);

            if use_alt {
                (alt_tables, alt_health, "metadata_inferred")
            } else {
                (primary_tables, primary_health, "metadata")
            }
        };

        let string_pool = slice_table(&data, tables.string).unwrap_or(&[]);
        let img_slice = slice_table(&data, tables.images).unwrap_or(&[]);
        let fields_slice = slice_table(&data, tables.fields).unwrap_or(&[]);
        let params_slice = slice_table(&data, tables.parameters).unwrap_or(&[]);
        let props_slice = slice_table(&data, tables.properties).unwrap_or(&[]);
        let methods_slice = slice_table(&data, tables.methods).unwrap_or(&[]);
        let types_slice = slice_table(&data, tables.type_definitions).unwrap_or(&[]);
        let nested_slice = slice_table(&data, tables.nested_types).unwrap_or(&[]);
        let ifaces_slice = slice_table(&data, tables.interfaces).unwrap_or(&[]);
        let strlit_slice = slice_table(&data, tables.string_literal).unwrap_or(&[]);
        let strlit_data_slice = slice_table(&data, tables.string_literal_data).unwrap_or(&[]);

        let v39_packed_td = tables.is_v39_triples
            && tables
                .type_definitions
                .count
                .is_some_and(|c| c < u16::MAX as u32);
        let image_stride = pick_image_stride(img_slice, string_pool, version, tables.images);
        let images = parse_images(img_slice, image_stride, v39_packed_td);
        let fields = parse_fields(fields_slice);
        let params = parse_params(params_slice);
        let (props, prop_stride) = parse_props(props_slice, version, tables.properties);
        let type_stride = pick_type_stride(
            types_slice,
            string_pool,
            version,
            tables.type_definitions,
            fields.len(),
            methods_slice.len() / 32,
        );
        let type_defs = parse_types(types_slice, type_stride, tables.is_v39_triples);
        let method_stride = pick_method_stride(
            methods_slice,
            string_pool,
            version,
            tables.methods,
            type_defs.len(),
        );
        let methods = parse_methods(methods_slice, method_stride, v39_packed_td);
        let nested_types = parse_i32_list(nested_slice);
        let interfaces = parse_i32_list(ifaces_slice);
        let (string_literals, invalid_utf8) = parse_string_literals(
            strlit_slice,
            strlit_data_slice,
            tables.is_v39_triples,
            tables.string_literal,
        );
        table_health.encrypted_or_binary_literals = invalid_utf8;
        if invalid_utf8 > 0 {
            table_health.warnings.push(format!(
                "{invalid_utf8} of {} string literals contain non-UTF-8 bytes (possibly encrypted at rest)",
                string_literals.len()
            ));
        }

        let mut byval_to_type_def = HashMap::with_capacity(type_defs.len());
        let mut image_for_type = vec![None; type_defs.len()];
        for (ti, td) in type_defs.iter().enumerate() {
            if td.byval_type_index >= 0 {
                byval_to_type_def.insert(td.byval_type_index, ti);
            }
        }
        for (img_idx, img) in images.iter().enumerate() {
            if img.type_start >= 0 {
                let start = img.type_start as usize;
                let end = start
                    .saturating_add(img.type_count as usize)
                    .min(type_defs.len());
                for slot in &mut image_for_type[start.min(type_defs.len())..end] {
                    *slot = Some(img_idx);
                }
            }
        }

        let mut method_names = vec![Vec::new(); images.len()];
        for method in &methods {
            if let Some(&Some(image)) = image_for_type.get(method.declaring_type as usize) {
                method_names[image].push(method.name_index);
            }
        }

        let mut assembly_signatures = Vec::with_capacity(images.len());
        let mut blob = Vec::new();
        for (img, names) in images.iter().zip(method_names) {
            blob.clear();
            let available = type_defs.len().saturating_sub(img.type_start as usize);
            blob.reserve(available.min(img.type_count as usize).saturating_mul(48));
            if let Some(s) = name_from_pool(string_pool, img.name_index) {
                blob.extend_from_slice(s.as_bytes());
                blob.push(0);
            }
            if img.type_start >= 0 {
                let start = img.type_start as usize;
                let end = start
                    .saturating_add(img.type_count as usize)
                    .min(type_defs.len());
                for td in &type_defs[start.min(type_defs.len())..end] {
                    if let Some(ns) = name_from_pool(string_pool, td.namespace_index) {
                        if !ns.is_empty() {
                            blob.extend_from_slice(ns.as_bytes());
                            blob.push(b'.');
                        }
                    }
                    if let Some(nm) = name_from_pool(string_pool, td.name_index) {
                        blob.extend_from_slice(nm.as_bytes());
                        blob.push(0);
                    }
                }
            }
            for index in names {
                if let Some(name) = name_from_pool(string_pool, index) {
                    blob.extend_from_slice(name.as_bytes());
                    blob.push(0);
                }
            }
            blob.make_ascii_lowercase();
            assembly_signatures.push(TrigramSignature::build(backend, &blob));
        }
        blob.clear();
        blob.extend_from_slice(string_pool);
        blob.make_ascii_lowercase();
        let str_pool_signature = TrigramSignature::build(backend, &blob);

        Ok(Self {
            path,
            sha256,
            data,
            version,
            provenance,
            tables,
            table_health,
            images,
            type_defs,
            methods,
            fields,
            params,
            props,
            nested_types,
            interfaces,
            string_literals,
            byval_to_type_def,
            image_for_type,
            assembly_signatures,
            str_pool_signature,
            type_stride,
            method_stride,
            image_stride,
            prop_stride,
        })
    }

    pub fn string_pool(&self) -> &[u8] {
        slice_table(&self.data, self.tables.string).unwrap_or(&[])
    }

    pub fn string_literal_data(&self) -> &[u8] {
        slice_table(&self.data, self.tables.string_literal_data).unwrap_or(&[])
    }

    pub fn name_at(&self, index: u32) -> &str {
        name_from_pool(self.string_pool(), index).unwrap_or("")
    }

    pub fn string_literal_at(&self, index: usize) -> Option<&str> {
        std::str::from_utf8(self.string_literal_bytes(index)?).ok()
    }

    pub(crate) fn string_literal_bytes(&self, index: usize) -> Option<&[u8]> {
        let rec = self.string_literals.get(index)?;
        let pool = self.string_literal_data();
        let start = rec.data_index as usize;
        let end = start.checked_add(rec.length as usize)?;
        pool.get(start..end)
    }

    pub fn image_name(&self, idx: usize) -> &str {
        self.images
            .get(idx)
            .map(|img| self.name_at(img.name_index))
            .unwrap_or("")
    }

    pub fn type_full_name(&self, idx: usize) -> String {
        self.type_full_name_inner(idx, 0)
    }

    fn type_full_name_inner(&self, idx: usize, depth: usize) -> String {
        let Some(td) = self.type_defs.get(idx) else {
            return String::new();
        };
        let name = self.name_at(td.name_index);
        if depth < 16 && td.declaring_type_index >= 0 {
            let parent_td_idx = self
                .byval_to_type_def
                .get(&td.declaring_type_index)
                .copied()
                .filter(|&p| p != idx);
            if let Some(pidx) = parent_td_idx {
                let parent = self.type_full_name_inner(pidx, depth + 1);
                if !parent.is_empty() {
                    return format!("{parent}+{name}");
                }
            }
        }
        let ns = self.name_at(td.namespace_index);
        if ns.is_empty() {
            name.to_string()
        } else {
            format!("{ns}.{name}")
        }
    }

    pub fn find_string_offsets(
        &self,
        backend: SimdBackend,
        query: &str,
    ) -> Option<BTreeMap<u32, ()>> {
        if query.is_empty() {
            return None;
        }
        if query.is_ascii() && query.len() >= 2 {
            let matcher = FoldMatcher::new(query.as_bytes())?;
            if !self.str_pool_signature.admits_query(query) {
                return Some(BTreeMap::new());
            }
            let pool = self.string_pool();
            let mut hits = BTreeMap::new();
            matcher.visit_nul_pool(backend, pool, |start, _end| {
                if let Ok(off) = u32::try_from(start) {
                    hits.insert(off, ());
                }
                true
            });
            return Some(hits);
        }
        None
    }

    pub fn summary_json(&self) -> Value {
        json!({
            "path": self.path.display().to_string(),
            "size_bytes": self.data.len(),
            "sha256": self.sha256,
            "magic": format!("0x{IL2CPP_METADATA_MAGIC:08x}"),
            "version": self.version,
            "layout": self.tables.layout_name,
            "provenance": self.provenance,
            "strides": {
                "image": self.image_stride,
                "type_definition": self.type_stride,
                "method_definition": self.method_stride,
                "property_definition": self.prop_stride,
                "field_definition": 12,
                "parameter_definition": 12,
            },
            "table_health": self.table_health,
        })
    }
}
