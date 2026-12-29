use crate::binary::VirtualImage;
use crate::rtr::{
    find_section, RtrSection, BLOB_ARRAY_MAP, BLOB_BYREF_TYPE_MAP, BLOB_COMMON_FIXUPS_TABLE,
    BLOB_EMBEDDED_METADATA, BLOB_EXACT_METHOD_INSTANTIATIONS_HASHTABLE, BLOB_FIELD_ACCESS_MAP,
    BLOB_GENERICS_HASHTABLE, BLOB_GENERIC_METHODS_HASHTABLE, BLOB_INVOKE_MAP,
    BLOB_NATIVE_REFERENCES, BLOB_NATIVE_STATICS, BLOB_POINTER_TYPE_MAP,
    BLOB_STATICS_INFO_HASHTABLE, BLOB_TYPE_MAP,
};
use serde::Serialize;
use std::collections::HashMap;

pub const NATIVE_FORMAT_METADATA_MAGIC: u32 = 3_735_937_021;

pub const HANDLE_NULL: u8 = 0;
pub const HANDLE_ARRAY_SIGNATURE: u8 = 1;
pub const HANDLE_BY_REFERENCE_SIGNATURE: u8 = 2;
pub const HANDLE_CONSTANT_STRING_ARRAY: u8 = 25;
pub const HANDLE_CONSTANT_STRING_VALUE: u8 = 26;
pub const HANDLE_FIELD: u8 = 35;
pub const HANDLE_FIELD_SIGNATURE: u8 = 36;
pub const HANDLE_FUNCTION_POINTER_SIGNATURE: u8 = 37;
pub const HANDLE_GENERIC_PARAMETER: u8 = 38;
pub const HANDLE_METHOD: u8 = 40;
pub const HANDLE_METHOD_SIGNATURE: u8 = 43;
pub const HANDLE_METHOD_TYPE_VARIABLE_SIGNATURE: u8 = 44;
pub const HANDLE_MODIFIED_TYPE: u8 = 45;
pub const HANDLE_NAMESPACE_DEFINITION: u8 = 47;
pub const HANDLE_NAMESPACE_REFERENCE: u8 = 48;
pub const HANDLE_PARAMETER: u8 = 49;
pub const HANDLE_POINTER_SIGNATURE: u8 = 50;
pub const HANDLE_PROPERTY: u8 = 51;
pub const HANDLE_SZARRAY_SIGNATURE: u8 = 55;
pub const HANDLE_SCOPE_DEFINITION: u8 = 56;
pub const HANDLE_SCOPE_REFERENCE: u8 = 57;
pub const HANDLE_TYPE_DEFINITION: u8 = 58;
pub const HANDLE_TYPE_INSTANTIATION_SIGNATURE: u8 = 60;
pub const HANDLE_TYPE_REFERENCE: u8 = 61;
pub const HANDLE_TYPE_SPECIFICATION: u8 = 62;
pub const HANDLE_TYPE_VARIABLE_SIGNATURE: u8 = 63;

pub const CALLCONV_HAS_THIS: u32 = 0x20;

const MAX_DEPTH: usize = 32;
const MAX_COLLECTION_COUNT: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldStorage {
    Instance,
    Static,
    GcStatic,
    ThreadStatic,
}

impl FieldStorage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Static => "static",
            Self::GcStatic => "gc_static",
            Self::ThreadStatic => "thread_static",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ReflectionField {
    pub name: String,
    pub field_type: String,
    pub flags: u32,
    pub storage: FieldStorage,
    pub offset: u32,
    pub static_base_va: u64,
    pub token: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReflectionMethod {
    pub name: String,
    pub flags: u32,
    pub impl_flags: u32,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub is_instance: bool,
    pub generic_param_count: u32,
    pub token: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReflectionTypeInfo {
    pub mt_va: u64,
    pub assembly: String,
    pub full_name: String,
    pub namespace: String,
    pub name: String,
    pub token: u32,
    pub typedef_offset: usize,
    pub flags: u32,
    pub fields: Vec<ReflectionField>,
    pub methods: Vec<ReflectionMethod>,
    pub properties: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct InvokeMapEntry {
    pub owner_mt_va: u64,
    pub method_offset: usize,
    pub name: String,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub is_instance: bool,
    pub generic_param_count: u32,
    pub is_shared_generic: bool,
    pub entry_va: u64,
    pub body_va: u64,
}

#[derive(Clone, Debug)]
pub struct FieldAccessMapEntry {
    pub owner_mt_va: u64,
    pub field_offset: usize,
    pub name: String,
    pub field_type: String,
    pub flags: u32,
    pub storage: FieldStorage,
    pub offset: u32,
    pub static_base_va: u64,
}

#[derive(Clone, Debug)]
pub struct ParsedScopeDef {
    pub offset: usize,
    pub flags: u32,
    pub name: String,
    pub major: u16,
    pub minor: u16,
    pub build: u16,
    pub revision: u16,
    pub culture: String,
    pub public_key: Vec<u8>,
    pub module_name: String,
    pub mvid: [u8; 16],
    pub typedef_offsets: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct ParsedMethodSignature {
    pub calling_convention: u32,
    pub generic_param_count: u32,
    pub return_type: NativeHandle,
    pub parameters: Vec<NativeHandle>,
    pub return_type_name: String,
    pub parameter_names: Vec<String>,
    pub is_instance: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedParameter {
    pub flags: u32,
    pub sequence: u16,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ParsedGenericParameter {
    pub number: u16,
    pub flags: u32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ParsedMethodDef {
    pub offset: usize,
    pub flags: u32,
    pub impl_flags: u32,
    pub name: String,
    pub sig_offset: usize,
    pub params: Vec<ParsedParameter>,
    pub generic_params: Vec<ParsedGenericParameter>,
}

#[derive(Clone, Debug)]
pub struct ParsedFieldDef {
    pub offset: usize,
    pub flags: u32,
    pub name: String,
    pub sig_offset: usize,
    pub type_handle: NativeHandle,
    pub type_name: String,
    pub raw_offset: u32,
}

#[derive(Clone, Debug)]
pub struct ParsedTypeDef {
    pub offset: usize,
    pub assembly: String,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
    pub flags: u32,
    pub base_type: NativeHandle,
    pub enclosing_offset: usize,
    pub nested_offsets: Vec<usize>,
    pub interface_handles: Vec<NativeHandle>,
    pub generic_params: Vec<ParsedGenericParameter>,
    pub method_offsets: Vec<usize>,
    pub field_offsets: Vec<usize>,
    pub prop_offsets: Vec<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StaticBlockInfo {
    pub mt_va: u64,
    pub non_gc_va: Option<u64>,
    pub gc_va: Option<u64>,
    pub thread_va: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NativeHandle {
    pub handle_type: u8,
    pub offset: usize,
}

impl NativeHandle {
    pub fn from_token(token: u32) -> Self {
        Self {
            handle_type: (token >> 25) as u8,
            offset: (token & 0x01FF_FFFF) as usize,
        }
    }

    pub fn is_nil(self) -> bool {
        self.offset == 0 || self.handle_type == HANDLE_NULL
    }
}

pub struct NativeReader<'a> {
    data: &'a [u8],
}

impl<'a> NativeReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn slice(&self, start: usize, end: usize) -> Option<&'a [u8]> {
        self.data.get(start..end)
    }

    pub fn read_u8(&self, offset: usize) -> Option<u8> {
        self.data.get(offset).copied()
    }

    pub fn read_u16(&self, offset: usize) -> Option<u16> {
        let s = self.data.get(offset..offset + 2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    pub fn read_u32(&self, offset: usize) -> Option<u32> {
        let s = self.data.get(offset..offset + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn decode_unsigned(&self, mut offset: usize) -> Option<(u32, usize)> {
        let val = *self.data.get(offset)? as u32;
        if (val & 1) == 0 {
            Some((val >> 1, offset + 1))
        } else if (val & 2) == 0 {
            let b1 = *self.data.get(offset + 1)? as u32;
            Some(((val >> 2) | (b1 << 6), offset + 2))
        } else if (val & 4) == 0 {
            let b1 = *self.data.get(offset + 1)? as u32;
            let b2 = *self.data.get(offset + 2)? as u32;
            Some(((val >> 3) | (b1 << 5) | (b2 << 13), offset + 3))
        } else if (val & 8) == 0 {
            let b1 = *self.data.get(offset + 1)? as u32;
            let b2 = *self.data.get(offset + 2)? as u32;
            let b3 = *self.data.get(offset + 3)? as u32;
            Some(((val >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20), offset + 4))
        } else if (val & 0x10) == 0 {
            offset += 1;
            let v = self.read_u32(offset)?;
            Some((v, offset + 4))
        } else {
            None
        }
    }

    pub fn decode_signed(&self, mut offset: usize) -> Option<(i32, usize)> {
        let val = *self.data.get(offset)?;
        if (val & 1) == 0 {
            Some((((val as i8) >> 1) as i32, offset + 1))
        } else if (val & 2) == 0 {
            let b1 = *self.data.get(offset + 1)? as i32;
            Some((((val as i32) >> 2) | (b1 << 6), offset + 2))
        } else if (val & 4) == 0 {
            let b1 = *self.data.get(offset + 1)? as i32;
            let b2 = *self.data.get(offset + 2)? as i32;
            Some((((val as i32) >> 3) | (b1 << 5) | (b2 << 13), offset + 3))
        } else if (val & 8) == 0 {
            let b1 = *self.data.get(offset + 1)? as i32;
            let b2 = *self.data.get(offset + 2)? as i32;
            let b3 = *self.data.get(offset + 3)? as i32;
            Some((
                ((val as i32) >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20),
                offset + 4,
            ))
        } else if (val & 0x10) == 0 {
            offset += 1;
            let v = self.read_u32(offset)? as i32;
            Some((v, offset + 4))
        } else {
            None
        }
    }

    pub fn skip_integer(&self, offset: usize) -> Option<usize> {
        let val = *self.data.get(offset)?;
        let step = if (val & 1) == 0 {
            1
        } else if (val & 2) == 0 {
            2
        } else if (val & 4) == 0 {
            3
        } else if (val & 8) == 0 {
            4
        } else if (val & 0x10) == 0 {
            5
        } else if (val & 0x20) == 0 {
            9
        } else {
            return None;
        };
        let next = offset.checked_add(step)?;
        if next <= self.data.len() {
            Some(next)
        } else {
            None
        }
    }

    pub fn read_string(&self, offset: usize) -> Option<(String, usize)> {
        let (len, start) = self.decode_unsigned(offset)?;
        if len == 0 {
            return Some((String::new(), start));
        }
        let end = start.checked_add(len as usize)?;
        let bytes = self.data.get(start..end)?;
        Some((String::from_utf8_lossy(bytes).into_owned(), end))
    }

    pub fn read_byte_collection(&self, offset: usize) -> Option<(Vec<u8>, usize)> {
        let (count, start) = self.decode_unsigned(offset)?;
        let end = start.checked_add(count as usize)?;
        let bytes = self.data.get(start..end)?;
        Some((bytes.to_vec(), end))
    }

    pub fn read_handle(&self, offset: usize) -> Option<(NativeHandle, usize)> {
        let (raw, next) = self.decode_unsigned(offset)?;
        Some((
            NativeHandle {
                handle_type: (raw & 0x7F) as u8,
                offset: (raw >> 7) as usize,
            },
            next,
        ))
    }

    pub fn read_handle_collection(&self, offset: usize) -> Option<(Vec<NativeHandle>, usize)> {
        let (count, mut cur) = self.decode_unsigned(offset)?;
        let n = (count as usize).min(MAX_COLLECTION_COUNT);
        let mut out = Vec::with_capacity(n.min(256));
        for _ in 0..count {
            let (h, next) = self.read_handle(cur)?;
            if out.len() < MAX_COLLECTION_COUNT {
                out.push(h);
            }
            cur = next;
        }
        Some((out, cur))
    }

    pub fn read_offset_collection(&self, offset: usize) -> Option<(Vec<usize>, usize)> {
        let (count, mut cur) = self.decode_unsigned(offset)?;
        let n = (count as usize).min(MAX_COLLECTION_COUNT);
        let mut out = Vec::with_capacity(n.min(256));
        for _ in 0..count {
            let (val, next) = self.decode_unsigned(cur)?;
            if out.len() < MAX_COLLECTION_COUNT {
                out.push(val as usize);
            }
            cur = next;
        }
        Some((out, cur))
    }

    pub fn skip_collection(&self, offset: usize) -> Option<usize> {
        let (count, mut cur) = self.decode_unsigned(offset)?;
        for _ in 0..count {
            cur = self.skip_integer(cur)?;
        }
        Some(cur)
    }

    pub fn enumerate_hashtable_entries(&self) -> Option<Vec<usize>> {
        let header = self.read_u8(0)?;
        let base_offset = 1usize;
        let shift = (header >> 2) as u32;
        if shift > 24 {
            return None;
        }
        let bucket_count = 1usize << shift;
        let entry_index_size = header & 3;
        if entry_index_size > 2 {
            return None;
        }

        let mut entries = Vec::new();
        for bucket in 0..bucket_count {
            let (start, end) = match entry_index_size {
                0 => {
                    let bo = base_offset.checked_add(bucket)?;
                    (self.read_u8(bo)? as usize, self.read_u8(bo + 1)? as usize)
                }
                1 => {
                    let bo = base_offset.checked_add(bucket.checked_mul(2)?)?;
                    (self.read_u16(bo)? as usize, self.read_u16(bo + 2)? as usize)
                }
                _ => {
                    let bo = base_offset.checked_add(bucket.checked_mul(4)?)?;
                    (self.read_u32(bo)? as usize, self.read_u32(bo + 4)? as usize)
                }
            };
            let mut cur = base_offset.checked_add(start)?;
            let end_off = base_offset.checked_add(end)?;
            if cur > end_off || end_off > self.data.len() {
                return None;
            }
            while cur < end_off {
                cur += 1;
                let (delta, next) = self.decode_signed(cur)?;
                let target = (cur as i64).wrapping_add(delta as i64);
                if target >= 0 && (target as usize) < self.data.len() {
                    entries.push(target as usize);
                }
                cur = next;
            }
        }
        Some(entries)
    }
}

pub struct NativeArray<'a> {
    reader: NativeReader<'a>,
    base_offset: usize,
    n_elements: u32,
    entry_index_size: u8,
}

impl<'a> NativeArray<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let reader = NativeReader::new(data);
        let (val, base_offset) = reader.decode_unsigned(0)?;
        let entry_index_size = (val & 3) as u8;
        if entry_index_size > 2 {
            return None;
        }
        Some(Self {
            reader,
            base_offset,
            n_elements: val >> 2,
            entry_index_size,
        })
    }

    pub fn count(&self) -> u32 {
        self.n_elements
    }

    pub fn try_get_at(&self, index: u32) -> Option<usize> {
        if index >= self.n_elements {
            return None;
        }
        let block = (index / 16) as usize;
        let mut offset = match self.entry_index_size {
            0 => self.reader.read_u8(self.base_offset.checked_add(block)?)? as usize,
            1 => self
                .reader
                .read_u16(self.base_offset.checked_add(block.checked_mul(2)?)?)?
                as usize,
            _ => self
                .reader
                .read_u32(self.base_offset.checked_add(block.checked_mul(4)?)?)?
                as usize,
        };
        offset = self.base_offset.checked_add(offset)?;

        let mut bit = 8u32;
        while bit > 0 {
            let (val, offset2) = self.reader.decode_unsigned(offset)?;
            if (index & bit) != 0 {
                if (val & 2) != 0 {
                    offset = offset.checked_add((val >> 2) as usize)?;
                    bit >>= 1;
                    continue;
                }
            } else if (val & 1) != 0 {
                offset = offset2;
                bit >>= 1;
                continue;
            }
            if (val & 3) == 0 && (val >> 2) == (index & 15) {
                return Some(offset2);
            }
            return None;
        }
        Some(offset)
    }

    pub fn reader(&self) -> &NativeReader<'a> {
        &self.reader
    }
}

pub fn generic_name(definition: &str, args: &[String]) -> String {
    if args.is_empty() {
        return definition.to_string();
    }
    let mut parts: Vec<String> = definition.split('+').map(|s| s.to_string()).collect();
    let mut used = 0usize;
    for part in &mut parts {
        if let Some(tick) = part.find('`') {
            if let Ok(arity) = part[tick + 1..].parse::<usize>() {
                if arity > 0 && used + arity <= args.len() {
                    let joined = args[used..used + arity].join(",");
                    *part = format!("{}<{joined}>", &part[..tick]);
                    used += arity;
                }
            }
        }
    }
    let joined_parts = parts.join("+");
    if used == args.len() {
        joined_parts
    } else {
        format!("{joined_parts}<{}>", args[used..].join(","))
    }
}

pub struct MetadataBlob<'a> {
    reader: NativeReader<'a>,
}

impl<'a> MetadataBlob<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let reader = NativeReader::new(data);
        if reader.read_u32(0)? != NATIVE_FORMAT_METADATA_MAGIC {
            return None;
        }
        Some(Self { reader })
    }

    pub fn reader(&self) -> &NativeReader<'a> {
        &self.reader
    }

    pub fn read_constant_string(&self, offset: usize) -> Option<String> {
        if offset == 0 {
            return Some(String::new());
        }
        self.reader.read_string(offset).map(|(s, _)| s)
    }

    pub fn read_constant_string_array(&self, offset: usize) -> Vec<String> {
        if offset == 0 {
            return Vec::new();
        }
        let Ok(Some((handles, _))) = Ok::<_, ()>(self.reader.read_handle_collection(offset)) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if h.offset != 0 {
                if let Some(s) = self.read_constant_string(h.offset) {
                    out.push(s);
                }
            }
        }
        out
    }

    pub fn read_scopes(&self) -> Vec<ParsedScopeDef> {
        let Some((scope_offs, _)) = self.reader.read_offset_collection(4) else {
            return Vec::new();
        };
        let mut scopes = Vec::with_capacity(scope_offs.len());
        for off in scope_offs {
            if let Some(sc) = self.read_scope_def(off) {
                scopes.push(sc);
            }
        }
        scopes
    }

    fn read_scope_def(&self, offset: usize) -> Option<ParsedScopeDef> {
        let (flags, cur) = self.reader.decode_unsigned(offset)?;
        let (name_off, cur) = self.reader.decode_unsigned(cur)?;
        let (_hash_alg, cur) = self.reader.decode_unsigned(cur)?;
        let (major, cur) = self.reader.decode_unsigned(cur)?;
        let (minor, cur) = self.reader.decode_unsigned(cur)?;
        let (build, cur) = self.reader.decode_unsigned(cur)?;
        let (revision, cur) = self.reader.decode_unsigned(cur)?;
        let (public_key, cur) = self.reader.read_byte_collection(cur)?;
        let (culture_off, cur) = self.reader.decode_unsigned(cur)?;
        let (root_ns_off, cur) = self.reader.decode_unsigned(cur)?;
        let (_entry_point, cur) = self.reader.read_handle(cur)?;
        let (_global_mod_type, cur) = self.reader.decode_unsigned(cur)?;
        let cur = self.reader.skip_collection(cur)?;
        let (module_name_off, cur) = self.reader.decode_unsigned(cur)?;
        let (mvid_bytes, _) = self.reader.read_byte_collection(cur)?;

        let name = self.read_constant_string(name_off as usize)?;
        let culture = self
            .read_constant_string(culture_off as usize)
            .unwrap_or_default();
        let module_name = self
            .read_constant_string(module_name_off as usize)
            .unwrap_or_else(|| format!("{name}.dll"));
        let mut mvid = [0u8; 16];
        if mvid_bytes.len() == 16 {
            mvid.copy_from_slice(&mvid_bytes);
        }

        let mut typedef_offsets = Vec::new();
        if root_ns_off != 0 {
            self.collect_namespace_typedefs(root_ns_off as usize, &mut typedef_offsets, 0);
        }

        Some(ParsedScopeDef {
            offset,
            flags,
            name,
            major: major as u16,
            minor: minor as u16,
            build: build as u16,
            revision: revision as u16,
            culture,
            public_key,
            module_name,
            mvid,
            typedef_offsets,
        })
    }

    fn collect_namespace_typedefs(&self, ns_off: usize, out: &mut Vec<usize>, depth: usize) {
        if ns_off == 0 || depth >= MAX_DEPTH {
            return;
        }
        let Some((_parent, cur)) = self.reader.read_handle(ns_off) else {
            return;
        };
        let Some((_name_off, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((td_offs, cur)) = self.reader.read_offset_collection(cur) else {
            return;
        };
        let Some(cur) = self.reader.skip_collection(cur) else {
            return;
        };
        let Some((child_ns_offs, _)) = self.reader.read_offset_collection(cur) else {
            return;
        };
        for td in td_offs {
            self.collect_type_and_nested(td, out, depth + 1);
        }
        for child_ns in child_ns_offs {
            self.collect_namespace_typedefs(child_ns, out, depth + 1);
        }
    }

    fn collect_type_and_nested(&self, td_off: usize, out: &mut Vec<usize>, depth: usize) {
        if td_off == 0 || depth >= MAX_DEPTH {
            return;
        }
        out.push(td_off);
        let Some((_flags, cur)) = self.reader.decode_unsigned(td_off) else {
            return;
        };
        let Some((_base, cur)) = self.reader.read_handle(cur) else {
            return;
        };
        let Some((_ns_off, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((_name_off, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((_size, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((_packing, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((_enclosing, cur)) = self.reader.decode_unsigned(cur) else {
            return;
        };
        let Some((nested_offs, _)) = self.reader.read_offset_collection(cur) else {
            return;
        };
        for n in nested_offs {
            self.collect_type_and_nested(n, out, depth + 1);
        }
    }

    pub fn build_scope_map(&self) -> (HashMap<usize, String>, Vec<String>) {
        let mut scope_by_td = HashMap::new();
        let mut all_names = Vec::new();
        for sc in self.read_scopes() {
            for td_off in sc.typedef_offsets {
                scope_by_td.insert(td_off, sc.name.clone());
                if let Some(full) = self.resolve_type_name(
                    NativeHandle {
                        handle_type: HANDLE_TYPE_DEFINITION,
                        offset: td_off,
                    },
                    0,
                ) {
                    if !full.is_empty() {
                        all_names.push(full);
                    }
                }
            }
        }
        (scope_by_td, all_names)
    }

    pub fn resolve_namespace_def(&self, offset: usize) -> String {
        let mut parts = Vec::new();
        let mut cur = offset;
        for _ in 0..MAX_DEPTH {
            if cur == 0 {
                break;
            }
            let Some((parent, next)) = self.reader.read_handle(cur) else {
                break;
            };
            let Some((name_off, _)) = self.reader.decode_unsigned(next) else {
                break;
            };
            if let Some(name) = self.read_constant_string(name_off as usize) {
                if !name.is_empty() {
                    parts.push(name);
                }
            }
            if parent.handle_type == HANDLE_NAMESPACE_DEFINITION && !parent.is_nil() {
                cur = parent.offset;
            } else {
                break;
            }
        }
        parts.reverse();
        parts.join(".")
    }

    pub fn resolve_namespace_ref(&self, offset: usize) -> String {
        let mut parts = Vec::new();
        let mut cur = offset;
        for _ in 0..MAX_DEPTH {
            if cur == 0 {
                break;
            }
            let Some((parent, next)) = self.reader.read_handle(cur) else {
                break;
            };
            let Some((name_off, _)) = self.reader.decode_unsigned(next) else {
                break;
            };
            if let Some(name) = self.read_constant_string(name_off as usize) {
                if !name.is_empty() {
                    parts.push(name);
                }
            }
            if parent.handle_type == HANDLE_NAMESPACE_REFERENCE && !parent.is_nil() {
                cur = parent.offset;
            } else {
                break;
            }
        }
        parts.reverse();
        parts.join(".")
    }

    pub fn resolve_type_name(&self, handle: NativeHandle, depth: usize) -> Option<String> {
        if handle.is_nil() || depth >= MAX_DEPTH {
            return None;
        }
        match handle.handle_type {
            HANDLE_TYPE_DEFINITION => {
                let td = self.read_type_def_header(handle.offset)?;
                if td.enclosing_offset != 0 {
                    if let Some(outer) = self.resolve_type_name(
                        NativeHandle {
                            handle_type: HANDLE_TYPE_DEFINITION,
                            offset: td.enclosing_offset,
                        },
                        depth + 1,
                    ) {
                        return Some(format!("{outer}+{}", td.name));
                    }
                }
                if td.namespace.is_empty() {
                    Some(td.name)
                } else {
                    Some(format!("{}.{}", td.namespace, td.name))
                }
            }
            HANDLE_TYPE_REFERENCE => {
                let (parent, next) = self.reader.read_handle(handle.offset)?;
                let (name_off, _) = self.reader.decode_unsigned(next)?;
                let name = self.read_constant_string(name_off as usize)?;
                match parent.handle_type {
                    HANDLE_TYPE_REFERENCE => {
                        if let Some(outer) = self.resolve_type_name(parent, depth + 1) {
                            Some(format!("{outer}+{name}"))
                        } else {
                            Some(name)
                        }
                    }
                    HANDLE_NAMESPACE_REFERENCE => {
                        let ns = self.resolve_namespace_ref(parent.offset);
                        if ns.is_empty() {
                            Some(name)
                        } else {
                            Some(format!("{ns}.{name}"))
                        }
                    }
                    HANDLE_NAMESPACE_DEFINITION => {
                        let ns = self.resolve_namespace_def(parent.offset);
                        if ns.is_empty() {
                            Some(name)
                        } else {
                            Some(format!("{ns}.{name}"))
                        }
                    }
                    _ => Some(name),
                }
            }
            HANDLE_TYPE_SPECIFICATION => {
                let (sig_handle, _) = self.reader.read_handle(handle.offset)?;
                self.resolve_type_name(sig_handle, depth + 1)
            }
            HANDLE_SZARRAY_SIGNATURE => {
                let (elem, _) = self.reader.read_handle(handle.offset)?;
                let elem_name = self
                    .resolve_type_name(elem, depth + 1)
                    .unwrap_or_else(|| "?".to_string());
                Some(format!("{elem_name}[]"))
            }
            HANDLE_ARRAY_SIGNATURE => {
                let (elem, next) = self.reader.read_handle(handle.offset)?;
                let (rank, _) = self.reader.decode_unsigned(next)?;
                let elem_name = self
                    .resolve_type_name(elem, depth + 1)
                    .unwrap_or_else(|| "?".to_string());
                let commas = ",".repeat(rank.saturating_sub(1) as usize);
                Some(format!("{elem_name}[{commas}]"))
            }
            HANDLE_POINTER_SIGNATURE => {
                let (elem, _) = self.reader.read_handle(handle.offset)?;
                let elem_name = self
                    .resolve_type_name(elem, depth + 1)
                    .unwrap_or_else(|| "void".to_string());
                Some(format!("{elem_name}*"))
            }
            HANDLE_BY_REFERENCE_SIGNATURE => {
                let (elem, _) = self.reader.read_handle(handle.offset)?;
                let elem_name = self
                    .resolve_type_name(elem, depth + 1)
                    .unwrap_or_else(|| "?".to_string());
                Some(format!("{elem_name}&"))
            }
            HANDLE_TYPE_VARIABLE_SIGNATURE => {
                let (num, _) = self.reader.decode_unsigned(handle.offset)?;
                Some(format!("!{num}"))
            }
            HANDLE_METHOD_TYPE_VARIABLE_SIGNATURE => {
                let (num, _) = self.reader.decode_unsigned(handle.offset)?;
                Some(format!("!!{num}"))
            }
            HANDLE_MODIFIED_TYPE => {
                let (_is_opt, next) = self.reader.decode_unsigned(handle.offset)?;
                let (_modifier, next) = self.reader.read_handle(next)?;
                let (inner, _) = self.reader.read_handle(next)?;
                self.resolve_type_name(inner, depth + 1)
            }
            HANDLE_FUNCTION_POINTER_SIGNATURE => Some("fnptr".to_string()),
            HANDLE_TYPE_INSTANTIATION_SIGNATURE => {
                let (gen_type, next) = self.reader.read_handle(handle.offset)?;
                let base_name = self
                    .resolve_type_name(gen_type, depth + 1)
                    .unwrap_or_else(|| "?".to_string());
                let mut args = Vec::new();
                if let Some((count, mut cur)) = self.reader.decode_unsigned(next) {
                    let n = (count as usize).min(32);
                    for _ in 0..n {
                        let Some((arg_h, next_cur)) = self.reader.read_handle(cur) else {
                            break;
                        };
                        args.push(
                            self.resolve_type_name(arg_h, depth + 1)
                                .unwrap_or_else(|| "?".to_string()),
                        );
                        cur = next_cur;
                    }
                }
                Some(generic_name(&base_name, &args))
            }
            _ => None,
        }
    }

    pub fn read_type_ref_parts(&self, offset: usize) -> Option<(NativeHandle, String)> {
        let (parent, next) = self.reader.read_handle(offset)?;
        let (name_off, _) = self.reader.decode_unsigned(next)?;
        let name = self.read_constant_string(name_off as usize)?;
        Some((parent, name))
    }

    pub fn read_namespace_ref_parts(&self, offset: usize) -> Option<(NativeHandle, String)> {
        let (parent, next) = self.reader.read_handle(offset)?;
        let (name_off, _) = self.reader.decode_unsigned(next)?;
        let name = self.read_constant_string(name_off as usize)?;
        Some((parent, name))
    }

    pub fn read_type_def_header(&self, offset: usize) -> Option<TypeDefParsed> {
        let (flags, cur) = self.reader.decode_unsigned(offset)?;
        let (base_type, cur) = self.reader.read_handle(cur)?;
        let (ns_off, cur) = self.reader.decode_unsigned(cur)?;
        let (name_off, cur) = self.reader.decode_unsigned(cur)?;
        let (_size, cur) = self.reader.decode_unsigned(cur)?;
        let (_packing, cur) = self.reader.decode_unsigned(cur)?;
        let (enclosing_off, cur) = self.reader.decode_unsigned(cur)?;
        let (nested_offs, cur) = self.reader.read_offset_collection(cur)?;
        let (method_offs, cur) = self.reader.read_offset_collection(cur)?;
        let (field_offs, cur) = self.reader.read_offset_collection(cur)?;
        let (prop_offs, cur) = self.reader.read_offset_collection(cur)?;
        let cur = self.reader.skip_collection(cur)?;
        let (gp_offs, cur) = self.reader.read_offset_collection(cur)?;
        let (iface_handles, _) = self.reader.read_handle_collection(cur)?;

        let name = self.read_constant_string(name_off as usize)?;
        let namespace = if ns_off != 0 {
            self.resolve_namespace_def(ns_off as usize)
        } else {
            String::new()
        };
        Some(TypeDefParsed {
            flags,
            base_type,
            namespace,
            name,
            enclosing_offset: enclosing_off as usize,
            nested_offs,
            method_offs,
            field_offs,
            prop_offs,
            gp_offs,
            iface_handles,
        })
    }

    pub fn read_parsed_typedef(&self, offset: usize, assembly: &str) -> Option<ParsedTypeDef> {
        let td = self.read_type_def_header(offset)?;
        let full_name = self
            .resolve_type_name(
                NativeHandle {
                    handle_type: HANDLE_TYPE_DEFINITION,
                    offset,
                },
                0,
            )
            .unwrap_or_else(|| {
                if td.namespace.is_empty() {
                    td.name.clone()
                } else {
                    format!("{}.{}", td.namespace, td.name)
                }
            });
        let mut generic_params = Vec::with_capacity(td.gp_offs.len());
        for gp_off in td.gp_offs {
            if let Some(gp) = self.read_generic_parameter(gp_off) {
                generic_params.push(gp);
            }
        }
        Some(ParsedTypeDef {
            offset,
            assembly: assembly.to_string(),
            namespace: td.namespace,
            name: td.name,
            full_name,
            flags: td.flags,
            base_type: td.base_type,
            enclosing_offset: td.enclosing_offset,
            nested_offsets: td.nested_offs,
            interface_handles: td.iface_handles,
            generic_params,
            method_offsets: td.method_offs,
            field_offsets: td.field_offs,
            prop_offsets: td.prop_offs,
        })
    }

    pub fn read_generic_parameter(&self, offset: usize) -> Option<ParsedGenericParameter> {
        if offset == 0 {
            return None;
        }
        let (number, cur) = self.reader.decode_unsigned(offset)?;
        let (flags, cur) = self.reader.decode_unsigned(cur)?;
        let (_kind, cur) = self.reader.decode_unsigned(cur)?;
        let (name_off, _) = self.reader.decode_unsigned(cur)?;
        let name = self
            .read_constant_string(name_off as usize)
            .unwrap_or_default();
        Some(ParsedGenericParameter {
            number: number as u16,
            flags,
            name,
        })
    }

    pub fn read_parameter(&self, offset: usize) -> Option<ParsedParameter> {
        if offset == 0 {
            return None;
        }
        let (flags, cur) = self.reader.decode_unsigned(offset)?;
        let (sequence, cur) = self.reader.decode_unsigned(cur)?;
        let (name_off, _) = self.reader.decode_unsigned(cur)?;
        let name = self
            .read_constant_string(name_off as usize)
            .unwrap_or_default();
        Some(ParsedParameter {
            flags,
            sequence: sequence as u16,
            name,
        })
    }

    pub fn read_method_signature(&self, offset: usize) -> Option<ParsedMethodSignature> {
        if offset == 0 {
            return None;
        }
        let (cc, cur) = self.reader.decode_unsigned(offset)?;
        let (gp_count, cur) = self.reader.decode_unsigned(cur)?;
        let (ret_h, cur) = self.reader.read_handle(cur)?;
        let (params, _) = self.reader.read_handle_collection(cur)?;
        let return_type_name = self
            .resolve_type_name(ret_h, 0)
            .unwrap_or_else(|| "System.Void".to_string());
        let parameter_names: Vec<String> = params
            .iter()
            .map(|&p| {
                self.resolve_type_name(p, 0)
                    .unwrap_or_else(|| "System.Object".to_string())
            })
            .collect();
        Some(ParsedMethodSignature {
            calling_convention: cc,
            generic_param_count: gp_count,
            return_type: ret_h,
            parameters: params,
            return_type_name,
            parameter_names,
            is_instance: (cc & CALLCONV_HAS_THIS) != 0,
        })
    }

    pub fn read_parsed_method(&self, offset: usize) -> Option<ParsedMethodDef> {
        if offset == 0 {
            return None;
        }
        let (flags, cur) = self.reader.decode_unsigned(offset)?;
        let (impl_flags, cur) = self.reader.decode_unsigned(cur)?;
        let (name_off, cur) = self.reader.decode_unsigned(cur)?;
        let (sig_off, cur) = self.reader.decode_unsigned(cur)?;
        let (param_offs, cur) = self.reader.read_offset_collection(cur)?;
        let (gp_offs, _) = self.reader.read_offset_collection(cur)?;
        let name = self.read_constant_string(name_off as usize)?;
        let mut params = Vec::with_capacity(param_offs.len());
        for p_off in param_offs {
            if let Some(p) = self.read_parameter(p_off) {
                params.push(p);
            }
        }
        let mut generic_params = Vec::with_capacity(gp_offs.len());
        for gp_off in gp_offs {
            if let Some(gp) = self.read_generic_parameter(gp_off) {
                generic_params.push(gp);
            }
        }
        Some(ParsedMethodDef {
            offset,
            flags,
            impl_flags,
            name,
            sig_offset: sig_off as usize,
            params,
            generic_params,
        })
    }

    pub fn read_parsed_field(&self, offset: usize) -> Option<ParsedFieldDef> {
        if offset == 0 {
            return None;
        }
        let (flags, cur) = self.reader.decode_unsigned(offset)?;
        let (name_off, cur) = self.reader.decode_unsigned(cur)?;
        let (sig_off, cur) = self.reader.decode_unsigned(cur)?;
        let (_default_val, cur) = self.reader.read_handle(cur)?;
        let (raw_offset, _) = self.reader.decode_unsigned(cur)?;
        let name = self.read_constant_string(name_off as usize)?;
        let (type_handle, type_name) = if sig_off != 0 {
            if let Some((h, _)) = self.reader.read_handle(sig_off as usize) {
                let tn = self
                    .resolve_type_name(h, 0)
                    .unwrap_or_else(|| "System.Object".to_string());
                (h, tn)
            } else {
                (
                    NativeHandle {
                        handle_type: 0,
                        offset: 0,
                    },
                    "System.Object".to_string(),
                )
            }
        } else {
            (
                NativeHandle {
                    handle_type: 0,
                    offset: 0,
                },
                "System.Object".to_string(),
            )
        };
        Some(ParsedFieldDef {
            offset,
            flags,
            name,
            sig_offset: sig_off as usize,
            type_handle,
            type_name,
            raw_offset,
        })
    }

    pub fn read_type_def_full(
        &self,
        mt_va: u64,
        token: u32,
        offset: usize,
        assembly: &str,
    ) -> Option<ReflectionTypeInfo> {
        let td = self.read_type_def_header(offset)?;
        let full_name = self
            .resolve_type_name(
                NativeHandle {
                    handle_type: HANDLE_TYPE_DEFINITION,
                    offset,
                },
                0,
            )
            .unwrap_or_else(|| {
                if td.namespace.is_empty() {
                    td.name.clone()
                } else {
                    format!("{}.{}", td.namespace, td.name)
                }
            });

        let mut methods = Vec::with_capacity(td.method_offs.len());
        for m_off in td.method_offs {
            if let Some(m) = self.read_method(m_off) {
                methods.push(m);
            }
        }
        let mut fields = Vec::with_capacity(td.field_offs.len());
        for f_off in td.field_offs {
            if let Some(f) = self.read_field(f_off) {
                fields.push(f);
            }
        }
        let mut properties = Vec::with_capacity(td.prop_offs.len());
        for p_off in td.prop_offs {
            if let Some(p_name) = self.read_property_name(p_off) {
                properties.push(p_name);
            }
        }

        Some(ReflectionTypeInfo {
            mt_va,
            assembly: assembly.to_string(),
            full_name,
            namespace: td.namespace,
            name: td.name,
            token,
            typedef_offset: offset,
            flags: td.flags,
            fields,
            methods,
            properties,
        })
    }

    pub fn read_method(&self, offset: usize) -> Option<ReflectionMethod> {
        let m = self.read_parsed_method(offset)?;
        let sig = self.read_method_signature(m.sig_offset);
        let (return_type, parameters, is_instance, generic_param_count) = match sig {
            Some(s) => (
                s.return_type_name,
                s.parameter_names,
                s.is_instance,
                s.generic_param_count,
            ),
            None => ("System.Void".to_string(), Vec::new(), true, 0),
        };
        let token = ((HANDLE_METHOD as u32) << 25) | (offset as u32 & 0x01FF_FFFF);
        Some(ReflectionMethod {
            name: m.name,
            flags: m.flags,
            impl_flags: m.impl_flags,
            return_type,
            parameters,
            is_instance,
            generic_param_count,
            token,
        })
    }

    pub fn read_field(&self, offset: usize) -> Option<ReflectionField> {
        let f = self.read_parsed_field(offset)?;
        let is_static = (f.flags & 0x0010) != 0;
        let token = ((HANDLE_FIELD as u32) << 25) | (offset as u32 & 0x01FF_FFFF);
        Some(ReflectionField {
            name: f.name,
            field_type: f.type_name,
            flags: f.flags,
            storage: if is_static {
                FieldStorage::Static
            } else {
                FieldStorage::Instance
            },
            offset: f.raw_offset,
            static_base_va: 0,
            token,
        })
    }

    fn read_property_name(&self, offset: usize) -> Option<String> {
        if offset == 0 {
            return None;
        }
        let (_flags, cur) = self.reader.decode_unsigned(offset)?;
        let (name_off, _) = self.reader.decode_unsigned(cur)?;
        self.read_constant_string(name_off as usize)
    }
}

pub struct TypeDefParsed {
    pub flags: u32,
    pub base_type: NativeHandle,
    pub namespace: String,
    pub name: String,
    pub enclosing_offset: usize,
    pub nested_offs: Vec<usize>,
    pub method_offs: Vec<usize>,
    pub field_offs: Vec<usize>,
    pub prop_offs: Vec<usize>,
    pub gp_offs: Vec<usize>,
    pub iface_handles: Vec<NativeHandle>,
}

pub struct ReflectionParseResult {
    pub type_map: HashMap<u64, ReflectionTypeInfo>,
    pub scope_by_typedef: HashMap<usize, String>,
    pub all_typedef_names: Vec<String>,
    pub invoke_entries: Vec<InvokeMapEntry>,
    pub field_entries: Vec<FieldAccessMapEntry>,
    pub instantiation_mts: Vec<u64>,
    pub statics_info: Vec<StaticBlockInfo>,
}

pub fn parse_reflection_all(
    image: &VirtualImage,
    sections: &[RtrSection],
) -> ReflectionParseResult {
    let mut type_map = HashMap::new();
    let mut scope_by_typedef = HashMap::new();
    let mut all_typedef_names = Vec::new();
    let mut invoke_entries = Vec::new();
    let mut field_entries = Vec::new();
    let mut instantiation_mts = Vec::new();
    let mut statics_info = Vec::new();

    let md_sec = find_section(sections, BLOB_EMBEDDED_METADATA);
    let md_bytes = md_sec.and_then(|s| image.read_slice_clamped(s.start, s.end));
    let md = md_bytes.and_then(MetadataBlob::parse);

    if let Some(ref blob) = md {
        let (smap, names) = blob.build_scope_map();
        scope_by_typedef = smap;
        all_typedef_names = names;
    }

    let fixups_sec = find_section(sections, BLOB_COMMON_FIXUPS_TABLE);
    let use_relative = fixups_sec
        .map(|fs| detect_fixups_relative(image, fs))
        .unwrap_or(true);

    if let (Some(fixups), Some(type_map_sec), Some(ref blob)) =
        (fixups_sec, find_section(sections, BLOB_TYPE_MAP), &md)
    {
        if let Some(tm_bytes) = image.read_slice_clamped(type_map_sec.start, type_map_sec.end) {
            let ht = NativeReader::new(tm_bytes);
            if let Some(entries) = ht.enumerate_hashtable_entries() {
                for off in entries {
                    let Some((fixup_index, next)) = ht.decode_unsigned(off) else {
                        continue;
                    };
                    let Some((token, _)) = ht.decode_unsigned(next) else {
                        continue;
                    };
                    let Some(mt_va) = resolve_fixup(image, fixups, fixup_index, use_relative)
                    else {
                        continue;
                    };
                    if mt_va == 0 || !image.is_valid_va(mt_va) {
                        continue;
                    }
                    let handle = NativeHandle::from_token(token);
                    if handle.handle_type != HANDLE_TYPE_DEFINITION || handle.is_nil() {
                        continue;
                    }
                    let asm = scope_by_typedef
                        .get(&handle.offset)
                        .map(String::as_str)
                        .unwrap_or("");
                    if let Some(info) = blob.read_type_def_full(mt_va, token, handle.offset, asm) {
                        type_map.insert(mt_va, info);
                    }
                }
            }
        }
    }

    if let (Some(fixups), Some(invoke_sec), Some(ref blob)) =
        (fixups_sec, find_section(sections, BLOB_INVOKE_MAP), &md)
    {
        if let Some(bytes) = image.read_slice_clamped(invoke_sec.start, invoke_sec.end) {
            let ht = NativeReader::new(bytes);
            if let Some(entries) = ht.enumerate_hashtable_entries() {
                for off in entries {
                    let Some((flags, cur)) = ht.decode_unsigned(off) else {
                        continue;
                    };
                    let Some((method_off, cur)) = ht.decode_unsigned(cur) else {
                        continue;
                    };
                    let Some((owner_idx, cur)) = ht.decode_unsigned(cur) else {
                        continue;
                    };
                    if (flags & 0x20) == 0 {
                        continue;
                    }
                    let Some((entry_idx, _)) = ht.decode_unsigned(cur) else {
                        continue;
                    };
                    let Some(owner_mt_va) = resolve_fixup(image, fixups, owner_idx, use_relative)
                    else {
                        continue;
                    };
                    let Some(entry_va) = resolve_fixup(image, fixups, entry_idx, use_relative)
                    else {
                        continue;
                    };
                    if entry_va == 0 || !image.is_exec_va(entry_va) {
                        continue;
                    }
                    let body_va = image.follow_stubs(entry_va);
                    let Some(m) = blob.read_method(method_off as usize) else {
                        continue;
                    };
                    invoke_entries.push(InvokeMapEntry {
                        owner_mt_va,
                        method_offset: method_off as usize,
                        name: m.name,
                        return_type: m.return_type,
                        parameters: m.parameters,
                        is_instance: m.is_instance,
                        generic_param_count: m.generic_param_count,
                        is_shared_generic: (flags & 0x10) != 0,
                        entry_va,
                        body_va,
                    });
                }
            }
        }
    }

    if let (Some(fixups), Some(field_sec), Some(ref blob)) = (
        fixups_sec,
        find_section(sections, BLOB_FIELD_ACCESS_MAP),
        &md,
    ) {
        if let Some(bytes) = image.read_slice_clamped(field_sec.start, field_sec.end) {
            let ht = NativeReader::new(bytes);
            if let Some(entries) = ht.enumerate_hashtable_entries() {
                for off in entries {
                    let Some((flags, cur)) = ht.decode_unsigned(off) else {
                        continue;
                    };
                    let Some((owner_idx, cur)) = ht.decode_unsigned(cur) else {
                        continue;
                    };
                    let Some((field_off, cur)) = ht.decode_unsigned(cur) else {
                        continue;
                    };
                    let Some(owner_mt_va) = resolve_fixup(image, fixups, owner_idx, use_relative)
                    else {
                        continue;
                    };
                    let storage = match flags & 0x03 {
                        0 => FieldStorage::Instance,
                        1 => FieldStorage::Static,
                        2 => FieldStorage::GcStatic,
                        _ => FieldStorage::ThreadStatic,
                    };
                    let direct = (flags & 0x20) != 0;
                    let (offset, static_base_va) = if storage == FieldStorage::Instance || direct {
                        let Some((o, _)) = ht.decode_unsigned(cur) else {
                            continue;
                        };
                        (o, 0u64)
                    } else if storage == FieldStorage::Static {
                        let Some((sidx, _)) = ht.decode_unsigned(cur) else {
                            continue;
                        };
                        let Some(sva) = resolve_fixup(image, fixups, sidx, use_relative) else {
                            continue;
                        };
                        (0u32, sva)
                    } else {
                        let Some((sidx, cur2)) = ht.decode_unsigned(cur) else {
                            continue;
                        };
                        let Some((o, _)) = ht.decode_unsigned(cur2) else {
                            continue;
                        };
                        let Some(sva) = resolve_fixup(image, fixups, sidx, use_relative) else {
                            continue;
                        };
                        (o, sva)
                    };
                    let Some(f) = blob.read_parsed_field(field_off as usize) else {
                        continue;
                    };
                    field_entries.push(FieldAccessMapEntry {
                        owner_mt_va,
                        field_offset: field_off as usize,
                        name: f.name,
                        field_type: f.type_name,
                        flags: f.flags,
                        storage,
                        offset,
                        static_base_va,
                    });
                }
            }
        }
    }

    if let (Some(gen_sec), Some(refs_sec)) = (
        find_section(sections, BLOB_GENERICS_HASHTABLE),
        find_section(sections, BLOB_NATIVE_REFERENCES),
    ) {
        if let Some(bytes) = image.read_slice_clamped(gen_sec.start, gen_sec.end) {
            let ht = NativeReader::new(bytes);
            if let Some(entries) = ht.enumerate_hashtable_entries() {
                for off in entries {
                    let Some((ref_idx, _)) = ht.decode_unsigned(off) else {
                        continue;
                    };
                    let slot = refs_sec
                        .start
                        .saturating_add((ref_idx as u64).saturating_mul(4));
                    if slot + 4 <= refs_sec.end {
                        if let Some(mt_va) = image.read_relptr32(slot) {
                            if mt_va != 0 && image.is_valid_va(mt_va) {
                                instantiation_mts.push(mt_va);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(fixups) = fixups_sec {
        for map_id in [BLOB_ARRAY_MAP, BLOB_POINTER_TYPE_MAP, BLOB_BYREF_TYPE_MAP] {
            if let Some(sec) = find_section(sections, map_id) {
                if let Some(bytes) = image.read_slice_clamped(sec.start, sec.end) {
                    let ht = NativeReader::new(bytes);
                    if let Some(entries) = ht.enumerate_hashtable_entries() {
                        for off in entries {
                            let Some((fidx, _)) = ht.decode_unsigned(off) else {
                                continue;
                            };
                            if let Some(mt_va) = resolve_fixup(image, fixups, fidx, use_relative) {
                                if mt_va != 0 && image.is_valid_va(mt_va) {
                                    instantiation_mts.push(mt_va);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for extra_id in [
        BLOB_GENERIC_METHODS_HASHTABLE,
        BLOB_EXACT_METHOD_INSTANTIATIONS_HASHTABLE,
    ] {
        let _ = find_section(sections, extra_id);
    }

    if let (Some(si_sec), Some(refs_sec), Some(ns_sec)) = (
        find_section(sections, BLOB_STATICS_INFO_HASHTABLE),
        find_section(sections, BLOB_NATIVE_REFERENCES),
        find_section(sections, BLOB_NATIVE_STATICS),
    ) {
        if let Some(bytes) = image.read_slice_clamped(si_sec.start, si_sec.end) {
            let ht = NativeReader::new(bytes);
            if let Some(entries) = ht.enumerate_hashtable_entries() {
                for off in entries {
                    let Some((ref_idx, cur)) = ht.decode_unsigned(off) else {
                        continue;
                    };
                    let ref_slot = refs_sec
                        .start
                        .saturating_add((ref_idx as u64).saturating_mul(4));
                    if ref_slot + 4 > refs_sec.end {
                        continue;
                    }
                    let Some(mt_va) = image.read_relptr32(ref_slot) else {
                        continue;
                    };
                    if mt_va == 0 || !image.is_valid_va(mt_va) {
                        continue;
                    }
                    let mut non_gc_va = None;
                    let mut gc_va = None;
                    let mut thread_va = None;
                    if let Some((idx1, cur2)) = ht.decode_unsigned(cur) {
                        let s1 = ns_sec.start.saturating_add((idx1 as u64).saturating_mul(4));
                        if s1 + 4 <= ns_sec.end {
                            if let Some(v) = image.read_relptr32(s1) {
                                if image.is_valid_va(v) {
                                    non_gc_va = Some(v);
                                }
                            }
                        }
                        if let Some((idx2, cur3)) = ht.decode_unsigned(cur2) {
                            let s2 = ns_sec.start.saturating_add((idx2 as u64).saturating_mul(4));
                            if s2 + 4 <= ns_sec.end {
                                if let Some(v) = image.read_relptr32(s2) {
                                    if image.is_valid_va(v) {
                                        gc_va = Some(v);
                                    }
                                }
                            }
                            if let Some((idx3, _)) = ht.decode_unsigned(cur3) {
                                let s3 =
                                    ns_sec.start.saturating_add((idx3 as u64).saturating_mul(4));
                                if s3 + 4 <= ns_sec.end {
                                    if let Some(v) = image.read_relptr32(s3) {
                                        if image.is_valid_va(v) {
                                            thread_va = Some(v);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if non_gc_va.is_some() || gc_va.is_some() || thread_va.is_some() {
                        statics_info.push(StaticBlockInfo {
                            mt_va,
                            non_gc_va,
                            gc_va,
                            thread_va,
                        });
                    }
                }
            }
        }
    }

    ReflectionParseResult {
        type_map,
        scope_by_typedef,
        all_typedef_names,
        invoke_entries,
        field_entries,
        instantiation_mts,
        statics_info,
    }
}

pub fn parse_reflection_type_map(
    image: &VirtualImage,
    sections: &[RtrSection],
) -> HashMap<u64, ReflectionTypeInfo> {
    parse_reflection_all(image, sections).type_map
}

fn detect_fixups_relative(image: &VirtualImage, fixups_sec: &RtrSection) -> bool {
    let total_len = fixups_sec.len();
    let max_samples = ((total_len / 4) as usize).min(16);
    if max_samples == 0 {
        return true;
    }
    let mut rel_valid = 0usize;
    let mut abs_valid = 0usize;
    for i in 0..max_samples {
        let rel_slot = fixups_sec.start.saturating_add((i * 4) as u64);
        if let Some(t) = image.read_relptr32(rel_slot) {
            if image.is_valid_va(t) {
                rel_valid += 1;
            }
        }
        let abs_slot = fixups_sec.start.saturating_add((i * image.ptr_size) as u64);
        if abs_slot + image.ptr_size as u64 <= fixups_sec.end {
            if let Some(t) = image.read_ptr(abs_slot) {
                if image.is_valid_va(t) {
                    abs_valid += 1;
                }
            }
        }
    }
    rel_valid >= abs_valid
}

fn resolve_fixup(
    image: &VirtualImage,
    fixups_sec: &RtrSection,
    index: u32,
    use_relative: bool,
) -> Option<u64> {
    if use_relative {
        let slot = fixups_sec
            .start
            .checked_add((index as u64).checked_mul(4)?)?;
        if slot + 4 > fixups_sec.end {
            return None;
        }
        image.read_relptr32(slot)
    } else {
        let slot = fixups_sec
            .start
            .checked_add((index as u64).checked_mul(image.ptr_size as u64)?)?;
        if slot + image.ptr_size as u64 > fixups_sec.end {
            return None;
        }
        image.read_ptr(slot)
    }
}
