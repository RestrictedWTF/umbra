use crate::binary::VirtualImage;
use crate::engine::RecoveredMethod;
use crate::method_table::RecoveredMethodTable;
use crate::native_format::{
    FieldStorage, MetadataBlob, NativeHandle, ParsedScopeDef, HANDLE_ARRAY_SIGNATURE,
    HANDLE_BY_REFERENCE_SIGNATURE, HANDLE_METHOD_TYPE_VARIABLE_SIGNATURE, HANDLE_MODIFIED_TYPE,
    HANDLE_POINTER_SIGNATURE, HANDLE_SZARRAY_SIGNATURE, HANDLE_TYPE_DEFINITION,
    HANDLE_TYPE_INSTANTIATION_SIGNATURE, HANDLE_TYPE_REFERENCE, HANDLE_TYPE_SPECIFICATION,
    HANDLE_TYPE_VARIABLE_SIGNATURE,
};
use crate::rtr::{find_section, RtrSection, BLOB_EMBEDDED_METADATA};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const ADDR_ASM_NAME: &str = "Umbra.NativeAot";
const ADDR_NS: &str = "Umbra";
const ADDR_TYPE: &str = "AddressAttribute";
const ADDR_FIELDS: &[&str] = &[
    "RVA",
    "Offset",
    "Slot",
    "SealedSlot",
    "Entry",
    "MethodTable",
    "Instantiation",
];

const ET_VOID: u8 = 0x01;
const ET_BOOLEAN: u8 = 0x02;
const ET_CHAR: u8 = 0x03;
const ET_I1: u8 = 0x04;
const ET_U1: u8 = 0x05;
const ET_I2: u8 = 0x06;
const ET_U2: u8 = 0x07;
const ET_I4: u8 = 0x08;
const ET_U4: u8 = 0x09;
const ET_I8: u8 = 0x0A;
const ET_U8: u8 = 0x0B;
const ET_R4: u8 = 0x0C;
const ET_R8: u8 = 0x0D;
const ET_STRING: u8 = 0x0E;
const ET_PTR: u8 = 0x0F;
const ET_BYREF: u8 = 0x10;
const ET_VALUETYPE: u8 = 0x11;
const ET_CLASS: u8 = 0x12;
const ET_VAR: u8 = 0x13;
const ET_ARRAY: u8 = 0x14;
const ET_GENERICINST: u8 = 0x15;
const ET_I: u8 = 0x18;
const ET_U: u8 = 0x19;
const ET_OBJECT: u8 = 0x1C;
const ET_SZARRAY: u8 = 0x1D;
const ET_MVAR: u8 = 0x1E;

const TBL_MODULE: usize = 0x00;
const TBL_TYPEREF: usize = 0x01;
const TBL_TYPEDEF: usize = 0x02;
const TBL_FIELD: usize = 0x04;
const TBL_METHODDEF: usize = 0x06;
const TBL_PARAM: usize = 0x08;
const TBL_INTERFACEIMPL: usize = 0x09;
const TBL_MEMBERREF: usize = 0x0A;
const TBL_CUSTOMATTRIBUTE: usize = 0x0C;
const TBL_TYPESPEC: usize = 0x1B;
const TBL_ASSEMBLY: usize = 0x20;
const TBL_ASSEMBLYREF: usize = 0x23;
const TBL_NESTEDCLASS: usize = 0x29;
const TBL_GENERICPARAM: usize = 0x2A;

struct ModuleRow {
    name: u32,
    mvid: u32,
}

struct TypeRefRow {
    res_scope: u32,
    name: u32,
    ns: u32,
}

struct TypeDefRow {
    flags: u32,
    name: u32,
    ns: u32,
    extends: u32,
    field_list: u32,
    method_list: u32,
}

struct FieldRow {
    flags: u16,
    name: u32,
    sig: u32,
}

struct MethodDefRow {
    rva: u32,
    impl_flags: u16,
    flags: u16,
    name: u32,
    sig: u32,
    param_list: u32,
}

struct ParamRow {
    flags: u16,
    sequence: u16,
    name: u32,
}

struct InterfaceImplRow {
    class_row: u32,
    iface_coded: u32,
}

struct MemberRefRow {
    class_coded: u32,
    name: u32,
    sig: u32,
}

struct CustomAttrRow {
    parent_coded: u32,
    type_coded: u32,
    value: u32,
}

struct AssemblyRow {
    major: u16,
    minor: u16,
    build: u16,
    rev: u16,
    flags: u32,
    pk: u32,
    name: u32,
    culture: u32,
}

struct AssemblyRefRow {
    major: u16,
    minor: u16,
    build: u16,
    rev: u16,
    flags: u32,
    pk_or_token: u32,
    name: u32,
    culture: u32,
    hash_value: u32,
}

struct NestedClassRow {
    nested: u32,
    enclosing: u32,
}

struct GenericParamRow {
    number: u16,
    flags: u16,
    owner_coded: u32,
    name: u32,
}

struct MdBuilder {
    strings: Vec<u8>,
    string_map: HashMap<String, u32>,
    blobs: Vec<u8>,
    blob_map: HashMap<Vec<u8>, u32>,
    guids: Vec<u8>,
    modules: Vec<ModuleRow>,
    type_refs: Vec<TypeRefRow>,
    type_ref_map: HashMap<(u32, String, String), u32>,
    type_defs: Vec<TypeDefRow>,
    fields: Vec<FieldRow>,
    methods: Vec<MethodDefRow>,
    params: Vec<ParamRow>,
    iface_impls: Vec<InterfaceImplRow>,
    member_refs: Vec<MemberRefRow>,
    custom_attrs: Vec<CustomAttrRow>,
    type_specs: Vec<u32>,
    type_spec_map: HashMap<u32, u32>,
    assemblies: Vec<AssemblyRow>,
    asm_refs: Vec<AssemblyRefRow>,
    asm_ref_map: HashMap<String, u32>,
    nested: Vec<NestedClassRow>,
    generic_params: Vec<GenericParamRow>,
    il_code: Vec<u8>,
}

impl MdBuilder {
    fn new() -> Self {
        Self {
            strings: vec![0u8],
            string_map: HashMap::new(),
            blobs: vec![0u8],
            blob_map: HashMap::new(),
            guids: Vec::new(),
            modules: Vec::new(),
            type_refs: Vec::new(),
            type_ref_map: HashMap::new(),
            type_defs: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            params: Vec::new(),
            iface_impls: Vec::new(),
            member_refs: Vec::new(),
            custom_attrs: Vec::new(),
            type_specs: Vec::new(),
            type_spec_map: HashMap::new(),
            assemblies: Vec::new(),
            asm_refs: Vec::new(),
            asm_ref_map: HashMap::new(),
            nested: Vec::new(),
            generic_params: Vec::new(),
            il_code: Vec::new(),
        }
    }

    fn add_string(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(&idx) = self.string_map.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.strings.extend_from_slice(s.as_bytes());
        self.strings.push(0);
        self.string_map.insert(s.to_string(), idx);
        idx
    }

    fn add_guid(&mut self, g: &[u8; 16]) -> u32 {
        let idx = (self.guids.len() / 16 + 1) as u32;
        self.guids.extend_from_slice(g);
        idx
    }

    fn add_blob(&mut self, data: &[u8]) -> u32 {
        if data.is_empty() {
            return 0;
        }
        if let Some(&idx) = self.blob_map.get(data) {
            return idx;
        }
        let idx = self.blobs.len() as u32;
        enc_comp_uint(&mut self.blobs, data.len() as u32);
        self.blobs.extend_from_slice(data);
        self.blob_map.insert(data.to_vec(), idx);
        idx
    }

    fn add_asm_ref(&mut self, name: &str, major: u16, minor: u16) -> u32 {
        if let Some(&row) = self.asm_ref_map.get(name) {
            return row;
        }
        let name_idx = self.add_string(name);
        let row = (self.asm_refs.len() + 1) as u32;
        self.asm_refs.push(AssemblyRefRow {
            major,
            minor,
            build: 0,
            rev: 0,
            flags: 0,
            pk_or_token: 0,
            name: name_idx,
            culture: 0,
            hash_value: 0,
        });
        self.asm_ref_map.insert(name.to_string(), row);
        row
    }

    fn add_type_ref(&mut self, res_scope_coded: u32, ns: &str, name: &str) -> u32 {
        let key = (res_scope_coded, ns.to_string(), name.to_string());
        if let Some(&row) = self.type_ref_map.get(&key) {
            return row;
        }
        let name_idx = self.add_string(name);
        let ns_idx = self.add_string(ns);
        let row = (self.type_refs.len() + 1) as u32;
        self.type_refs.push(TypeRefRow {
            res_scope: res_scope_coded,
            name: name_idx,
            ns: ns_idx,
        });
        self.type_ref_map.insert(key, row);
        row
    }

    fn add_type_spec(&mut self, sig_blob: &[u8]) -> u32 {
        let blob_idx = self.add_blob(sig_blob);
        if let Some(&row) = self.type_spec_map.get(&blob_idx) {
            return row;
        }
        let row = (self.type_specs.len() + 1) as u32;
        self.type_specs.push(blob_idx);
        self.type_spec_map.insert(blob_idx, row);
        row
    }

    fn add_il_body(&mut self, bytes: &[u8]) -> u32 {
        let rva_off = self.il_code.len() as u32;
        self.il_code.extend_from_slice(bytes);
        while !self.il_code.len().is_multiple_of(4) {
            self.il_code.push(0);
        }
        rva_off
    }

    fn table_count(&self, tbl: usize) -> usize {
        match tbl {
            TBL_MODULE => self.modules.len(),
            TBL_TYPEREF => self.type_refs.len(),
            TBL_TYPEDEF => self.type_defs.len(),
            TBL_FIELD => self.fields.len(),
            TBL_METHODDEF => self.methods.len(),
            TBL_PARAM => self.params.len(),
            TBL_INTERFACEIMPL => self.iface_impls.len(),
            TBL_MEMBERREF => self.member_refs.len(),
            TBL_CUSTOMATTRIBUTE => self.custom_attrs.len(),
            TBL_TYPESPEC => self.type_specs.len(),
            TBL_ASSEMBLY => self.assemblies.len(),
            TBL_ASSEMBLYREF => self.asm_refs.len(),
            TBL_NESTEDCLASS => self.nested.len(),
            TBL_GENERICPARAM => self.generic_params.len(),
            _ => 0,
        }
    }

    fn serialize_pe_dll(&mut self, il_base_rva: u32) -> Vec<u8> {
        self.iface_impls
            .sort_by_key(|r| (r.class_row, r.iface_coded));
        self.nested.sort_by_key(|r| r.nested);
        self.generic_params
            .sort_by_key(|r| (r.owner_coded, r.number));
        self.custom_attrs.sort_by_key(|r| r.parent_coded);

        let str_wide = self.strings.len() > 0xFFFF;
        let guid_wide = self.guids.len() > 0xFFFF;
        let blob_wide = self.blobs.len() > 0xFFFF;
        let heap_sizes =
            (u8::from(str_wide)) | (u8::from(guid_wide) << 1) | (u8::from(blob_wide) << 2);

        let max_of = |tbls: &[usize]| -> usize {
            tbls.iter().map(|&t| self.table_count(t)).max().unwrap_or(0)
        };
        let simple_wide = |tbl: usize| self.table_count(tbl) >= (1usize << 16);
        let coded_wide =
            |tbls: &[usize], tag_bits: u32| max_of(tbls) >= (1usize << (16 - tag_bits));

        let tdor_wide = coded_wide(&[TBL_TYPEDEF, TBL_TYPEREF, TBL_TYPESPEC], 2);
        let res_wide = coded_wide(&[TBL_MODULE, TBL_ASSEMBLYREF, TBL_TYPEREF], 2);
        let mrp_wide = coded_wide(&[TBL_TYPEDEF, TBL_TYPEREF, TBL_METHODDEF, TBL_TYPESPEC], 3);
        let hca_wide = coded_wide(
            &[
                TBL_METHODDEF,
                TBL_FIELD,
                TBL_TYPEREF,
                TBL_TYPEDEF,
                TBL_PARAM,
                TBL_INTERFACEIMPL,
                TBL_MEMBERREF,
                TBL_MODULE,
                TBL_ASSEMBLY,
            ],
            5,
        );
        let cat_wide = coded_wide(&[TBL_METHODDEF, TBL_MEMBERREF], 3);
        let tomd_wide = coded_wide(&[TBL_TYPEDEF, TBL_METHODDEF], 1);
        let field_wide = simple_wide(TBL_FIELD);
        let method_wide = simple_wide(TBL_METHODDEF);
        let param_wide = simple_wide(TBL_PARAM);
        let td_wide = simple_wide(TBL_TYPEDEF);

        let mut valid_mask = 0u64;
        let mut counts = Vec::new();
        for tbl in [
            TBL_MODULE,
            TBL_TYPEREF,
            TBL_TYPEDEF,
            TBL_FIELD,
            TBL_METHODDEF,
            TBL_PARAM,
            TBL_INTERFACEIMPL,
            TBL_MEMBERREF,
            TBL_CUSTOMATTRIBUTE,
            TBL_TYPESPEC,
            TBL_ASSEMBLY,
            TBL_ASSEMBLYREF,
            TBL_NESTEDCLASS,
            TBL_GENERICPARAM,
        ] {
            let c = self.table_count(tbl);
            if c > 0 {
                valid_mask |= 1u64 << tbl;
                counts.push(c as u32);
            }
        }
        let sorted_mask = (1u64 << TBL_INTERFACEIMPL)
            | (1u64 << TBL_CUSTOMATTRIBUTE)
            | (1u64 << TBL_NESTEDCLASS)
            | (1u64 << TBL_GENERICPARAM);

        let mut tilde = Vec::new();
        tilde.extend_from_slice(&0u32.to_le_bytes());
        tilde.push(2);
        tilde.push(0);
        tilde.push(heap_sizes);
        tilde.push(1);
        tilde.extend_from_slice(&valid_mask.to_le_bytes());
        tilde.extend_from_slice(&sorted_mask.to_le_bytes());
        for c in counts {
            tilde.extend_from_slice(&c.to_le_bytes());
        }

        let wr_idx = |buf: &mut Vec<u8>, v: u32, wide: bool| {
            if wide {
                buf.extend_from_slice(&v.to_le_bytes());
            } else {
                buf.extend_from_slice(&(v as u16).to_le_bytes());
            }
        };

        for r in &self.modules {
            tilde.extend_from_slice(&0u16.to_le_bytes());
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.mvid, guid_wide);
            wr_idx(&mut tilde, 0, guid_wide);
            wr_idx(&mut tilde, 0, guid_wide);
        }
        for r in &self.type_refs {
            wr_idx(&mut tilde, r.res_scope, res_wide);
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.ns, str_wide);
        }
        for r in &self.type_defs {
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.ns, str_wide);
            wr_idx(&mut tilde, r.extends, tdor_wide);
            wr_idx(&mut tilde, r.field_list, field_wide);
            wr_idx(&mut tilde, r.method_list, method_wide);
        }
        for r in &self.fields {
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.sig, blob_wide);
        }
        for r in &self.methods {
            let rva = if r.rva == u32::MAX {
                0
            } else {
                il_base_rva + r.rva
            };
            tilde.extend_from_slice(&rva.to_le_bytes());
            tilde.extend_from_slice(&r.impl_flags.to_le_bytes());
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.sig, blob_wide);
            wr_idx(&mut tilde, r.param_list, param_wide);
        }
        for r in &self.params {
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            tilde.extend_from_slice(&r.sequence.to_le_bytes());
            wr_idx(&mut tilde, r.name, str_wide);
        }
        for r in &self.iface_impls {
            wr_idx(&mut tilde, r.class_row, td_wide);
            wr_idx(&mut tilde, r.iface_coded, tdor_wide);
        }
        for r in &self.member_refs {
            wr_idx(&mut tilde, r.class_coded, mrp_wide);
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.sig, blob_wide);
        }
        for r in &self.custom_attrs {
            wr_idx(&mut tilde, r.parent_coded, hca_wide);
            wr_idx(&mut tilde, r.type_coded, cat_wide);
            wr_idx(&mut tilde, r.value, blob_wide);
        }
        for &sig in &self.type_specs {
            wr_idx(&mut tilde, sig, blob_wide);
        }
        for r in &self.assemblies {
            tilde.extend_from_slice(&0x0000_8004u32.to_le_bytes());
            tilde.extend_from_slice(&r.major.to_le_bytes());
            tilde.extend_from_slice(&r.minor.to_le_bytes());
            tilde.extend_from_slice(&r.build.to_le_bytes());
            tilde.extend_from_slice(&r.rev.to_le_bytes());
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.pk, blob_wide);
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.culture, str_wide);
        }
        for r in &self.asm_refs {
            tilde.extend_from_slice(&r.major.to_le_bytes());
            tilde.extend_from_slice(&r.minor.to_le_bytes());
            tilde.extend_from_slice(&r.build.to_le_bytes());
            tilde.extend_from_slice(&r.rev.to_le_bytes());
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.pk_or_token, blob_wide);
            wr_idx(&mut tilde, r.name, str_wide);
            wr_idx(&mut tilde, r.culture, str_wide);
            wr_idx(&mut tilde, r.hash_value, blob_wide);
        }
        for r in &self.nested {
            wr_idx(&mut tilde, r.nested, td_wide);
            wr_idx(&mut tilde, r.enclosing, td_wide);
        }
        for r in &self.generic_params {
            tilde.extend_from_slice(&r.number.to_le_bytes());
            tilde.extend_from_slice(&r.flags.to_le_bytes());
            wr_idx(&mut tilde, r.owner_coded, tomd_wide);
            wr_idx(&mut tilde, r.name, str_wide);
        }

        pad4(&mut tilde);
        let mut s_strings = self.strings.clone();
        pad4(&mut s_strings);
        let s_us = vec![0u8; 4];
        let mut s_guid = self.guids.clone();
        pad4(&mut s_guid);
        let mut s_blob = self.blobs.clone();
        pad4(&mut s_blob);

        let streams: [(&str, Vec<u8>); 5] = [
            ("#~", tilde),
            ("#Strings", s_strings),
            ("#US", s_us),
            ("#GUID", s_guid),
            ("#Blob", s_blob),
        ];

        let mut hdr_len = 16usize + 12 + 4;
        for (name, _) in &streams {
            hdr_len += 8 + align4(name.len() + 1);
        }
        let mut meta = Vec::new();
        meta.extend_from_slice(&0x424A_5342u32.to_le_bytes());
        meta.extend_from_slice(&1u16.to_le_bytes());
        meta.extend_from_slice(&1u16.to_le_bytes());
        meta.extend_from_slice(&0u32.to_le_bytes());
        meta.extend_from_slice(&12u32.to_le_bytes());
        meta.extend_from_slice(b"v4.0.30319\0\0");
        meta.extend_from_slice(&0u16.to_le_bytes());
        meta.extend_from_slice(&(streams.len() as u16).to_le_bytes());
        let mut cur_off = hdr_len as u32;
        for (name, data) in &streams {
            meta.extend_from_slice(&cur_off.to_le_bytes());
            meta.extend_from_slice(&(data.len() as u32).to_le_bytes());
            meta.extend_from_slice(name.as_bytes());
            meta.push(0);
            let pad = align4(name.len() + 1) - (name.len() + 1);
            meta.resize(meta.len() + pad, 0);
            cur_off += data.len() as u32;
        }
        for (_, data) in &streams {
            meta.extend_from_slice(data);
        }

        let cli_header_size = 0x48usize;
        let il_offset_in_sec = cli_header_size;
        let meta_offset_in_sec = align4(il_offset_in_sec + self.il_code.len());
        let sec_vsize = meta_offset_in_sec + meta.len();
        let sec_raw_size = align_up(sec_vsize, 0x200);
        let text_rva = 0x2000u32;
        let meta_rva = text_rva + meta_offset_in_sec as u32;
        let image_size = align_up(text_rva as usize + sec_vsize, 0x2000) as u32;

        let mut pe = vec![0u8; 0x200 + sec_raw_size];
        pe[0..2].copy_from_slice(b"MZ");
        put_u32(&mut pe, 0x3C, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut pe, 0x84, 0x014C);
        put_u16(&mut pe, 0x86, 1);
        put_u16(&mut pe, 0x94, 0xE0);
        put_u16(&mut pe, 0x96, 0x2102);

        let opt = 0x98usize;
        put_u16(&mut pe, opt, 0x010B);
        pe[opt + 2] = 48;
        put_u32(&mut pe, opt + 4, sec_raw_size as u32);
        put_u32(&mut pe, opt + 20, text_rva);
        put_u32(&mut pe, opt + 24, text_rva);
        put_u32(&mut pe, opt + 28, 0x1000_0000);
        put_u32(&mut pe, opt + 32, 0x2000);
        put_u32(&mut pe, opt + 36, 0x200);
        put_u16(&mut pe, opt + 40, 4);
        put_u16(&mut pe, opt + 48, 4);
        put_u32(&mut pe, opt + 56, image_size);
        put_u32(&mut pe, opt + 60, 0x200);
        put_u16(&mut pe, opt + 68, 3);
        put_u16(&mut pe, opt + 70, 0x8560);
        put_u32(&mut pe, opt + 72, 0x0010_0000);
        put_u32(&mut pe, opt + 76, 0x1000);
        put_u32(&mut pe, opt + 80, 0x0010_0000);
        put_u32(&mut pe, opt + 84, 0x1000);
        put_u32(&mut pe, opt + 92, 16);
        let cli_dir = opt + 96 + 14 * 8;
        put_u32(&mut pe, cli_dir, text_rva);
        put_u32(&mut pe, cli_dir + 4, cli_header_size as u32);

        let sh = opt + 0xE0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        put_u32(&mut pe, sh + 8, sec_vsize as u32);
        put_u32(&mut pe, sh + 12, text_rva);
        put_u32(&mut pe, sh + 16, sec_raw_size as u32);
        put_u32(&mut pe, sh + 20, 0x200);
        put_u32(&mut pe, sh + 36, 0x6000_0020);

        let s_off = 0x200usize;
        put_u32(&mut pe, s_off, cli_header_size as u32);
        put_u16(&mut pe, s_off + 4, 2);
        put_u16(&mut pe, s_off + 6, 5);
        put_u32(&mut pe, s_off + 8, meta_rva);
        put_u32(&mut pe, s_off + 12, meta.len() as u32);
        put_u32(&mut pe, s_off + 16, 1);

        pe[s_off + il_offset_in_sec..s_off + il_offset_in_sec + self.il_code.len()]
            .copy_from_slice(&self.il_code);
        pe[s_off + meta_offset_in_sec..s_off + meta_offset_in_sec + meta.len()]
            .copy_from_slice(&meta);
        pe
    }
}

struct AssemblyMetadata<'a> {
    blob: MetadataBlob<'a>,
    scopes: Vec<ParsedScopeDef>,
    scope_of_td: HashMap<usize, usize>,
    vt_by_name: HashMap<&'a str, bool>,
}

pub fn write_dummy_dlls(
    image: &VirtualImage,
    sections: &[RtrSection],
    tables: &[RecoveredMethodTable],
    methods: &[RecoveredMethod],
    out_dir: &Path,
    filter_prefix: Option<&str>,
) -> Result<Vec<String>, String> {
    let Some(md_sec) = find_section(sections, BLOB_EMBEDDED_METADATA) else {
        return Ok(Vec::new());
    };
    let Some(md_bytes) = image.read_slice_clamped(md_sec.start, md_sec.end) else {
        return Ok(Vec::new());
    };
    let Some(blob) = MetadataBlob::parse(md_bytes) else {
        return Ok(Vec::new());
    };
    let scopes = blob.read_scopes();
    if scopes.is_empty() {
        return Ok(Vec::new());
    }

    std::fs::create_dir_all(out_dir).map_err(|e| format!("create dummy dir failed: {e}"))?;
    let mut written = Vec::new();

    let attr_bytes = build_address_attribute_dll();
    let attr_path = out_dir.join(format!("{ADDR_ASM_NAME}.dll"));
    std::fs::write(&attr_path, attr_bytes)
        .map_err(|e| format!("write {ADDR_ASM_NAME}.dll failed: {e}"))?;
    written.push(format!("{ADDR_ASM_NAME}.dll"));

    let mut mt_by_td: HashMap<usize, &RecoveredMethodTable> = HashMap::new();
    let mut vt_by_name: HashMap<&str, bool> = HashMap::new();
    for mt in tables {
        if let Some(td_off) = mt.typedef_offset {
            mt_by_td.entry(td_off).or_insert(mt);
        }
        vt_by_name
            .entry(mt.name.as_str())
            .or_insert(mt.is_value_type);
    }

    let mut methods_by_owner_name: HashMap<(&str, &str), Vec<&RecoveredMethod>> = HashMap::new();
    for m in methods {
        methods_by_owner_name
            .entry((m.owning_type.as_str(), m.name.as_str()))
            .or_default()
            .push(m);
    }

    let scope_of_td: HashMap<usize, usize> = scopes
        .iter()
        .enumerate()
        .flat_map(|(si, sc)| sc.typedef_offsets.iter().map(move |&td| (td, si)))
        .collect();

    let metadata = AssemblyMetadata {
        blob,
        scopes,
        scope_of_td,
        vt_by_name,
    };
    let filter_lower = filter_prefix.map(|s| s.to_ascii_lowercase());
    for sc in &metadata.scopes {
        if let Some(ref p) = filter_lower {
            let scope_match = sc.name.to_ascii_lowercase().starts_with(p);
            let type_match = !scope_match
                && sc.typedef_offsets.iter().any(|td_off| {
                    mt_by_td
                        .get(td_off)
                        .is_some_and(|mt| mt.name.to_ascii_lowercase().starts_with(p))
                });
            if !scope_match && !type_match {
                continue;
            }
        }
        if sc.name.is_empty() || sc.typedef_offsets.is_empty() {
            continue;
        }
        let dll_name = format!("{}.dll", sanitize_filename(&sc.name));
        let dll_bytes = build_scope_dll(image, &metadata, sc, &mt_by_td, &methods_by_owner_name);
        std::fs::write(out_dir.join(&dll_name), dll_bytes)
            .map_err(|e| format!("write {dll_name} failed: {e}"))?;
        written.push(dll_name);
    }

    Ok(written)
}

fn build_address_attribute_dll() -> Vec<u8> {
    let mut md = MdBuilder::new();
    let mut hasher = Sha256::new();
    hasher.update(ADDR_ASM_NAME.as_bytes());
    let digest = hasher.finalize();
    let mut mvid = [0u8; 16];
    mvid.copy_from_slice(&digest[..16]);

    let mod_name = md.add_string(&format!("{ADDR_ASM_NAME}.dll"));
    let mvid_idx = md.add_guid(&mvid);
    md.modules.push(ModuleRow {
        name: mod_name,
        mvid: mvid_idx,
    });
    let asm_name = md.add_string(ADDR_ASM_NAME);
    md.assemblies.push(AssemblyRow {
        major: 1,
        minor: 0,
        build: 0,
        rev: 0,
        flags: 0,
        pk: 0,
        name: asm_name,
        culture: 0,
    });

    let core_ref = md.add_asm_ref("System.Runtime", 10, 0);
    let attr_ref = md.add_type_ref((core_ref << 2) | 2, "System", "Attribute");
    let attr_coded = (attr_ref << 2) | 1;

    let mod_td_name = md.add_string("<Module>");
    md.type_defs.push(TypeDefRow {
        flags: 0,
        name: mod_td_name,
        ns: 0,
        extends: 0,
        field_list: 1,
        method_list: 1,
    });

    let td_name = md.add_string(ADDR_TYPE);
    let td_ns = md.add_string(ADDR_NS);
    md.type_defs.push(TypeDefRow {
        flags: 0x0010_0101,
        name: td_name,
        ns: td_ns,
        extends: attr_coded,
        field_list: 1,
        method_list: 1,
    });

    let str_field_sig = md.add_blob(&[0x06, ET_STRING]);
    for f in ADDR_FIELDS {
        let fname = md.add_string(f);
        md.fields.push(FieldRow {
            flags: 0x0006,
            name: fname,
            sig: str_field_sig,
        });
    }

    let ctor_sig = md.add_blob(&[0x20, 0x00, ET_VOID]);
    let ctor_name = md.add_string(".ctor");
    md.member_refs.push(MemberRefRow {
        class_coded: (attr_ref << 3) | 1,
        name: ctor_name,
        sig: ctor_sig,
    });
    let base_ctor_tok: u32 = 0x0A00_0001;
    let mut ctor_il = vec![0x1Eu8, 0x02, 0x28];
    ctor_il.extend_from_slice(&base_ctor_tok.to_le_bytes());
    ctor_il.push(0x2A);
    let ctor_rva = md.add_il_body(&ctor_il);
    md.methods.push(MethodDefRow {
        rva: ctor_rva,
        impl_flags: 0,
        flags: 0x1886,
        name: ctor_name,
        sig: ctor_sig,
        param_list: 1,
    });

    md.serialize_pe_dll(0x2048)
}

fn build_scope_dll(
    image: &VirtualImage,
    metadata: &AssemblyMetadata<'_>,
    scope: &ParsedScopeDef,
    mt_by_td: &HashMap<usize, &RecoveredMethodTable>,
    methods_by_owner_name: &HashMap<(&str, &str), Vec<&RecoveredMethod>>,
) -> Vec<u8> {
    let blob = &metadata.blob;
    let mut md = MdBuilder::new();
    let mvid = if scope.mvid == [0u8; 16] {
        let mut h = Sha256::new();
        h.update(scope.name.as_bytes());
        let d = h.finalize();
        let mut g = [0u8; 16];
        g.copy_from_slice(&d[..16]);
        g
    } else {
        scope.mvid
    };

    let mod_name = md.add_string(&format!("{}.dll", scope.name));
    let mvid_idx = md.add_guid(&mvid);
    md.modules.push(ModuleRow {
        name: mod_name,
        mvid: mvid_idx,
    });
    let asm_name = md.add_string(&scope.name);
    let culture = md.add_string(&scope.culture);
    let pk = md.add_blob(&scope.public_key);
    md.assemblies.push(AssemblyRow {
        major: scope.major,
        minor: scope.minor,
        build: scope.build,
        rev: scope.revision,
        flags: scope.flags,
        pk,
        name: asm_name,
        culture,
    });

    let core_ref = md.add_asm_ref("System.Private.CoreLib", 10, 0);
    let addr_asm_ref = md.add_asm_ref(ADDR_ASM_NAME, 1, 0);
    let addr_type_ref = md.add_type_ref((addr_asm_ref << 2) | 2, ADDR_NS, ADDR_TYPE);
    let addr_ctor_sig = md.add_blob(&[0x20, 0x00, ET_VOID]);
    let addr_ctor_name = md.add_string(".ctor");
    let addr_ctor_mr = (md.member_refs.len() + 1) as u32;
    md.member_refs.push(MemberRefRow {
        class_coded: (addr_type_ref << 3) | 1,
        name: addr_ctor_name,
        sig: addr_ctor_sig,
    });
    let addr_ctor_coded = (addr_ctor_mr << 3) | 3;

    let throwing_il = md.add_il_body(&[0x0Eu8, 0x14, 0x7A]);

    let mod_td_name = md.add_string("<Module>");
    md.type_defs.push(TypeDefRow {
        flags: 0,
        name: mod_td_name,
        ns: 0,
        extends: 0,
        field_list: 1,
        method_list: 1,
    });

    let mut td_to_row: HashMap<usize, u32> = HashMap::new();
    for (i, &td_off) in scope.typedef_offsets.iter().enumerate() {
        td_to_row.insert(td_off, (i + 2) as u32);
    }

    let add_attr = |md: &mut MdBuilder, parent_coded: u32, args: &[(&str, String)]| {
        if args.is_empty() {
            return;
        }
        let mut ab = vec![0x01u8, 0x00];
        ab.extend_from_slice(&(args.len() as u16).to_le_bytes());
        for (k, v) in args {
            ab.push(0x53);
            ab.push(ET_STRING);
            enc_ser_string(&mut ab, k);
            enc_ser_string(&mut ab, v);
        }
        let val = md.add_blob(&ab);
        md.custom_attrs.push(CustomAttrRow {
            parent_coded,
            type_coded: addr_ctor_coded,
            value: val,
        });
    };

    for &td_off in &scope.typedef_offsets {
        let Some(td) = blob.read_parsed_typedef(td_off, &scope.name) else {
            let nm = md.add_string(&format!("Type_{td_off:x}"));
            md.type_defs.push(TypeDefRow {
                flags: 0x0010_0001,
                name: nm,
                ns: 0,
                extends: 0,
                field_list: (md.fields.len() + 1) as u32,
                method_list: (md.methods.len() + 1) as u32,
            });
            continue;
        };

        let my_row = td_to_row[&td_off];
        let is_interface = (td.flags & 0x0020) != 0;
        let extends = if td.base_type.is_nil() || is_interface {
            0
        } else {
            encode_type_entity(&mut md, metadata, td.base_type, &td_to_row, core_ref, 0)
        };
        let field_start = (md.fields.len() + 1) as u32;
        let method_start = (md.methods.len() + 1) as u32;
        let name_idx = md.add_string(&td.name);
        let ns_idx = if td.enclosing_offset != 0 {
            0
        } else {
            md.add_string(&td.namespace)
        };
        md.type_defs.push(TypeDefRow {
            flags: td.flags,
            name: name_idx,
            ns: ns_idx,
            extends,
            field_list: field_start,
            method_list: method_start,
        });

        if td.enclosing_offset != 0 {
            if let Some(&enc_row) = td_to_row.get(&td.enclosing_offset) {
                md.nested.push(NestedClassRow {
                    nested: my_row,
                    enclosing: enc_row,
                });
            }
        }

        for gp in &td.generic_params {
            let gp_name = md.add_string(&gp.name);
            md.generic_params.push(GenericParamRow {
                number: gp.number,
                flags: gp.flags as u16,
                owner_coded: my_row << 1,
                name: gp_name,
            });
        }

        for &ih in &td.interface_handles {
            let iface_coded = encode_type_entity(&mut md, metadata, ih, &td_to_row, core_ref, 0);
            if iface_coded != 0 {
                md.iface_impls.push(InterfaceImplRow {
                    class_row: my_row,
                    iface_coded,
                });
            }
        }

        let mt_opt = mt_by_td.get(&td_off).copied();
        if let Some(mt) = mt_opt {
            add_attr(
                &mut md,
                (my_row << 5) | 3,
                &[("MethodTable", format!("0x{:x}", mt.rva))],
            );
        }

        let mut field_lookup: HashMap<&str, (FieldStorage, u32, u64)> = HashMap::new();
        if let Some(mt) = mt_opt {
            for f in &mt.fields {
                field_lookup.entry(f.name.as_str()).or_insert((
                    f.storage,
                    f.offset,
                    f.static_base_va,
                ));
            }
        }

        for &f_off in &td.field_offsets {
            let Some(f) = blob.read_parsed_field(f_off) else {
                continue;
            };
            let mut fsig = vec![0x06u8];
            encode_sig_type(
                &mut fsig,
                &mut md,
                metadata,
                f.type_handle,
                &td_to_row,
                core_ref,
                0,
            );
            let f_flags = (f.flags & !(0x0100 | 0x1000 | 0x2000 | 0x8000)) as u16;
            let f_name = md.add_string(&f.name);
            let f_sig = md.add_blob(&fsig);
            let f_row = (md.fields.len() + 1) as u32;
            md.fields.push(FieldRow {
                flags: f_flags,
                name: f_name,
                sig: f_sig,
            });
            if let Some(&(storage, off, sbase)) = field_lookup.get(f.name.as_str()) {
                match storage {
                    FieldStorage::Instance if off > 0 => {
                        add_attr(
                            &mut md,
                            (f_row << 5) | 1,
                            &[("Offset", format!("0x{off:x}"))],
                        );
                    }
                    FieldStorage::Static if sbase > 0 => {
                        let rva = image.va_to_rva(sbase);
                        add_attr(&mut md, (f_row << 5) | 1, &[("RVA", format!("0x{rva:x}"))]);
                    }
                    FieldStorage::GcStatic | FieldStorage::ThreadStatic if sbase > 0 => {
                        let rva = image.va_to_rva(sbase);
                        add_attr(
                            &mut md,
                            (f_row << 5) | 1,
                            &[
                                ("RVA", format!("0x{rva:x}")),
                                ("Offset", format!("0x{off:x}")),
                            ],
                        );
                    }
                    _ => {}
                }
            }
        }

        let mut emitted_methods: HashSet<(String, Vec<u8>)> = HashSet::new();
        for &m_off in &td.method_offsets {
            let Some(m) = blob.read_parsed_method(m_off) else {
                continue;
            };
            let sig = blob.read_method_signature(m.sig_offset);
            let mut msig = Vec::new();
            let (mut cc, gp_count) = match sig {
                Some(ref s) => ((s.calling_convention & 0x20) as u8, s.generic_param_count),
                None => (0x20u8, 0u32),
            };
            if gp_count > 0 {
                cc |= 0x10;
            }
            msig.push(cc);
            if gp_count > 0 {
                enc_comp_uint(&mut msig, gp_count);
            }
            let param_handles = sig.as_ref().map(|s| s.parameters.as_slice()).unwrap_or(&[]);
            enc_comp_uint(&mut msig, param_handles.len() as u32);
            if let Some(ref s) = sig {
                encode_sig_type(
                    &mut msig,
                    &mut md,
                    metadata,
                    s.return_type,
                    &td_to_row,
                    core_ref,
                    0,
                );
            } else {
                msig.push(ET_VOID);
            }
            for &ph in param_handles {
                encode_sig_type(&mut msig, &mut md, metadata, ph, &td_to_row, core_ref, 0);
            }

            let m_flags = (m.flags & !0x2000) as u16;
            let is_abstract = (m_flags & 0x0400) != 0;
            let param_start = (md.params.len() + 1) as u32;
            let mut sorted_params = m.params.clone();
            sorted_params.sort_by_key(|p| p.sequence);
            for p in &sorted_params {
                let p_name = md.add_string(&p.name);
                md.params.push(ParamRow {
                    flags: (p.flags & !0x1000) as u16,
                    sequence: p.sequence,
                    name: p_name,
                });
            }

            let m_name = md.add_string(&m.name);
            let m_sig = md.add_blob(&msig);
            let m_row = (md.methods.len() + 1) as u32;
            md.methods.push(MethodDefRow {
                rva: if is_abstract { u32::MAX } else { throwing_il },
                impl_flags: (m.impl_flags & 0x0048) as u16,
                flags: m_flags,
                name: m_name,
                sig: m_sig,
                param_list: param_start,
            });
            emitted_methods.insert((m.name.clone(), msig));

            for gp in &m.generic_params {
                let gp_name = md.add_string(&gp.name);
                md.generic_params.push(GenericParamRow {
                    number: gp.number,
                    flags: gp.flags as u16,
                    owner_coded: (m_row << 1) | 1,
                    name: gp_name,
                });
            }

            if let Some(bodies) =
                methods_by_owner_name.get(&(td.full_name.as_str(), m.name.as_str()))
            {
                if let Some(body) = bodies.first() {
                    let mut args = vec![("RVA", format!("0x{:x}", body.rva))];
                    if let Some(slot) = body.vtable_slot {
                        args.push(("Slot", slot.to_string()));
                    }
                    if let Some(ssl) = body.sealed_slot {
                        args.push(("SealedSlot", ssl.to_string()));
                    }
                    if let Some(entry_rva) = body.entry_rva {
                        if entry_rva != body.rva {
                            args.push(("Entry", format!("0x{entry_rva:x}")));
                        }
                    }
                    add_attr(&mut md, m_row << 5, &args);
                }
            }
        }
    }

    md.serialize_pe_dll(0x2048)
}

fn encode_type_entity(
    md: &mut MdBuilder,
    metadata: &AssemblyMetadata<'_>,
    handle: NativeHandle,
    td_to_row: &HashMap<usize, u32>,
    core_ref: u32,
    depth: usize,
) -> u32 {
    let blob = &metadata.blob;
    if handle.is_nil() || depth > 16 {
        return 0;
    }
    match handle.handle_type {
        HANDLE_TYPE_DEFINITION => {
            if let Some(&row) = td_to_row.get(&handle.offset) {
                return row << 2;
            }
            let scope_row = metadata
                .scope_of_td
                .get(&handle.offset)
                .map(|&si| {
                    let sc = &metadata.scopes[si];
                    md.add_asm_ref(&sc.name, sc.major, sc.minor)
                })
                .unwrap_or(core_ref);
            if let Some(hdr) = blob.read_type_def_header(handle.offset) {
                let res = if hdr.enclosing_offset != 0 {
                    let outer = encode_type_entity(
                        md,
                        metadata,
                        NativeHandle {
                            handle_type: HANDLE_TYPE_DEFINITION,
                            offset: hdr.enclosing_offset,
                        },
                        td_to_row,
                        core_ref,
                        depth + 1,
                    );
                    if (outer & 3) == 1 {
                        ((outer >> 2) << 2) | 3
                    } else {
                        (scope_row << 2) | 2
                    }
                } else {
                    (scope_row << 2) | 2
                };
                let tr = md.add_type_ref(res, &hdr.namespace, &hdr.name);
                return (tr << 2) | 1;
            }
            0
        }
        HANDLE_TYPE_REFERENCE => {
            let Some((parent, name)) = blob.read_type_ref_parts(handle.offset) else {
                return 0;
            };
            let (res, ns) = match parent.handle_type {
                HANDLE_TYPE_REFERENCE => {
                    let outer =
                        encode_type_entity(md, metadata, parent, td_to_row, core_ref, depth + 1);
                    if (outer & 3) == 1 {
                        (((outer >> 2) << 2) | 3, String::new())
                    } else {
                        ((core_ref << 2) | 2, String::new())
                    }
                }
                48 => (
                    (core_ref << 2) | 2,
                    blob.resolve_namespace_ref(parent.offset),
                ),
                47 => (
                    (core_ref << 2) | 2,
                    blob.resolve_namespace_def(parent.offset),
                ),
                _ => ((core_ref << 2) | 2, String::new()),
            };
            let tr = md.add_type_ref(res, &ns, &name);
            (tr << 2) | 1
        }
        HANDLE_TYPE_SPECIFICATION => {
            let Some((inner, _)) = blob.reader().read_handle(handle.offset) else {
                return 0;
            };
            let mut sig = Vec::new();
            encode_sig_type(
                &mut sig,
                md,
                metadata,
                inner,
                td_to_row,
                core_ref,
                depth + 1,
            );
            let ts = md.add_type_spec(&sig);
            (ts << 2) | 2
        }
        _ => {
            let mut sig = Vec::new();
            encode_sig_type(
                &mut sig,
                md,
                metadata,
                handle,
                td_to_row,
                core_ref,
                depth + 1,
            );
            let ts = md.add_type_spec(&sig);
            (ts << 2) | 2
        }
    }
}

fn encode_sig_type(
    out: &mut Vec<u8>,
    md: &mut MdBuilder,
    metadata: &AssemblyMetadata<'_>,
    handle: NativeHandle,
    td_to_row: &HashMap<usize, u32>,
    core_ref: u32,
    depth: usize,
) {
    let blob = &metadata.blob;
    if handle.is_nil() || depth > 16 {
        out.push(ET_OBJECT);
        return;
    }
    if let Some(full) = blob.resolve_type_name(handle, 0) {
        if let Some(prim) = primitive_elem_type(&full) {
            out.push(prim);
            return;
        }
    }
    match handle.handle_type {
        HANDLE_TYPE_DEFINITION | HANDLE_TYPE_REFERENCE => {
            let full = blob.resolve_type_name(handle, 0).unwrap_or_default();
            let is_vt = metadata
                .vt_by_name
                .get(full.as_str())
                .copied()
                .unwrap_or(false);
            let coded = encode_type_entity(md, metadata, handle, td_to_row, core_ref, depth + 1);
            if coded == 0 {
                out.push(ET_OBJECT);
            } else {
                out.push(if is_vt { ET_VALUETYPE } else { ET_CLASS });
                enc_comp_uint(out, coded);
            }
        }
        HANDLE_TYPE_SPECIFICATION => {
            if let Some((inner, _)) = blob.reader().read_handle(handle.offset) {
                encode_sig_type(out, md, metadata, inner, td_to_row, core_ref, depth + 1);
            } else {
                out.push(ET_OBJECT);
            }
        }
        HANDLE_SZARRAY_SIGNATURE => {
            out.push(ET_SZARRAY);
            if let Some((elem, _)) = blob.reader().read_handle(handle.offset) {
                encode_sig_type(out, md, metadata, elem, td_to_row, core_ref, depth + 1);
            } else {
                out.push(ET_OBJECT);
            }
        }
        HANDLE_ARRAY_SIGNATURE => {
            out.push(ET_ARRAY);
            if let Some((elem, next)) = blob.reader().read_handle(handle.offset) {
                let rank = blob
                    .reader()
                    .decode_unsigned(next)
                    .map(|(r, _)| r)
                    .unwrap_or(1);
                encode_sig_type(out, md, metadata, elem, td_to_row, core_ref, depth + 1);
                enc_comp_uint(out, rank);
                enc_comp_uint(out, 0);
                enc_comp_uint(out, 0);
            } else {
                out.push(ET_OBJECT);
                enc_comp_uint(out, 1);
                enc_comp_uint(out, 0);
                enc_comp_uint(out, 0);
            }
        }
        HANDLE_POINTER_SIGNATURE => {
            out.push(ET_PTR);
            if let Some((elem, _)) = blob.reader().read_handle(handle.offset) {
                encode_sig_type(out, md, metadata, elem, td_to_row, core_ref, depth + 1);
            } else {
                out.push(ET_VOID);
            }
        }
        HANDLE_BY_REFERENCE_SIGNATURE => {
            out.push(ET_BYREF);
            if let Some((elem, _)) = blob.reader().read_handle(handle.offset) {
                encode_sig_type(out, md, metadata, elem, td_to_row, core_ref, depth + 1);
            } else {
                out.push(ET_OBJECT);
            }
        }
        HANDLE_TYPE_VARIABLE_SIGNATURE => {
            out.push(ET_VAR);
            let num = blob
                .reader()
                .decode_unsigned(handle.offset)
                .map(|(n, _)| n)
                .unwrap_or(0);
            enc_comp_uint(out, num);
        }
        HANDLE_METHOD_TYPE_VARIABLE_SIGNATURE => {
            out.push(ET_MVAR);
            let num = blob
                .reader()
                .decode_unsigned(handle.offset)
                .map(|(n, _)| n)
                .unwrap_or(0);
            enc_comp_uint(out, num);
        }
        HANDLE_MODIFIED_TYPE => {
            if let Some((_, next)) = blob.reader().decode_unsigned(handle.offset) {
                if let Some((_, next)) = blob.reader().read_handle(next) {
                    if let Some((inner, _)) = blob.reader().read_handle(next) {
                        encode_sig_type(out, md, metadata, inner, td_to_row, core_ref, depth + 1);
                        return;
                    }
                }
            }
            out.push(ET_OBJECT);
        }
        HANDLE_TYPE_INSTANTIATION_SIGNATURE => {
            if let Some((gen_type, next)) = blob.reader().read_handle(handle.offset) {
                if let Some((args, _)) = blob.reader().read_handle_collection(next) {
                    let gname = blob.resolve_type_name(gen_type, 0).unwrap_or_default();
                    let is_vt = metadata
                        .vt_by_name
                        .get(gname.as_str())
                        .copied()
                        .unwrap_or(false);
                    let coded =
                        encode_type_entity(md, metadata, gen_type, td_to_row, core_ref, depth + 1);
                    if coded != 0 && !args.is_empty() {
                        out.push(ET_GENERICINST);
                        out.push(if is_vt { ET_VALUETYPE } else { ET_CLASS });
                        enc_comp_uint(out, coded);
                        enc_comp_uint(out, args.len() as u32);
                        for ah in args {
                            encode_sig_type(out, md, metadata, ah, td_to_row, core_ref, depth + 1);
                        }
                        return;
                    }
                }
            }
            out.push(ET_OBJECT);
        }
        _ => out.push(ET_OBJECT),
    }
}

fn primitive_elem_type(full: &str) -> Option<u8> {
    match full {
        "System.Void" => Some(ET_VOID),
        "System.Boolean" => Some(ET_BOOLEAN),
        "System.Char" => Some(ET_CHAR),
        "System.SByte" => Some(ET_I1),
        "System.Byte" => Some(ET_U1),
        "System.Int16" => Some(ET_I2),
        "System.UInt16" => Some(ET_U2),
        "System.Int32" => Some(ET_I4),
        "System.UInt32" => Some(ET_U4),
        "System.Int64" => Some(ET_I8),
        "System.UInt64" => Some(ET_U8),
        "System.Single" => Some(ET_R4),
        "System.Double" => Some(ET_R8),
        "System.String" => Some(ET_STRING),
        "System.IntPtr" => Some(ET_I),
        "System.UIntPtr" => Some(ET_U),
        "System.Object" => Some(ET_OBJECT),
        _ => None,
    }
}

fn enc_comp_uint(out: &mut Vec<u8>, v: u32) {
    if v <= 0x7F {
        out.push(v as u8);
    } else if v <= 0x3FFF {
        out.push(((v >> 8) as u8) | 0x80);
        out.push(v as u8);
    } else {
        out.push(((v >> 24) as u8) | 0xC0);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }
}

fn enc_ser_string(out: &mut Vec<u8>, s: &str) {
    enc_comp_uint(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn align_up(n: usize, a: usize) -> usize {
    (n + a - 1) & !(a - 1)
}

fn pad4(buf: &mut Vec<u8>) {
    let target = align4(buf.len());
    buf.resize(target, 0);
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn sanitize_filename(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}
