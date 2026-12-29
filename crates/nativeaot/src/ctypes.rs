use crate::method_table::{RecoveredMethodTable, ELEM_SZARRAY};
use crate::native_format::{FieldStorage, ReflectionField};
use hashbrown::HashTable;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

pub fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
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

pub fn primitive_c_type(name: &str) -> Option<(&'static str, u32)> {
    match name {
        "System.Boolean" => Some(("unsigned char", 1)),
        "System.Byte" => Some(("unsigned char", 1)),
        "System.SByte" => Some(("signed char", 1)),
        "System.Char" => Some(("unsigned short", 2)),
        "System.Int16" => Some(("short", 2)),
        "System.UInt16" => Some(("unsigned short", 2)),
        "System.Int32" => Some(("int", 4)),
        "System.UInt32" => Some(("unsigned int", 4)),
        "System.Single" => Some(("float", 4)),
        "System.Int64" => Some(("long long", 8)),
        "System.UInt64" => Some(("unsigned long long", 8)),
        "System.Double" => Some(("double", 8)),
        "System.IntPtr" => Some(("long long", 8)),
        "System.UIntPtr" => Some(("unsigned long long", 8)),
        _ => None,
    }
}

fn is_register_sized(size: u32) -> bool {
    matches!(size, 1 | 2 | 4 | 8)
}

#[derive(Clone)]
pub(crate) struct TypeNameIndex {
    rows: HashTable<usize>,
    random: RandomState,
}

impl TypeNameIndex {
    pub(crate) fn new(tables: &[RecoveredMethodTable]) -> Self {
        let random = RandomState::new();
        let mut rows = HashTable::<usize>::with_capacity(tables.len());
        for (index, table) in tables.iter().enumerate() {
            rows.entry(
                random.hash_one(table.name.as_str()),
                |&i| tables[i].name == table.name,
                |&i| random.hash_one(tables[i].name.as_str()),
            )
            .or_insert(index);
        }
        Self { rows, random }
    }

    pub(crate) fn get<'a>(
        &self,
        tables: &'a [RecoveredMethodTable],
        name: &str,
    ) -> Option<&'a RecoveredMethodTable> {
        self.rows
            .find(self.random.hash_one(name), |&i| {
                tables.get(i).is_some_and(|mt| mt.name == name)
            })
            .map(|&i| &tables[i])
    }
}

pub struct CTypeBuilder<'a> {
    tables: &'a [RecoveredMethodTable],
    by_name: Cow<'a, TypeNameIndex>,
    by_va: Cow<'a, HashMap<u64, usize>>,
    ptr_size: u32,
    is_net7: bool,
    forwarded: HashSet<String>,
    defined: HashSet<String>,
    forward_buf: String,
    structs_buf: String,
}

impl<'a> CTypeBuilder<'a> {
    pub fn new(tables: &'a [RecoveredMethodTable], ptr_size: usize, is_net7: bool) -> Self {
        let by_va = tables
            .iter()
            .enumerate()
            .map(|(i, mt)| (mt.va, i))
            .collect();
        Self::with_indexes(
            tables,
            Cow::Owned(TypeNameIndex::new(tables)),
            Cow::Owned(by_va),
            ptr_size,
            is_net7,
        )
    }

    pub(crate) fn indexed(
        tables: &'a [RecoveredMethodTable],
        names: &'a TypeNameIndex,
        by_va: &'a HashMap<u64, usize>,
        ptr_size: usize,
        is_net7: bool,
    ) -> Self {
        Self::with_indexes(
            tables,
            Cow::Borrowed(names),
            Cow::Borrowed(by_va),
            ptr_size,
            is_net7,
        )
    }

    fn with_indexes(
        tables: &'a [RecoveredMethodTable],
        by_name: Cow<'a, TypeNameIndex>,
        by_va: Cow<'a, HashMap<u64, usize>>,
        ptr_size: usize,
        is_net7: bool,
    ) -> Self {
        Self {
            tables,
            by_name,
            by_va,
            ptr_size: ptr_size as u32,
            is_net7,
            forwarded: HashSet::new(),
            defined: HashSet::new(),
            forward_buf: String::new(),
            structs_buf: String::new(),
        }
    }

    pub fn build_header(&mut self, tables: &[&'a RecoveredMethodTable]) -> String {
        for mt in tables {
            self.define_instance_struct(mt);
        }
        let mut out = String::from("#include <stdint.h>\n\n");
        out.push_str(&self.forward_buf);
        out.push('\n');
        out.push_str(&self.structs_buf);
        out
    }

    pub fn single_type_decls(&mut self, mt: &'a RecoveredMethodTable) -> String {
        let safe = sanitize_c_ident(&mt.name);
        let mut out = String::new();

        out.push_str(&format!("typedef struct {safe}_vtbl {{\n"));
        if mt.vtable_slots.is_empty() {
            out.push_str("    unsigned char _empty;\n");
        } else {
            let mut seen = HashSet::new();
            for slot in &mt.vtable_slots {
                let mut nm = sanitize_c_ident(&slot.name);
                while !seen.insert(nm.clone()) {
                    nm.push('_');
                }
                out.push_str(&format!("    void* {nm};\n"));
            }
        }
        out.push_str(&format!("}} {safe}_vtbl;\n\n"));

        out.push_str(&format!("typedef struct {safe}_MT {{\n"));
        if self.is_net7 {
            out.push_str("    uint16_t m_usComponentSize;\n");
            out.push_str("    uint16_t m_uFlags;\n");
        } else {
            out.push_str("    uint32_t m_uFlags;\n");
        }
        out.push_str("    uint32_t m_uBaseSize;\n");
        out.push_str("    void* m_RelatedType;\n");
        out.push_str("    uint16_t m_usNumVtableSlots;\n");
        out.push_str("    uint16_t m_usNumInterfaces;\n");
        out.push_str("    uint32_t m_uHashCode;\n");
        if !mt.vtable_slots.is_empty() {
            out.push_str(&format!("    {safe}_vtbl vtable;\n"));
        }
        if !mt.interface_vas.is_empty() {
            out.push_str(&format!(
                "    void* interfaces[{}];\n",
                mt.interface_vas.len()
            ));
        }
        out.push_str(&format!("}} {safe}_MT;\n\n"));

        self.define_instance_struct(mt);
        out.push_str(&self.forward_buf);
        out.push('\n');
        out.push_str(&self.structs_buf);
        out
    }

    fn forward(&mut self, name: &str) -> String {
        let id = sanitize_c_ident(name);
        if self.forwarded.insert(id.clone()) {
            self.forward_buf
                .push_str(&format!("typedef struct {id} {id};\n"));
        }
        id
    }

    fn c_type(&mut self, type_name: &str) -> (String, u32, bool) {
        if type_name == "System.Void" {
            return ("void".to_string(), 0, false);
        }
        if let Some((c, sz)) = primitive_c_type(type_name) {
            return (c.to_string(), sz, false);
        }
        if type_name.ends_with('&') || type_name.ends_with('*') || type_name.starts_with('!') {
            return ("void*".to_string(), self.ptr_size, false);
        }
        if let Some(mt) = self.by_name.get(self.tables, type_name) {
            if mt.is_value_type && mt.instance_size > 0 {
                if mt.related_type_name.as_deref() == Some("System.Enum") {
                    let c = match mt.instance_size {
                        1 => "unsigned char",
                        2 => "unsigned short",
                        8 => "long long",
                        _ => "int",
                    };
                    return (c.to_string(), mt.instance_size, false);
                }
                let id = self.forward(&mt.name);
                return (id, mt.instance_size, true);
            }
            let id = self.forward(&mt.name);
            return (format!("{id}*"), self.ptr_size, false);
        }
        ("void*".to_string(), self.ptr_size, false)
    }

    fn collect_instance_fields(&self, mt: &'a RecoveredMethodTable) -> Vec<&'a ReflectionField> {
        let mut fields = Vec::new();
        let mut cur = Some(mt);
        let mut visited = HashSet::new();
        for _ in 0..32 {
            let Some(t) = cur else {
                break;
            };
            if !visited.insert(t.va) {
                break;
            }
            for f in &t.fields {
                if f.storage == FieldStorage::Instance {
                    fields.push(f);
                }
            }
            if t.is_value_type || t.related_type_va == 0 {
                break;
            }
            cur = self
                .by_va
                .get(&t.related_type_va)
                .and_then(|&i| self.tables.get(i));
        }
        fields.sort_by_key(|f| f.offset);
        fields
    }

    fn define_instance_struct(&mut self, mt: &'a RecoveredMethodTable) {
        if !self.defined.insert(mt.name.clone()) {
            return;
        }
        let id = self.forward(&mt.name);
        let mut body = String::new();
        if mt.name == "System.String" {
            body.push_str("    void* MethodTable;\n");
            body.push_str("    int32_t _length;\n");
            body.push_str("    uint16_t _firstChar[1];\n");
            self.structs_buf
                .push_str(&format!("struct {id} {{\n{body}}};\n\n"));
            return;
        }
        if mt.element_type == ELEM_SZARRAY {
            body.push_str("    void* MethodTable;\n");
            body.push_str("    uint32_t Length;\n");
            if self.ptr_size == 8 {
                body.push_str("    uint32_t _padding;\n");
            }
            body.push_str("    unsigned char Data[1];\n");
            self.structs_buf
                .push_str(&format!("struct {id} {{\n{body}}};\n\n"));
            return;
        }

        let target_size = if mt.instance_size > 0 {
            mt.instance_size
        } else {
            mt.data_size
                .saturating_add(if mt.is_value_type { 0 } else { self.ptr_size })
        };

        let mut at = 0u32;
        if !mt.is_value_type {
            body.push_str("    void* MethodTable;\n");
            at = self.ptr_size;
        }

        let fields = self.collect_instance_fields(mt);
        let has_real_offsets = fields.iter().any(|f| f.offset > 0);
        let mut seen_names = HashSet::new();
        if has_real_offsets {
            let valid: Vec<&ReflectionField> = fields
                .into_iter()
                .filter(|f| f.offset >= at || (mt.is_value_type && f.offset == 0))
                .collect();
            for (i, f) in valid.iter().enumerate() {
                if f.offset < at {
                    continue;
                }
                if f.offset > at {
                    body.push_str(&format!(
                        "    unsigned char _pad_{at:x}[{}];\n",
                        f.offset - at
                    ));
                }
                let mut fname = sanitize_c_ident(&f.name);
                while !seen_names.insert(fname.clone()) {
                    fname.push('_');
                }
                let (c_ty, sz, _is_st) = self.c_type(&f.field_type);
                let next_off = valid.get(i + 1).map(|nf| nf.offset).unwrap_or(target_size);
                let room = if next_off > f.offset {
                    next_off - f.offset
                } else {
                    1
                };
                if sz == 0 || sz > room {
                    body.push_str(&format!("    unsigned char {fname}[{room}];\n"));
                    at = f.offset.saturating_add(room);
                } else {
                    body.push_str(&format!("    {c_ty} {fname};\n"));
                    at = f.offset.saturating_add(sz);
                }
            }
        } else if !fields.is_empty() {
            for (i, f) in fields.iter().enumerate() {
                let mut fname = sanitize_c_ident(&f.name);
                while !seen_names.insert(fname.clone()) {
                    fname.push('_');
                }
                body.push_str(&format!("    void* field_{i}_{fname};\n"));
                at = at.saturating_add(self.ptr_size);
            }
        }

        if target_size > at {
            body.push_str(&format!(
                "    unsigned char _pad_{at:x}[{}];\n",
                target_size - at
            ));
        }
        if body.is_empty() {
            body.push_str("    unsigned char _empty;\n");
        }
        self.structs_buf
            .push_str(&format!("struct {id} {{\n{body}}};\n\n"));
    }

    pub fn prototype_for(
        &mut self,
        declaring_type: &str,
        method_name: &str,
        return_type: &str,
        parameters: &[String],
        is_instance: bool,
        is_shared_generic: bool,
    ) -> String {
        let mut params = Vec::new();
        if is_instance {
            if let Some(owner) = self.by_name.get(self.tables, declaring_type) {
                let id = self.forward(&owner.name);
                params.push(format!("{id}* self"));
            } else {
                params.push("void* self".to_string());
            }
        }

        let ret_sub = substitute_generic(return_type, declaring_type, method_name);
        let (mut ret_c, ret_sz, ret_is_struct) = self.c_type(&ret_sub);
        if ret_is_struct && !is_register_sized(ret_sz) {
            params.push(format!("{ret_c}* retBuf"));
            ret_c.push('*');
        }
        if is_shared_generic {
            params.push("void* genericContext".to_string());
        }
        for (i, p) in parameters.iter().enumerate() {
            let p_sub = substitute_generic(p, declaring_type, method_name);
            let (pc, psz, p_is_struct) = self.c_type(&p_sub);
            if p_is_struct && !is_register_sized(psz) {
                params.push(format!("{pc}* a{}", i + 1));
            } else {
                params.push(format!("{pc} a{}", i + 1));
            }
        }
        format!("{ret_c} __fastcall f({})", params.join(", "))
    }
}

fn substitute_generic(type_name: &str, declaring_type: &str, method_name: &str) -> String {
    if !type_name.contains('!') {
        return type_name.to_string();
    }
    if let Some(rest) = type_name.strip_prefix("!!") {
        if let Ok(idx) = rest.parse::<usize>() {
            let args = extract_generic_args(method_name);
            if let Some(a) = args.get(idx) {
                if !a.starts_with('!') {
                    return a.clone();
                }
            }
        }
        return "void*".to_string();
    }
    if let Some(rest) = type_name.strip_prefix('!') {
        if let Ok(idx) = rest.parse::<usize>() {
            let args = extract_generic_args(declaring_type);
            if let Some(a) = args.get(idx) {
                if !a.starts_with('!') {
                    return a.clone();
                }
            }
        }
        return "void*".to_string();
    }
    type_name.to_string()
}

fn extract_generic_args(name: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in name.char_indices() {
        match ch {
            '<' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            ',' if depth == 1 => {
                args.push(name[start..i].to_string());
                start = i + 1;
            }
            '>' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    args.push(name[start..i].to_string());
                }
            }
            _ => {}
        }
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, va: u64) -> RecoveredMethodTable {
        RecoveredMethodTable {
            va,
            rva: va,
            assembly: "Test".to_string(),
            name: name.into(),
            namespace: "Test".to_string(),
            named: true,
            name_source: "native_format",
            kind: "class",
            element_type: 0x14,
            element_type_name: "Class",
            is_value_type: false,
            flags: 0x5000_0000,
            component_size: 0,
            base_size: 0x28,
            instance_size: 0x20,
            data_size: 0x18,
            hash_code: 0,
            has_pointers: false,
            has_finalizer: false,
            is_generic: false,
            has_dispatch_map: false,
            has_sealed_vtable: false,
            generic_def_mt_va: None,
            related_type_va: 0,
            related_type_name: None,
            interface_vas: Vec::new(),
            interface_impls: Vec::new(),
            derived_type_vas: Vec::new(),
            vtable_slots: Vec::new(),
            sealed_vtable_slots: Vec::new(),
            metadata_token: None,
            typedef_offset: None,
            fields: Vec::new(),
            reflection_methods: Vec::new(),
            properties: Vec::new(),
        }
    }

    #[test]
    fn name_index_preserves_first_duplicate_and_exact_utf8() {
        let tables = [
            record("Test.Éclair", 1),
            record("Test.Éclair", 2),
            record("Test.éclair", 3),
            record("", 4),
        ];
        let names = TypeNameIndex::new(&tables);
        assert_eq!(names.rows.len(), 3);
        assert_eq!(names.get(&tables, "Test.Éclair").unwrap().va, 1);
        assert_eq!(names.get(&tables, "Test.éclair").unwrap().va, 3);
        assert_eq!(names.get(&tables, "").unwrap().va, 4);
        assert!(names.get(&tables, "test.Éclair").is_none());
        assert!(TypeNameIndex::new(&[]).get(&[], "Test.Éclair").is_none());
    }

    #[test]
    fn borrowed_and_owned_indexes_render_the_same_results() {
        let mut tables = [
            record("Test.A", 1),
            record("Test.A", 2),
            record("Test.B", 3),
        ];
        tables[1].is_value_type = true;
        tables[2].related_type_va = 1;
        let names = TypeNameIndex::new(&tables);
        let by_va = HashMap::from([(1, 0), (2, 1), (3, 2)]);
        let mut owned = CTypeBuilder::new(&tables, 8, false);
        let mut shared = CTypeBuilder::indexed(&tables, &names, &by_va, 8, false);
        let render = |builder: &mut CTypeBuilder<'_>| {
            builder.prototype_for(
                "Test.B",
                "Name",
                "Test.A",
                &["Test.A".into(), "Missing".into()],
                true,
                false,
            )
        };
        assert_eq!(render(&mut shared), render(&mut owned));
        assert_eq!(shared.c_type("Test.A"), ("Test_A*".into(), 8, false));
        assert_eq!(
            shared.single_type_decls(&tables[2]),
            owned.single_type_decls(&tables[2])
        );
        let fresh = CTypeBuilder::indexed(&tables, &names, &by_va, 8, false);
        assert!(fresh.forwarded.is_empty());
        assert!(fresh.defined.is_empty());
    }
}
