pub mod catalogue;
pub mod dia;
pub mod llvm_pdb;

use common::{DebugError, Result};
use models::{TypeField, TypeInfo};
use pdb::{AddressMap, FallibleIterator, SymbolData};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::path::Path;

pub async fn call_llvm_pdb(operation: &str, arguments: Value) -> Result<Value> {
    llvm_pdb::dispatch(operation, arguments).await
}

pub async fn call_dia(operation: &str, arguments: Value) -> Result<Value> {
    dia::dispatch(operation, arguments).await
}

fn open_pdb(pdb_path: &str) -> Result<pdb::PDB<'static, File>> {
    if pdb_path.trim().is_empty() || pdb_path.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "pdb_path must be non-empty without NUL".into(),
        });
    }
    let path = Path::new(pdb_path);
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("PDB file not found: {}", pdb_path),
        });
    }
    let file = File::open(path).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to open PDB: {}", e),
    })?;
    pdb::PDB::open(file).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to parse PDB: {}", e),
    })
}

pub fn resolve_type_from_pdb(pdb_path: &str, type_name: &str) -> Result<TypeInfo> {
    if type_name.trim().is_empty() || type_name.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "type_name must be non-empty without NUL".into(),
        });
    }
    let mut pdb = open_pdb(pdb_path)?;

    let type_information = pdb
        .type_information()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB type information: {}", e),
        })?;

    let mut type_finder = type_information.finder();

    let mut iter = type_information.iter();
    while let Some(typ) = iter.next().map_err(|e| DebugError::InvalidParameter {
        message: format!("PDB type iteration error: {}", e),
    })? {
        type_finder.update(&iter);

        match typ.parse() {
            Ok(pdb::TypeData::Class(class))
                if class.name.to_string() == type_name && !class.properties.forward_reference() =>
            {
                let fields = match class.fields {
                    Some(idx) => extract_fields(idx, &type_finder),
                    None => Vec::new(),
                };
                return Ok(TypeInfo {
                    name: type_name.to_string(),
                    size: class.size as u32,
                    type_id: typ.index().0,
                    fields,
                });
            }
            Ok(pdb::TypeData::Union(union))
                if union.name.to_string() == type_name && !union.properties.forward_reference() =>
            {
                let fields = extract_fields(union.fields, &type_finder);
                return Ok(TypeInfo {
                    name: type_name.to_string(),
                    size: union.size as u32,
                    type_id: typ.index().0,
                    fields,
                });
            }
            Ok(pdb::TypeData::Enumeration(enm))
                if enm.name.to_string() == type_name && !enm.properties.forward_reference() =>
            {
                let size = type_size_from_index(enm.underlying_type, &type_finder);
                let fields = extract_enum_variants(enm.fields, &type_finder);
                return Ok(TypeInfo {
                    name: type_name.to_string(),
                    size: size as u32,
                    type_id: typ.index().0,
                    fields,
                });
            }
            _ => {}
        }
    }

    Err(DebugError::InvalidParameter {
        message: format!("Type '{}' not found in PDB {}", type_name, pdb_path),
    })
}

const MAX_FIELD_LIST_CHUNKS: usize = 1024;

fn extract_fields(fields_index: pdb::TypeIndex, finder: &pdb::TypeFinder) -> Vec<TypeField> {
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    let mut current = Some(fields_index);
    while let Some(index) = current {
        if seen.len() >= MAX_FIELD_LIST_CHUNKS || !seen.insert(index) {
            break;
        }
        let Ok(field_type) = finder.find(index) else {
            break;
        };
        let Ok(pdb::TypeData::FieldList(field_list)) = field_type.parse() else {
            break;
        };
        for field in field_list.fields {
            if let pdb::TypeData::Member(member) = field {
                fields.push(TypeField {
                    name: member.name.to_string().into(),
                    offset: member.offset as u32,
                    size: type_size_from_index(member.field_type, finder) as u32,
                    type_name: type_name_from_index(member.field_type, finder),
                });
            }
        }
        current = field_list.continuation;
    }
    fields
}

fn extract_enum_variants(fields_index: pdb::TypeIndex, finder: &pdb::TypeFinder) -> Vec<TypeField> {
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    let mut current = Some(fields_index);
    while let Some(index) = current {
        if seen.len() >= MAX_FIELD_LIST_CHUNKS || !seen.insert(index) {
            break;
        }
        let Ok(field_type) = finder.find(index) else {
            break;
        };
        let Ok(pdb::TypeData::FieldList(field_list)) = field_type.parse() else {
            break;
        };
        for field in field_list.fields {
            if let pdb::TypeData::Enumerate(e) = field {
                fields.push(TypeField {
                    name: e.name.to_string().into(),
                    offset: 0,
                    size: 0,
                    type_name: format!("= {}", e.value),
                });
            }
        }
        current = field_list.continuation;
    }
    fields
}

fn type_name_from_index(index: pdb::TypeIndex, finder: &pdb::TypeFinder) -> String {
    match finder.find(index) {
        Ok(t) => match t.parse() {
            Ok(pdb::TypeData::Primitive(p)) => {
                if p.indirection.is_some() {
                    format!("{:?}*", p.kind)
                } else {
                    format!("{:?}", p.kind)
                }
            }
            Ok(pdb::TypeData::Pointer(_)) => "pointer".to_string(),
            Ok(pdb::TypeData::Array(arr)) => {
                let elem = type_name_from_index(arr.element_type, finder);
                match array_element_count(&arr, finder) {
                    Some(n) => format!("{}[{}]", elem, n),
                    None => format!("{}[]", elem),
                }
            }
            Ok(pdb::TypeData::Class(c)) => c.name.to_string().into(),
            Ok(pdb::TypeData::Union(u)) => u.name.to_string().into(),
            Ok(pdb::TypeData::Enumeration(e)) => e.name.to_string().into(),
            Ok(pdb::TypeData::Modifier(m)) => {
                let inner = type_name_from_index(m.underlying_type, finder);
                if m.constant {
                    format!("const {}", inner)
                } else if m.volatile {
                    format!("volatile {}", inner)
                } else {
                    inner
                }
            }
            _ => "unknown".to_string(),
        },
        Err(_) => "unknown".to_string(),
    }
}

fn array_element_count(arr: &pdb::ArrayType, finder: &pdb::TypeFinder) -> Option<u64> {
    let total = arr.dimensions.last().copied()? as u64;
    let elem = type_size_from_index(arr.element_type, finder);
    total.checked_div(elem)
}

fn type_size_from_index(index: pdb::TypeIndex, finder: &pdb::TypeFinder) -> u64 {
    match finder.find(index) {
        Ok(t) => match t.parse() {
            Ok(pdb::TypeData::Primitive(p)) => primitive_type_size(&p),
            Ok(pdb::TypeData::Pointer(_)) => 8,
            Ok(pdb::TypeData::Array(arr)) => arr.dimensions.last().copied().unwrap_or(0) as u64,
            Ok(pdb::TypeData::Class(c)) => c.size,
            Ok(pdb::TypeData::Union(u)) => u.size,
            Ok(pdb::TypeData::Enumeration(e)) => type_size_from_index(e.underlying_type, finder),
            Ok(pdb::TypeData::Modifier(m)) => type_size_from_index(m.underlying_type, finder),
            _ => 0,
        },
        Err(_) => 0,
    }
}

fn indirection_size(ind: pdb::Indirection) -> u64 {
    match ind {
        pdb::Indirection::Near16 | pdb::Indirection::Far16 | pdb::Indirection::Huge16 => 2,
        pdb::Indirection::Near32 | pdb::Indirection::Far32 => 4,
        pdb::Indirection::Near64 => 8,
        pdb::Indirection::Near128 => 16,
    }
}

fn primitive_kind_size(kind: pdb::PrimitiveKind) -> u64 {
    match kind {
        pdb::PrimitiveKind::Void => 0,
        pdb::PrimitiveKind::Char
        | pdb::PrimitiveKind::UChar
        | pdb::PrimitiveKind::I8
        | pdb::PrimitiveKind::U8
        | pdb::PrimitiveKind::Bool8 => 1,
        pdb::PrimitiveKind::WChar
        | pdb::PrimitiveKind::RChar16
        | pdb::PrimitiveKind::I16
        | pdb::PrimitiveKind::U16
        | pdb::PrimitiveKind::Bool16
        | pdb::PrimitiveKind::Short
        | pdb::PrimitiveKind::UShort
        | pdb::PrimitiveKind::HRESULT => 2,
        pdb::PrimitiveKind::I32
        | pdb::PrimitiveKind::U32
        | pdb::PrimitiveKind::Bool32
        | pdb::PrimitiveKind::Long
        | pdb::PrimitiveKind::ULong
        | pdb::PrimitiveKind::RChar32
        | pdb::PrimitiveKind::F32 => 4,
        pdb::PrimitiveKind::I64
        | pdb::PrimitiveKind::U64
        | pdb::PrimitiveKind::Quad
        | pdb::PrimitiveKind::UQuad
        | pdb::PrimitiveKind::F64
        | pdb::PrimitiveKind::F128
        | pdb::PrimitiveKind::F48
        | pdb::PrimitiveKind::F80 => 8,
        _ => 8,
    }
}

fn primitive_type_size(primitive: &pdb::PrimitiveType) -> u64 {
    match primitive.indirection {
        Some(ind) => indirection_size(ind),
        None => primitive_kind_size(primitive.kind),
    }
}

pub fn list_types_in_pdb(pdb_path: &str) -> Result<Vec<String>> {
    let mut pdb = open_pdb(pdb_path)?;

    let type_information = pdb
        .type_information()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB type information: {}", e),
        })?;

    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut iter = type_information.iter();
    while let Some(typ) = iter.next().map_err(|e| DebugError::InvalidParameter {
        message: format!("PDB type iteration error: {}", e),
    })? {
        match typ.parse() {
            Ok(pdb::TypeData::Class(c)) if !c.properties.forward_reference() => {
                types.insert(c.name.to_string().into());
            }
            Ok(pdb::TypeData::Union(u)) if !u.properties.forward_reference() => {
                types.insert(u.name.to_string().into());
            }
            Ok(pdb::TypeData::Enumeration(e)) if !e.properties.forward_reference() => {
                types.insert(e.name.to_string().into());
            }
            _ => {}
        }
    }

    Ok(types.into_iter().collect())
}

const MAX_PDB_COLLECTION: usize = 100_000;
const MAX_PAGE_LIMIT: usize = 500;

fn validate_limit(limit: usize) -> Result<usize> {
    if limit == 0 || limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
        });
    }
    Ok(limit)
}

fn normalize_filter(raw: Option<&str>) -> Result<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.len() > 512 || value.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "filter/query must contain at most 512 non-NUL bytes".into(),
        });
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_ascii_lowercase()))
    }
}

fn paginate<T>(items: Vec<T>, offset: usize, limit: usize) -> (Vec<T>, usize, bool) {
    let total = items.len();
    let page: Vec<T> = items.into_iter().skip(offset).take(limit).collect();
    let truncated = offset.saturating_add(page.len()) < total;
    (page, total, truncated)
}

fn push_symbol_entry(
    entries: &mut BTreeMap<(u32, String, &'static str), Value>,
    addr_map: &AddressMap<'_>,
    sym: &SymbolData<'_>,
    kind_filter: &str,
    query: Option<&str>,
    module_name: Option<&str>,
) {
    let (kind, offset, name, extra_len, code, function, global) = match sym {
        SymbolData::Public(p) => (
            "public",
            p.offset,
            p.name.to_string(),
            None,
            Some(p.code),
            Some(p.function),
            None,
        ),
        SymbolData::Procedure(p) => (
            "procedure",
            p.offset,
            p.name.to_string(),
            Some(p.len),
            Some(true),
            Some(true),
            Some(p.global),
        ),
        SymbolData::Data(d) => (
            "data",
            d.offset,
            d.name.to_string(),
            None,
            Some(false),
            Some(false),
            Some(d.global),
        ),
        _ => return,
    };
    if kind_filter != "all" && kind_filter != kind {
        return;
    }
    if let Some(q) = query {
        if !name.to_ascii_lowercase().contains(q) {
            return;
        }
    }
    let Some(rva) = offset.to_rva(addr_map) else {
        return;
    };
    let name_owned = name.into_owned();
    let key = (rva.0, name_owned.clone(), kind);
    entries.entry(key).or_insert_with(|| {
        let mut obj = json!({
            "name": name_owned,
            "kind": kind,
            "rva": format!("0x{:x}", rva.0),
            "rva_value": rva.0,
        });
        if let Some(len) = extra_len {
            obj["size"] = json!(len);
        }
        if let Some(is_code) = code {
            obj["code"] = json!(is_code);
        }
        if let Some(is_fn) = function {
            obj["function"] = json!(is_fn);
        }
        if let Some(is_global) = global {
            obj["global"] = json!(is_global);
        }
        if let Some(module) = module_name {
            obj["module"] = json!(module);
        }
        obj
    });
}

pub fn inspect_pdb(pdb_path: &str) -> Result<Value> {
    let mut pdb = open_pdb(pdb_path)?;
    let info = pdb
        .pdb_information()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB info stream: {}", e),
        })?;
    let dbi = pdb
        .debug_information()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB debug info stream: {}", e),
        })?;
    let machine = dbi
        .machine_type()
        .map(|m| m.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let dbi_age = dbi.age();
    let modules = dbi.modules().map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to iterate PDB modules: {}", e),
    })?;
    let module_count = modules.count().map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to advance PDB module iterator: {}", e),
    })?;

    let type_count = match pdb.type_information() {
        Ok(tpi) => {
            let mut count = 0usize;
            let mut it = tpi.iter();
            while let Ok(Some(_)) = it.next() {
                count += 1;
            }
            Some(count)
        }
        Err(_) => None,
    };

    let (mut public_count, mut procedure_count, mut data_count) = (0usize, 0usize, 0usize);
    if let Ok(globals) = pdb.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            match sym.parse() {
                Ok(SymbolData::Public(_)) => public_count += 1,
                Ok(SymbolData::Procedure(_)) => procedure_count += 1,
                Ok(SymbolData::Data(_)) => data_count += 1,
                _ => {}
            }
        }
    }

    let section_count = pdb.sections().ok().flatten().map(|s| s.len());
    Ok(json!({
        "pdb_path": pdb_path,
        "guid": info.guid.to_string(),
        "age": info.age,
        "dbi_age": dbi_age,
        "signature": info.signature,
        "machine": machine,
        "module_count": module_count,
        "type_count": type_count,
        "section_count": section_count,
        "global_symbol_counts": {
            "public": public_count,
            "procedure": procedure_count,
            "data": data_count
        }
    }))
}

pub fn list_modules_in_pdb(
    pdb_path: &str,
    filter: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    let limit = validate_limit(limit)?;
    let filter_norm = normalize_filter(filter)?;
    let mut pdb = open_pdb(pdb_path)?;
    let dbi = pdb
        .debug_information()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB debug info stream: {}", e),
        })?;
    let mut mods = dbi.modules().map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to iterate PDB modules: {}", e),
    })?;
    let mut out = Vec::new();
    while let Some(m) = mods.next().map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to read PDB module: {}", e),
    })? {
        let name = m.module_name().into_owned();
        let obj = m.object_file_name().into_owned();
        if let Some(ref f) = filter_norm {
            if !name.to_ascii_lowercase().contains(f) && !obj.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        out.push(json!({
            "module_name": name,
            "object_file_name": obj
        }));
        if out.len() >= MAX_PDB_COLLECTION {
            break;
        }
    }
    let (modules, total, truncated) = paginate(out, offset, limit);
    Ok(json!({
        "pdb_path": pdb_path,
        "modules": modules,
        "offset": offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

pub fn search_symbols_in_pdb(
    pdb_path: &str,
    query: Option<&str>,
    kind: &str,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    let limit = validate_limit(limit)?;
    let query_norm = normalize_filter(query)?;
    let kind_norm = kind.trim().to_ascii_lowercase();
    if !matches!(kind_norm.as_str(), "all" | "public" | "procedure" | "data") {
        return Err(DebugError::InvalidParameter {
            message: "kind must be 'all', 'public', 'procedure', or 'data'".into(),
        });
    }

    let mut pdb = open_pdb(pdb_path)?;
    let addr_map = pdb
        .address_map()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB address map: {}", e),
        })?;
    let mut entries: BTreeMap<(u32, String, &'static str), Value> = BTreeMap::new();
    let mut capped = false;

    if let Ok(globals) = pdb.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            if let Ok(parsed) = sym.parse() {
                push_symbol_entry(
                    &mut entries,
                    &addr_map,
                    &parsed,
                    &kind_norm,
                    query_norm.as_deref(),
                    None,
                );
                if entries.len() >= MAX_PDB_COLLECTION {
                    capped = true;
                    break;
                }
            }
        }
    }

    if !capped && matches!(kind_norm.as_str(), "all" | "procedure" | "data") {
        if let Ok(dbi) = pdb.debug_information() {
            if let Ok(mut mods) = dbi.modules() {
                'mod_loop: while let Ok(Some(m)) = mods.next() {
                    let mod_name = m.module_name().into_owned();
                    if let Ok(Some(mi)) = pdb.module_info(&m) {
                        if let Ok(mut syms) = mi.symbols() {
                            while let Ok(Some(sym)) = syms.next() {
                                if let Ok(parsed) = sym.parse() {
                                    push_symbol_entry(
                                        &mut entries,
                                        &addr_map,
                                        &parsed,
                                        &kind_norm,
                                        query_norm.as_deref(),
                                        Some(&mod_name),
                                    );
                                    if entries.len() >= MAX_PDB_COLLECTION {
                                        capped = true;
                                        break 'mod_loop;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut items: Vec<Value> = entries
        .into_values()
        .map(|mut item| {
            if let Value::Object(ref mut map) = item {
                map.remove("rva_value");
            }
            item
        })
        .collect();
    let (symbols, total, truncated) = paginate(std::mem::take(&mut items), offset, limit);
    Ok(json!({
        "pdb_path": pdb_path,
        "kind": kind_norm,
        "symbols": symbols,
        "offset": offset,
        "limit": limit,
        "total": total,
        "truncated": truncated,
        "collection_capped": capped
    }))
}

pub fn symbol_at_rva_in_pdb(pdb_path: &str, rva: u64) -> Result<Value> {
    let target_rva = u32::try_from(rva).map_err(|_| DebugError::InvalidParameter {
        message: format!("rva 0x{rva:x} exceeds 32-bit PE RVA range"),
    })?;
    let mut pdb = open_pdb(pdb_path)?;
    let addr_map = pdb
        .address_map()
        .map_err(|e| DebugError::InvalidParameter {
            message: format!("Failed to read PDB address map: {}", e),
        })?;

    struct BestMatch {
        rva: u32,
        name: String,
        kind: &'static str,
        size: Option<u32>,
        module: Option<String>,
    }

    let mut best: Option<BestMatch> = None;
    let mut consider = |sym: &SymbolData<'_>, module_name: Option<&str>| {
        let (kind, offset, name, size) = match sym {
            SymbolData::Procedure(p) => ("procedure", p.offset, p.name.to_string(), Some(p.len)),
            SymbolData::Public(p) => ("public", p.offset, p.name.to_string(), None),
            SymbolData::Data(d) => ("data", d.offset, d.name.to_string(), None),
            _ => return,
        };
        let Some(sym_rva) = offset.to_rva(&addr_map) else {
            return;
        };
        if sym_rva.0 > target_rva {
            return;
        }
        let replace = match &best {
            None => true,
            Some(cur) => {
                sym_rva.0 > cur.rva
                    || (sym_rva.0 == cur.rva && kind == "procedure" && cur.kind != "procedure")
            }
        };
        if replace {
            best = Some(BestMatch {
                rva: sym_rva.0,
                name: name.into_owned(),
                kind,
                size,
                module: module_name.map(str::to_string),
            });
        }
    };

    if let Ok(globals) = pdb.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            if let Ok(parsed) = sym.parse() {
                consider(&parsed, None);
            }
        }
    }
    if let Ok(dbi) = pdb.debug_information() {
        if let Ok(mut mods) = dbi.modules() {
            while let Ok(Some(m)) = mods.next() {
                let mod_name = m.module_name().into_owned();
                if let Ok(Some(mi)) = pdb.module_info(&m) {
                    if let Ok(mut syms) = mi.symbols() {
                        while let Ok(Some(sym)) = syms.next() {
                            if let Ok(parsed) = sym.parse() {
                                consider(&parsed, Some(&mod_name));
                            }
                        }
                    }
                }
            }
        }
    }

    match best {
        Some(hit) => {
            let delta = target_rva - hit.rva;
            let contains = hit.size.map(|sz| delta < sz);
            Ok(json!({
                "pdb_path": pdb_path,
                "rva": format!("0x{target_rva:x}"),
                "found": true,
                "exact": delta == 0,
                "symbol": hit.name,
                "kind": hit.kind,
                "symbol_rva": format!("0x{:x}", hit.rva),
                "offset_from_symbol": delta,
                "symbol_size": hit.size,
                "within_procedure_bounds": contains,
                "module": hit.module
            }))
        }
        None => Ok(json!({
            "pdb_path": pdb_path,
            "rva": format!("0x{target_rva:x}"),
            "found": false
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pdb::{Indirection, PrimitiveKind, PrimitiveType};

    #[test]
    fn pointer_primitives_are_pointer_sized() {
        let void_ptr = PrimitiveType {
            kind: PrimitiveKind::Void,
            indirection: Some(Indirection::Near64),
        };
        let char_ptr = PrimitiveType {
            kind: PrimitiveKind::Char,
            indirection: Some(Indirection::Near64),
        };
        assert_eq!(primitive_type_size(&void_ptr), 8);
        assert_eq!(primitive_type_size(&char_ptr), 8);

        let void_ptr32 = PrimitiveType {
            kind: PrimitiveKind::Void,
            indirection: Some(Indirection::Near32),
        };
        assert_eq!(primitive_type_size(&void_ptr32), 4);
    }

    #[test]
    fn non_pointer_primitives_keep_their_size() {
        let i32v = PrimitiveType {
            kind: PrimitiveKind::I32,
            indirection: None,
        };
        let u64v = PrimitiveType {
            kind: PrimitiveKind::U64,
            indirection: None,
        };
        let void = PrimitiveType {
            kind: PrimitiveKind::Void,
            indirection: None,
        };
        assert_eq!(primitive_type_size(&i32v), 4);
        assert_eq!(primitive_type_size(&u64v), 8);
        assert_eq!(primitive_type_size(&void), 0);
    }

    #[test]
    fn indirection_sizes() {
        assert_eq!(indirection_size(Indirection::Near64), 8);
        assert_eq!(indirection_size(Indirection::Near32), 4);
        assert_eq!(indirection_size(Indirection::Near128), 16);
        assert_eq!(indirection_size(Indirection::Near16), 2);
    }

    #[test]
    fn primitive_kind_sizes() {
        assert_eq!(primitive_kind_size(PrimitiveKind::U8), 1);
        assert_eq!(primitive_kind_size(PrimitiveKind::U16), 2);
        assert_eq!(primitive_kind_size(PrimitiveKind::U32), 4);
        assert_eq!(primitive_kind_size(PrimitiveKind::U64), 8);
        assert_eq!(primitive_kind_size(PrimitiveKind::F32), 4);
        assert_eq!(primitive_kind_size(PrimitiveKind::F64), 8);
    }

    #[test]
    fn symbol_queries_validate_inputs_and_inspect_self_pdb_when_present() {
        assert!(inspect_pdb("Z:\\missing\\no_such_symbols.pdb").is_err());
        assert!(search_symbols_in_pdb("Z:\\missing\\a.pdb", None, "bogus", 0, 10).is_err());
        assert!(list_modules_in_pdb("Z:\\missing\\a.pdb", None, 0, 0).is_err());

        let pdb_path = std::env::current_exe().unwrap().with_extension("pdb");
        if pdb_path.is_file() {
            let p = pdb_path.to_string_lossy().into_owned();
            let info = inspect_pdb(&p).unwrap();
            assert!(info["module_count"].as_u64().unwrap() >= 1);
            let mods = list_modules_in_pdb(&p, None, 0, 10).unwrap();
            assert!(!mods["modules"].as_array().unwrap().is_empty());
            let syms = search_symbols_in_pdb(&p, None, "all", 0, 20).unwrap();
            assert!(!syms["symbols"].as_array().unwrap().is_empty());
            let first_rva = syms["symbols"][0]["rva"].as_str().unwrap();
            let parsed_rva = u64::from_str_radix(first_rva.trim_start_matches("0x"), 16).unwrap();
            let at = symbol_at_rva_in_pdb(&p, parsed_rva).unwrap();
            assert_eq!(at["found"], true);
        }
    }

    #[test]
    fn symbol_catalogue_entries_are_unique_and_partitioned() {
        let mut seen = BTreeSet::new();
        for entry in catalogue::llvm_pdb_entries() {
            assert!(seen.insert(entry.operation));
            let is_export = entry.operation == "export_stream";
            assert_eq!(
                (entry.mutates_state, entry.dispatcher),
                if is_export {
                    (true, catalogue::Dispatcher::Call)
                } else {
                    (false, catalogue::Dispatcher::Read)
                }
            );
            assert!(entry.schema.is_object());
        }
        seen.clear();
        for entry in catalogue::dia_entries() {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert_eq!(entry.dispatcher, catalogue::Dispatcher::Read);
            assert!(entry.schema.is_object());
        }
    }
}
