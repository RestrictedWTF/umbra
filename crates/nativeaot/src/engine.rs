use crate::binary::{BinaryArch, VirtualImage};
use crate::catalogue::{
    NativeAotDisassembleMethodArgs, NativeAotDispatchCellsArgs, NativeAotExportArgs,
    NativeAotFrozenObjectsArgs, NativeAotMethodAtArgs, NativeAotMethodsArgs, NativeAotOpenArgs,
    NativeAotSessionArgs, NativeAotStringsArgs, NativeAotTypeLayoutArgs, NativeAotTypesArgs,
    MAX_QUERY_LIMIT,
};
use crate::ctypes::{sanitize_c_ident, CTypeBuilder, TypeNameIndex};
use crate::dispatch_cells::{parse_dispatch_cells, RecoveredDispatchCell};
use crate::dummy_dll::write_dummy_dlls;
use crate::frozen::{extract_frozen_objects, FrozenObject, FrozenString};
use crate::labels::{AsciiQuery, Labels, Page};
use crate::method_table::{crawl_method_tables, RecoveredMethodTable};
use crate::native_format::{parse_reflection_all, FieldStorage, StaticBlockInfo};
use crate::rehydrate::{rehydrate_or_scan, HydrationResult};
use crate::rtr::{discover_rtr, RtrHeader, RtrSection};
use crate::simd::simd_backend_name;
use crate::stacktrace::parse_stacktrace_methods;
use common::{DebugError, Result};
use disassembler::capstone_engine::disassemble_bytes as capstone_disassemble_bytes;
use disassembler::iced_engine::{analyze_bytes as iced_analyze_bytes, IcedSyntax};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredMethod {
    pub va: u64,
    pub entry_va: Option<u64>,
    pub rva: u64,
    pub entry_rva: Option<u64>,
    pub owning_type: String,
    pub name: String,
    pub full_name: String,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub is_instance: bool,
    pub is_shared_generic: bool,
    pub source: &'static str,
    pub is_hidden: bool,
    pub vtable_slot: Option<usize>,
    pub sealed_slot: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct IdaTypeExport {
    pub name: String,
    pub c_decl: String,
}

#[derive(Clone, Debug)]
pub struct IdaMethodExport {
    pub rva: u64,
    pub c_name: String,
    pub full_name: String,
    pub prototype: String,
    pub comment: String,
}

#[derive(Clone, Debug)]
pub struct IdaStringExport {
    pub rva: u64,
    pub c_name: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct IdaCellExport {
    pub rva: u64,
    pub c_name: String,
    pub comment: String,
}

#[derive(Clone, Debug)]
pub struct IdaHydratedChunk {
    pub rva: u64,
    pub bytes: Vec<u8>,
}

pub type IdaExportScope = (
    Vec<IdaTypeExport>,
    Vec<IdaMethodExport>,
    Vec<IdaStringExport>,
    Vec<IdaCellExport>,
    Option<IdaHydratedChunk>,
);

pub struct NativeAotSession {
    pub session_id: String,
    pub binary: VirtualImage,
    pub rtr: RtrHeader,
    pub sections: Vec<RtrSection>,
    pub hydration: HydrationResult,
    pub simd_backend: &'static str,
    pub reflection_type_count: usize,
    pub invoke_map_count: usize,
    pub field_map_count: usize,
    pub stacktrace_method_count: usize,
    pub pdata_function_count: usize,
    pub object_mt_va: Option<u64>,
    pub string_mt_va: Option<u64>,
    pub method_tables: Vec<RecoveredMethodTable>,
    pub mt_by_va: HashMap<u64, usize>,
    pub methods: Vec<RecoveredMethod>,
    pub method_by_va: HashMap<u64, usize>,
    pub frozen_strings: Vec<FrozenString>,
    pub string_by_va: HashMap<u64, usize>,
    pub frozen_objects: Vec<FrozenObject>,
    pub dispatch_cells: Vec<RecoveredDispatchCell>,
    pub cell_by_va: HashMap<u64, usize>,
    pub statics_info: Vec<StaticBlockInfo>,
    pub static_field_by_va: HashMap<u64, String>,
    pub warnings: Vec<String>,
}

impl NativeAotSession {
    pub fn open(session_id: String, path: &Path, rtr_header: Option<u64>) -> Result<Self> {
        let mut binary = VirtualImage::load_file(path)?;
        let (rtr, sections) = discover_rtr(&binary, rtr_header)?;
        binary.fingerprint.likely_nativeaot = true;
        let hydration = rehydrate_or_scan(&mut binary, &rtr, &sections);
        let refl = parse_reflection_all(&binary, &sections);
        let reflection_type_count = refl.type_map.len();
        let invoke_map_count = refl.invoke_entries.len();
        let field_map_count = refl.field_entries.len();
        let pdata_function_count = binary.function_starts.len();

        let mut extra_seed_mts = refl.instantiation_mts;
        for ie in &refl.invoke_entries {
            extra_seed_mts.push(ie.owner_mt_va);
        }
        for fe in &refl.field_entries {
            extra_seed_mts.push(fe.owner_mt_va);
        }
        for si in &refl.statics_info {
            extra_seed_mts.push(si.mt_va);
        }

        let mut crawl = crawl_method_tables(
            &binary,
            &rtr,
            &hydration,
            &refl.type_map,
            &extra_seed_mts,
            &refl.all_typedef_names,
        );
        drop(extra_seed_mts);
        drop(refl.type_map);
        drop(refl.all_typedef_names);

        let mut static_field_by_va: HashMap<u64, String> = HashMap::new();
        let mut merged_fields_by_mt: HashMap<
            u64,
            HashMap<(usize, String), crate::native_format::ReflectionField>,
        > = HashMap::new();
        for mt in &mut crawl.tables {
            if !mt.fields.is_empty() {
                let entry = merged_fields_by_mt.entry(mt.va).or_default();
                for f in std::mem::take(&mut mt.fields) {
                    let f_off = (f.token & 0x01FF_FFFF) as usize;
                    entry.insert((f_off, f.name.clone()), f);
                }
            }
        }
        for fe in refl.field_entries {
            if fe.static_base_va != 0 {
                static_field_by_va
                    .entry(fe.static_base_va)
                    .or_insert_with(|| {
                        if let Some(&index) = crawl.va_to_index.get(&fe.owner_mt_va) {
                            format!("{}.{}", crawl.tables[index].name, fe.name)
                        } else {
                            format!("MT_{:x}.{}", fe.owner_mt_va, fe.name)
                        }
                    });
            }
            let entry = merged_fields_by_mt.entry(fe.owner_mt_va).or_default();
            let key = (fe.field_offset, fe.name.clone());
            let token = ((crate::native_format::HANDLE_FIELD as u32) << 25)
                | (fe.field_offset as u32 & 0x01FF_FFFF);
            entry.insert(
                key,
                crate::native_format::ReflectionField {
                    name: fe.name,
                    field_type: fe.field_type,
                    flags: fe.flags,
                    storage: fe.storage,
                    offset: fe.offset,
                    static_base_va: fe.static_base_va,
                    token,
                },
            );
        }
        for mt in &mut crawl.tables {
            if let Some(map) = merged_fields_by_mt.remove(&mt.va) {
                let mut list: Vec<_> = map.into_values().collect();
                list.sort_by(|a, b| {
                    (a.storage != FieldStorage::Instance, a.offset, &a.name).cmp(&(
                        b.storage != FieldStorage::Instance,
                        b.offset,
                        &b.name,
                    ))
                });
                mt.fields = list;
            }
        }

        drop(merged_fields_by_mt);
        let st_methods = parse_stacktrace_methods(&binary, &sections);
        let stacktrace_method_count = st_methods.len();

        let mut methods: Vec<RecoveredMethod> = Vec::new();
        let mut method_by_va: HashMap<u64, usize> = HashMap::new();
        let mut name_by_va: HashMap<u64, String> = HashMap::new();

        for ie in refl.invoke_entries {
            let owning_type = crawl
                .va_to_index
                .get(&ie.owner_mt_va)
                .map(|&i| crawl.tables[i].name.clone())
                .unwrap_or_else(|| format!("MT_{:x}", ie.owner_mt_va));
            let full_name = format!("{owning_type}::{}", ie.name);
            name_by_va
                .entry(ie.body_va)
                .or_insert_with(|| full_name.clone());
            name_by_va
                .entry(ie.entry_va)
                .or_insert_with(|| full_name.clone());
            let std::collections::hash_map::Entry::Vacant(entry) = method_by_va.entry(ie.body_va)
            else {
                continue;
            };
            entry.insert(methods.len());
            let entry_opt = (ie.entry_va != ie.body_va).then_some(ie.entry_va);
            methods.push(RecoveredMethod {
                va: ie.body_va,
                entry_va: entry_opt,
                rva: binary.va_to_rva(ie.body_va),
                entry_rva: entry_opt.map(|e| binary.va_to_rva(e)),
                owning_type,
                name: ie.name,
                full_name,
                return_type: ie.return_type,
                parameters: ie.parameters,
                is_instance: ie.is_instance,
                is_shared_generic: ie.is_shared_generic,
                source: "invoke_map",
                is_hidden: false,
                vtable_slot: None,
                sealed_slot: None,
            });
        }

        for m in st_methods {
            name_by_va
                .entry(m.body_va)
                .or_insert_with(|| m.full_name.clone());
            name_by_va
                .entry(m.va)
                .or_insert_with(|| m.full_name.clone());
            let std::collections::hash_map::Entry::Vacant(entry) = method_by_va.entry(m.body_va)
            else {
                continue;
            };
            entry.insert(methods.len());
            let entry_opt = (m.va != m.body_va).then_some(m.va);
            methods.push(RecoveredMethod {
                va: m.body_va,
                entry_va: entry_opt,
                rva: binary.va_to_rva(m.body_va),
                entry_rva: entry_opt.map(|e| binary.va_to_rva(e)),
                owning_type: m.owning_type,
                name: m.name,
                full_name: m.full_name,
                return_type: m.return_type,
                parameters: m.parameters,
                is_instance: m.is_instance,
                is_shared_generic: false,
                source: "stacktrace",
                is_hidden: m.is_hidden,
                vtable_slot: None,
                sealed_slot: None,
            });
        }

        for mt in &mut crawl.tables {
            for slot in &mut mt.vtable_slots {
                if slot.target_va == 0 || !slot.is_code {
                    continue;
                }
                let lookup_va = if slot.body_va != 0 {
                    slot.body_va
                } else {
                    slot.target_va
                };
                if let Some(full) = name_by_va
                    .get(&lookup_va)
                    .or_else(|| name_by_va.get(&slot.target_va))
                {
                    let short = full.rsplit("::").next().unwrap_or(full);
                    if !short.is_empty() {
                        slot.name = short.to_string();
                    }
                    if let Some(&idx) = method_by_va.get(&lookup_va) {
                        if methods[idx].vtable_slot.is_none() {
                            methods[idx].vtable_slot = Some(slot.index);
                        }
                    }
                } else if !method_by_va.contains_key(&lookup_va) && binary.is_exec_va(lookup_va) {
                    let idx = methods.len();
                    method_by_va.insert(lookup_va, idx);
                    let entry_opt = (slot.target_va != lookup_va).then_some(slot.target_va);
                    let full_name = format!("{}::{}", mt.name, slot.name);
                    name_by_va
                        .entry(lookup_va)
                        .or_insert_with(|| full_name.clone());
                    methods.push(RecoveredMethod {
                        va: lookup_va,
                        entry_va: entry_opt,
                        rva: binary.va_to_rva(lookup_va),
                        entry_rva: entry_opt.map(|e| binary.va_to_rva(e)),
                        owning_type: mt.name.clone(),
                        name: slot.name.clone(),
                        full_name,
                        return_type: "System.Void".to_string(),
                        parameters: Vec::new(),
                        is_instance: true,
                        is_shared_generic: false,
                        source: "vtable",
                        is_hidden: false,
                        vtable_slot: Some(slot.index),
                        sealed_slot: None,
                    });
                }
            }

            for slot in &mut mt.sealed_vtable_slots {
                if slot.target_va == 0 || !slot.is_code {
                    continue;
                }
                let lookup_va = if slot.body_va != 0 {
                    slot.body_va
                } else {
                    slot.target_va
                };
                if let Some(full) = name_by_va
                    .get(&lookup_va)
                    .or_else(|| name_by_va.get(&slot.target_va))
                {
                    let short = full.rsplit("::").next().unwrap_or(full);
                    if !short.is_empty() {
                        slot.name = short.to_string();
                    }
                    if let Some(&idx) = method_by_va.get(&lookup_va) {
                        if methods[idx].sealed_slot.is_none() {
                            methods[idx].sealed_slot = Some(slot.index);
                        }
                    }
                } else if !method_by_va.contains_key(&lookup_va) && binary.is_exec_va(lookup_va) {
                    let idx = methods.len();
                    method_by_va.insert(lookup_va, idx);
                    let entry_opt = (slot.target_va != lookup_va).then_some(slot.target_va);
                    let full_name = format!("{}::{}", mt.name, slot.name);
                    name_by_va
                        .entry(lookup_va)
                        .or_insert_with(|| full_name.clone());
                    methods.push(RecoveredMethod {
                        va: lookup_va,
                        entry_va: entry_opt,
                        rva: binary.va_to_rva(lookup_va),
                        entry_rva: entry_opt.map(|e| binary.va_to_rva(e)),
                        owning_type: mt.name.clone(),
                        name: slot.name.clone(),
                        full_name,
                        return_type: "System.Void".to_string(),
                        parameters: Vec::new(),
                        is_instance: true,
                        is_shared_generic: false,
                        source: "sealed_vtable",
                        is_hidden: false,
                        vtable_slot: None,
                        sealed_slot: Some(slot.index),
                    });
                }
            }
        }

        let dispatch_cells = parse_dispatch_cells(&binary, &sections, &crawl, &name_by_va);
        drop(name_by_va);
        let mut cell_by_va = HashMap::with_capacity(dispatch_cells.len());
        for (i, c) in dispatch_cells.iter().enumerate() {
            cell_by_va.insert(c.va, i);
        }

        methods.sort_unstable_by_key(|m| m.va);
        method_by_va.clear();
        for (i, m) in methods.iter().enumerate() {
            method_by_va.insert(m.va, i);
        }

        let frozen = extract_frozen_objects(&binary, &sections, &hydration, &crawl);
        let mut string_by_va = HashMap::with_capacity(frozen.strings.len());
        for (i, s) in frozen.strings.iter().enumerate() {
            string_by_va.insert(s.va, i);
        }

        let mut warnings = hydration.warnings.clone();
        warnings.extend(crawl.warnings);

        Ok(Self {
            session_id,
            binary,
            rtr,
            sections,
            hydration,
            simd_backend: simd_backend_name(),
            reflection_type_count,
            invoke_map_count,
            field_map_count,
            stacktrace_method_count,
            pdata_function_count,
            object_mt_va: crawl.object_mt_va,
            string_mt_va: crawl.string_mt_va,
            method_tables: crawl.tables,
            mt_by_va: crawl.va_to_index,
            methods,
            method_by_va,
            frozen_strings: frozen.strings,
            string_by_va,
            frozen_objects: frozen.objects,
            dispatch_cells,
            cell_by_va,
            statics_info: refl.statics_info,
            static_field_by_va,
            warnings,
        })
    }

    pub fn summary_json(&self) -> Value {
        let named_types = self.method_tables.iter().filter(|t| t.named).count();
        json!({
            "session_id": self.session_id,
            "path": self.binary.path,
            "format": self.binary.format.as_str(),
            "arch": self.binary.arch.as_str(),
            "image_base": format!("0x{:x}", self.binary.image_base),
            "sha256": self.binary.sha256,
            "file_size": self.binary.file_size,
            "simd_backend": self.simd_backend,
            "fingerprint": self.binary.fingerprint,
            "rtr_version": format!("{}.{}", self.rtr.major_version, self.rtr.minor_version),
            "rtr_layout": self.rtr.layout,
            "hydration_mode": self.hydration.mode,
            "hydrated_size": self.hydration.hydrated_size,
            "method_table_count": self.method_tables.len(),
            "named_type_count": named_types,
            "method_count": self.methods.len(),
            "invoke_map_count": self.invoke_map_count,
            "field_map_count": self.field_map_count,
            "dispatch_cell_count": self.dispatch_cells.len(),
            "frozen_string_count": self.frozen_strings.len(),
            "frozen_object_count": self.frozen_objects.len(),
        })
    }

    pub fn inspect_json(&self) -> Value {
        let named_types = self.method_tables.iter().filter(|t| t.named).count();
        let sections: Vec<Value> = self
            .sections
            .iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "name": s.name,
                    "flags_or_size": s.flags_or_size,
                    "start": format!("0x{:x}", s.start),
                    "end": format!("0x{:x}", s.end),
                    "length": s.len(),
                })
            })
            .collect();
        json!({
            "session_id": self.session_id,
            "path": self.binary.path,
            "format": self.binary.format.as_str(),
            "arch": self.binary.arch.as_str(),
            "ptr_size": self.binary.ptr_size,
            "image_base": format!("0x{:x}", self.binary.image_base),
            "sha256": self.binary.sha256,
            "file_size": self.binary.file_size,
            "simd_backend": self.simd_backend,
            "fingerprint": self.binary.fingerprint,
            "rtr": {
                "va": format!("0x{:x}", self.rtr.va),
                "major_version": self.rtr.major_version,
                "minor_version": self.rtr.minor_version,
                "flags": self.rtr.flags,
                "section_count": self.rtr.section_count,
                "entry_size": self.rtr.entry_size,
                "entry_type": self.rtr.entry_type,
                "layout": self.rtr.layout,
                "discovery": self.rtr.discovery,
            },
            "sections": sections,
            "hydration": {
                "mode": self.hydration.mode,
                "hydration_base": self.hydration.hydration_base.map(|v| format!("0x{v:x}")),
                "hydrated_size": self.hydration.hydrated_size,
                "command_count": self.hydration.command_count,
                "pointer_count": self.hydration.pointer_count,
                "scan_range": [
                    format!("0x{:x}", self.hydration.scan_range.0),
                    format!("0x{:x}", self.hydration.scan_range.1),
                ],
            },
            "counts": {
                "method_tables": self.method_tables.len(),
                "named_types": named_types,
                "reflection_type_map_entries": self.reflection_type_count,
                "invoke_map_entries": self.invoke_map_count,
                "field_map_entries": self.field_map_count,
                "stacktrace_methods": self.stacktrace_method_count,
                "pdata_functions": self.pdata_function_count,
                "methods_total": self.methods.len(),
                "dispatch_cells": self.dispatch_cells.len(),
                "statics_info": self.statics_info.len(),
                "frozen_strings": self.frozen_strings.len(),
                "frozen_objects": self.frozen_objects.len(),
            },
            "anchors": {
                "system_object_mt": self.object_mt_va.map(|v| format!("0x{v:x}")),
                "system_string_mt": self.string_mt_va.map(|v| format!("0x{v:x}")),
            },
            "warnings": self.warnings,
        })
    }

    pub fn c_structs_for(&self, mt: &RecoveredMethodTable) -> String {
        let mut builder = CTypeBuilder::new(
            &self.method_tables,
            self.binary.ptr_size,
            self.rtr.major_version <= 8,
        );
        builder.single_type_decls(mt)
    }

    pub fn collect_ida_scope(
        &self,
        type_query: Option<&str>,
        method_query: Option<&str>,
        apply_hydrated_bytes: bool,
        max_types: usize,
        max_methods: usize,
        max_strings: usize,
    ) -> IdaExportScope {
        let tq = type_query.map(|s| s.to_ascii_lowercase());
        let mq = method_query.map(|s| s.to_ascii_lowercase());
        let mut cbuilder = CTypeBuilder::new(
            &self.method_tables,
            self.binary.ptr_size,
            self.rtr.major_version <= 8,
        );

        let mut types = Vec::new();
        let mut seen_type_names = HashSet::new();
        for mt in &self.method_tables {
            if types.len() >= max_types {
                break;
            }
            if let Some(ref q) = tq {
                if !mt.name.to_ascii_lowercase().contains(q) {
                    continue;
                }
            }
            let safe = sanitize_c_ident(&mt.name);
            if !seen_type_names.insert(safe) {
                continue;
            }
            let mut single = CTypeBuilder::new(
                &self.method_tables,
                self.binary.ptr_size,
                self.rtr.major_version <= 8,
            );
            types.push(IdaTypeExport {
                name: mt.name.clone(),
                c_decl: single.single_type_decls(mt),
            });
        }

        let mut methods = Vec::new();
        let mut seen_rvas = HashSet::new();
        for m in &self.methods {
            if methods.len() >= max_methods {
                break;
            }
            if let Some(ref q) = mq {
                if !m.full_name.to_ascii_lowercase().contains(q) {
                    continue;
                }
            }
            if !seen_rvas.insert(m.rva) {
                continue;
            }
            let proto = cbuilder.prototype_for(
                &m.owning_type,
                &m.name,
                &m.return_type,
                &m.parameters,
                m.is_instance,
                m.is_shared_generic,
            );
            methods.push(IdaMethodExport {
                rva: m.rva,
                c_name: sanitize_c_ident(&m.full_name),
                full_name: m.full_name.clone(),
                prototype: proto,
                comment: format!("NativeAOT {} ({})", m.full_name, m.source),
            });
        }

        let mut strings = Vec::new();
        for (i, s) in self.frozen_strings.iter().take(max_strings).enumerate() {
            let preview: String = s
                .value
                .chars()
                .take(24)
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            strings.push(IdaStringExport {
                rva: s.rva,
                c_name: format!("dn_str_{i}_{preview}"),
                value: s.value.clone(),
            });
        }

        let mut cells = Vec::new();
        for (i, c) in self.dispatch_cells.iter().take(max_methods).enumerate() {
            let label = match c.method_name {
                Some(ref mn) => format!(
                    "cell_{}_{}",
                    sanitize_c_ident(&c.interface_name),
                    sanitize_c_ident(mn)
                ),
                None => format!(
                    "cell_{}_slot{}_{i}",
                    sanitize_c_ident(&c.interface_name),
                    c.slot
                ),
            };
            cells.push(IdaCellExport {
                rva: c.rva,
                c_name: label,
                comment: match c.method_name {
                    Some(ref mn) => format!(
                        "DispatchCell {}::{} (slot {})",
                        c.interface_name, mn, c.slot
                    ),
                    None => format!("DispatchCell {} slot {}", c.interface_name, c.slot),
                },
            });
        }

        let hydrated_chunk = if apply_hydrated_bytes {
            if let Some(base) = self.hydration.hydration_base {
                let sz = self.hydration.hydrated_size;
                if sz > 0 {
                    self.binary.read_bytes(base, sz).map(|b| IdaHydratedChunk {
                        rva: self.binary.va_to_rva(base),
                        bytes: b.to_vec(),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        (types, methods, strings, cells, hydrated_chunk)
    }

    fn resolve_target_annotation(&self, target_va: u64) -> Option<String> {
        if let Some(&idx) = self.string_by_va.get(&target_va) {
            let s = &self.frozen_strings[idx];
            let preview: String = s.value.chars().take(64).collect();
            return Some(format!("string: {:?}", preview));
        }
        if let Some(&idx) = self.cell_by_va.get(&target_va) {
            let c = &self.dispatch_cells[idx];
            return Some(match c.method_name {
                Some(ref mn) => format!("cell: {}::{}", c.interface_name, mn),
                None => format!("cell: {}[slot {}]", c.interface_name, c.slot),
            });
        }
        if let Some(sf) = self.static_field_by_va.get(&target_va) {
            return Some(format!("static: {sf}"));
        }
        if let Some(&idx) = self.mt_by_va.get(&target_va) {
            let mt = &self.method_tables[idx];
            return Some(format!("mt: {}", mt.name));
        }
        if let Some(&idx) = self.method_by_va.get(&target_va) {
            let m = &self.methods[idx];
            return Some(format!("fn: {}", m.full_name));
        }
        None
    }

    fn lookup_method_at(&self, va: u64) -> Option<(usize, u64)> {
        if self.methods.is_empty() {
            return None;
        }
        let pos = self.methods.partition_point(|m| m.va <= va);
        if pos == 0 {
            return None;
        }
        let idx = pos - 1;
        let offset = va.saturating_sub(self.methods[idx].va);
        Some((idx, offset))
    }

    fn next_method_va(&self, start_va: u64) -> Option<u64> {
        let pos = self.methods.partition_point(|m| m.va <= start_va);
        self.methods.get(pos).map(|m| m.va)
    }
}

struct SessionData {
    session: Arc<NativeAotSession>,
    names: OnceLock<TypeNameIndex>,
    types: Labels,
    methods: Labels,
    strings: Labels,
}

impl SessionData {
    fn new(session: NativeAotSession) -> Self {
        Self {
            session: Arc::new(session),
            names: OnceLock::new(),
            types: Labels::default(),
            methods: Labels::default(),
            strings: Labels::default(),
        }
    }

    fn names(&self) -> &TypeNameIndex {
        self.names
            .get_or_init(|| TypeNameIndex::new(&self.session.method_tables))
    }

    fn builder(&self) -> CTypeBuilder<'_> {
        CTypeBuilder::indexed(
            &self.session.method_tables,
            self.names(),
            &self.session.mt_by_va,
            self.session.binary.ptr_size,
            self.session.rtr.major_version <= 8,
        )
    }

    fn find_type(&self, name: &str) -> Option<&RecoveredMethodTable> {
        let tables = &self.session.method_tables;
        let needle = name.trim();
        self.names().get(tables, needle).or_else(|| {
            let query = AsciiQuery::new(needle);
            let mut first = None;
            for mt in tables {
                if mt.name.eq_ignore_ascii_case(needle) {
                    return Some(mt);
                }
                if first.is_none() && query.as_ref().is_none_or(|q| q.matches(&mt.name)) {
                    first = Some(mt);
                }
            }
            first
        })
    }
}

impl<T> Page<'_, T> {
    fn render(self, key: &str, row: impl FnMut(&T) -> Value) -> Value {
        let mut reply = json!({
            "total_matches": self.total,
            "offset": self.offset,
            "limit": self.limit,
        });
        reply[key] = Value::Array(self.items.into_iter().map(row).collect());
        reply
    }
}

pub struct NativeAotManager {
    sessions: RwLock<HashMap<String, Arc<SessionData>>>,
    next_id: AtomicU64,
}

impl Default for NativeAotManager {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }
}

impl NativeAotManager {
    pub fn get_session(&self, session_id: &str) -> Result<Arc<NativeAotSession>> {
        Ok(Arc::clone(&self.data(session_id)?.session))
    }

    fn data(&self, session_id: &str) -> Result<Arc<SessionData>> {
        let map = self.sessions.read().map_err(|_| DebugError::Target {
            message: "NativeAOT session lock poisoned".to_string(),
        })?;
        map.get(session_id)
            .cloned()
            .ok_or_else(|| DebugError::SessionNotFound {
                id: session_id.to_string(),
            })
    }

    pub async fn dispatch(&self, operation: &str, arguments: Value) -> Result<Value> {
        match operation {
            "open" => {
                let args: NativeAotOpenArgs = serde_json::from_value(arguments)?;
                let path = Path::new(&args.path).to_path_buf();
                if !path.is_file() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("Binary file not found: {}", args.path),
                    });
                }
                let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
                let session_id = format!("naot-{id_num}");
                let rtr_override = args.rtr_header.map(|a| a.0);
                let sid_clone = session_id.clone();
                let session = tokio::task::spawn_blocking(move || {
                    NativeAotSession::open(sid_clone, &path, rtr_override)
                })
                .await
                .map_err(|e| DebugError::Target {
                    message: format!("NativeAOT open task failed: {e}"),
                })??;
                let inspect = session.inspect_json();
                let mut map = self.sessions.write().map_err(|_| DebugError::Target {
                    message: "NativeAOT session lock poisoned".to_string(),
                })?;
                map.insert(session_id, Arc::new(SessionData::new(session)));
                Ok(inspect)
            }
            "sessions" => {
                let map = self.sessions.read().map_err(|_| DebugError::Target {
                    message: "NativeAOT session lock poisoned".to_string(),
                })?;
                let mut sessions: Vec<_> = map.values().map(|s| Arc::clone(&s.session)).collect();
                drop(map);
                sessions.sort_unstable_by(|a, b| a.session_id.cmp(&b.session_id));
                let items: Vec<_> = sessions.iter().map(|s| s.summary_json()).collect();
                Ok(json!({ "count": items.len(), "sessions": items }))
            }
            "close" => {
                let args: NativeAotSessionArgs = serde_json::from_value(arguments)?;
                let mut map = self.sessions.write().map_err(|_| DebugError::Target {
                    message: "NativeAOT session lock poisoned".to_string(),
                })?;
                let removed = map.remove(&args.session_id);
                drop(map);
                if removed.is_none() {
                    return Err(DebugError::SessionNotFound {
                        id: args.session_id,
                    });
                }
                Ok(json!({ "closed": true, "session_id": args.session_id }))
            }
            "inspect" => {
                let args: NativeAotSessionArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                Ok(session.inspect_json())
            }
            "types" => {
                let args: NativeAotTypesArgs = serde_json::from_value(arguments)?;
                let data = self.data(&args.session_id)?;
                let session = &data.session;
                let limit = args.limit.clamp(1, MAX_QUERY_LIMIT);
                let kind = args.kind.as_deref().map(str::to_ascii_lowercase);
                let base = args.base_type.as_deref().and_then(AsciiQuery::new);
                let filtered = args.named_only
                    || args.has_vtable.is_some()
                    || kind.is_some()
                    || base.is_some();
                let page = data.types.page(
                    &session.method_tables,
                    |mt| &mt.name,
                    args.query.as_deref(),
                    filtered.then_some(|mt: &RecoveredMethodTable| {
                        (!args.named_only || mt.named)
                            && args
                                .has_vtable
                                .is_none_or(|has| mt.vtable_slots.is_empty() != has)
                            && kind.as_ref().is_none_or(|k| {
                                mt.kind == k.as_str()
                                    || mt.element_type_name.eq_ignore_ascii_case(k)
                            })
                            && base.as_ref().is_none_or(|q| {
                                q.matches(mt.related_type_name.as_deref().unwrap_or_default())
                            })
                    }),
                    args.offset,
                    limit,
                );
                Ok(page.render("types", |mt| {
                    json!({
                        "mt_address": format!("0x{:x}", mt.va),
                        "rva": format!("0x{:x}", mt.rva),
                        "assembly": mt.assembly,
                        "name": mt.name,
                        "named": mt.named,
                        "name_source": mt.name_source,
                        "kind": mt.kind,
                        "element_type": mt.element_type_name,
                        "is_value_type": mt.is_value_type,
                        "base_size": mt.base_size,
                        "instance_size": mt.instance_size,
                        "base_type": mt.related_type_name,
                        "vtable_count": mt.vtable_slots.len(),
                        "sealed_vtable_count": mt.sealed_vtable_slots.len(),
                        "interface_count": mt.interface_vas.len(),
                        "derived_count": mt.derived_type_vas.len(),
                        "field_count": mt.fields.len(),
                    })
                }))
            }
            "type_layout" => {
                let args: NativeAotTypeLayoutArgs = serde_json::from_value(arguments)?;
                let data = self.data(&args.session_id)?;
                let session = &data.session;
                let mt = if let Some(addr) = args.mt_address {
                    session
                        .mt_by_va
                        .get(&addr.0)
                        .map(|&i| &session.method_tables[i])
                } else if let Some(ref name) = args.name {
                    data.find_type(name)
                } else {
                    return Err(DebugError::InvalidParameter {
                        message: "Provide either name or mt_address".to_string(),
                    });
                };

                let Some(mt) = mt else {
                    return Err(DebugError::InvalidParameter {
                        message: "MethodTable not found in session".to_string(),
                    });
                };

                let interfaces: Vec<Value> = mt
                    .interface_vas
                    .iter()
                    .map(|&va| {
                        let name = session
                            .mt_by_va
                            .get(&va)
                            .map(|&i| session.method_tables[i].name.clone());
                        json!({ "mt_address": format!("0x{va:x}"), "name": name })
                    })
                    .collect();
                let derived: Vec<Value> = mt
                    .derived_type_vas
                    .iter()
                    .take(100)
                    .map(|&va| {
                        let name = session
                            .mt_by_va
                            .get(&va)
                            .map(|&i| session.method_tables[i].name.clone());
                        json!({ "mt_address": format!("0x{va:x}"), "name": name })
                    })
                    .collect();
                let vtable: Vec<Value> = mt
                    .vtable_slots
                    .iter()
                    .map(|s| {
                        json!({
                            "index": s.index,
                            "name": s.name,
                            "status": s.status,
                            "is_code": s.is_code,
                            "target_va": format!("0x{:x}", s.target_va),
                            "body_va": format!("0x{:x}", s.body_va),
                            "target_rva": format!("0x{:x}", s.target_rva),
                        })
                    })
                    .collect();
                let sealed_vtable: Vec<Value> = mt
                    .sealed_vtable_slots
                    .iter()
                    .map(|s| {
                        json!({
                            "index": s.index,
                            "name": s.name,
                            "is_code": s.is_code,
                            "target_va": format!("0x{:x}", s.target_va),
                            "body_va": format!("0x{:x}", s.body_va),
                            "target_rva": format!("0x{:x}", s.target_rva),
                        })
                    })
                    .collect();
                Ok(json!({
                    "mt_address": format!("0x{:x}", mt.va),
                    "rva": format!("0x{:x}", mt.rva),
                    "assembly": mt.assembly,
                    "name": mt.name,
                    "namespace": mt.namespace,
                    "named": mt.named,
                    "name_source": mt.name_source,
                    "kind": mt.kind,
                    "element_type": mt.element_type_name,
                    "is_value_type": mt.is_value_type,
                    "flags": format!("0x{:08x}", mt.flags),
                    "component_size": mt.component_size,
                    "base_size": mt.base_size,
                    "instance_size": mt.instance_size,
                    "data_size": mt.data_size,
                    "has_pointers": mt.has_pointers,
                    "has_finalizer": mt.has_finalizer,
                    "is_generic": mt.is_generic,
                    "has_dispatch_map": mt.has_dispatch_map,
                    "has_sealed_vtable": mt.has_sealed_vtable,
                    "metadata_token": mt.metadata_token.map(|t| format!("0x{t:08x}")),
                    "base_type": mt.related_type_name,
                    "base_type_va": (mt.related_type_va != 0).then(|| format!("0x{:x}", mt.related_type_va)),
                    "interfaces": interfaces,
                    "derived_types": derived,
                    "derived_total": mt.derived_type_vas.len(),
                    "vtable": vtable,
                    "sealed_vtable": sealed_vtable,
                    "fields": mt.fields,
                    "reflection_methods": mt.reflection_methods,
                    "properties": mt.properties,
                    "c_structs": data.builder().single_type_decls(mt),
                }))
            }
            "methods" => {
                let args: NativeAotMethodsArgs = serde_json::from_value(arguments)?;
                let data = self.data(&args.session_id)?;
                let session = &data.session;
                let limit = args.limit.clamp(1, MAX_QUERY_LIMIT);
                let owner = args.type_name.as_deref().and_then(AsciiQuery::new);
                let source = args.source.as_deref().map(str::to_ascii_lowercase);
                let page = data.methods.page(
                    &session.methods,
                    |m| &m.full_name,
                    args.query
                        .as_deref()
                        .filter(|q| !q.is_empty())
                        .or(args.type_name.as_deref()),
                    (source.is_some() || owner.is_some()).then_some(|m: &RecoveredMethod| {
                        source.as_ref().is_none_or(|s| m.source == s.as_str())
                            && owner.as_ref().is_none_or(|q| q.matches(&m.owning_type))
                    }),
                    args.offset,
                    limit,
                );
                let mut builder = None;
                Ok(page.render("methods", |m| {
                    let cbuilder = builder.get_or_insert_with(|| data.builder());
                    let proto = cbuilder.prototype_for(
                        &m.owning_type,
                        &m.name,
                        &m.return_type,
                        &m.parameters,
                        m.is_instance,
                        m.is_shared_generic,
                    );
                    json!({
                        "va": format!("0x{:x}", m.va),
                        "entry_va": m.entry_va.map(|v| format!("0x{v:x}")),
                        "rva": format!("0x{:x}", m.rva),
                        "entry_rva": m.entry_rva.map(|v| format!("0x{v:x}")),
                        "owning_type": m.owning_type,
                        "name": m.name,
                        "full_name": m.full_name,
                        "return_type": m.return_type,
                        "parameters": m.parameters,
                        "is_instance": m.is_instance,
                        "is_shared_generic": m.is_shared_generic,
                        "prototype": proto,
                        "source": m.source,
                        "is_hidden": m.is_hidden,
                        "vtable_slot": m.vtable_slot,
                        "sealed_slot": m.sealed_slot,
                    })
                }))
            }
            "method_at" => {
                let args: NativeAotMethodAtArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                let va = match args.from.trim().to_ascii_lowercase().as_str() {
                    "va" => args.address.0,
                    "rva" => session.binary.rva_to_va(args.address.0),
                    "file_offset" => session
                        .binary
                        .file_offset_to_va(args.address.0)
                        .ok_or_else(|| DebugError::InvalidParameter {
                            message: format!(
                                "File offset 0x{:x} does not map to a loaded section",
                                args.address.0
                            ),
                        })?,
                    other => {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Unsupported from mode '{other}'; expected va, rva, or file_offset"
                            ),
                        });
                    }
                };
                match session.lookup_method_at(va) {
                    Some((idx, offset)) => {
                        let m = &session.methods[idx];
                        Ok(json!({
                            "query_va": format!("0x{va:x}"),
                            "found": true,
                            "va": format!("0x{:x}", m.va),
                            "rva": format!("0x{:x}", m.rva),
                            "offset": offset,
                            "owning_type": m.owning_type,
                            "name": m.name,
                            "full_name": m.full_name,
                            "source": m.source,
                            "vtable_slot": m.vtable_slot,
                            "sealed_slot": m.sealed_slot,
                        }))
                    }
                    None => Ok(json!({
                        "query_va": format!("0x{va:x}"),
                        "found": false,
                    })),
                }
            }
            "strings" => {
                let args: NativeAotStringsArgs = serde_json::from_value(arguments)?;
                let data = self.data(&args.session_id)?;
                let session = &data.session;
                let limit = args.limit.clamp(1, MAX_QUERY_LIMIT);
                let page = data.strings.page(
                    &session.frozen_strings,
                    |s| &s.value,
                    args.query.as_deref(),
                    (args.min_len > 0).then_some(|s: &FrozenString| s.length >= args.min_len),
                    args.offset,
                    limit,
                );
                Ok(page.render("strings", |s| {
                    json!({
                        "va": format!("0x{:x}", s.va),
                        "rva": format!("0x{:x}", s.rva),
                        "length": s.length,
                        "value": s.value,
                    })
                }))
            }
            "frozen_objects" => {
                let args: NativeAotFrozenObjectsArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                let limit = args.limit.clamp(1, MAX_QUERY_LIMIT);
                let kind = args.kind.as_deref().map(str::to_ascii_lowercase);
                let query = args.type_query.as_deref().and_then(AsciiQuery::new);
                let page = Page::scan(
                    &session.frozen_objects,
                    (kind.is_some() || query.is_some()).then_some(|o: &FrozenObject| {
                        kind.as_ref().is_none_or(|k| o.kind == k.as_str())
                            && query.as_ref().is_none_or(|q| q.matches(&o.type_name))
                    }),
                    args.offset,
                    limit,
                );
                Ok(page.render("objects", |o| {
                    json!({
                        "kind": o.kind,
                        "va": format!("0x{:x}", o.va),
                        "rva": format!("0x{:x}", o.rva),
                        "mt_va": format!("0x{:x}", o.mt_va),
                        "type_name": o.type_name,
                        "array_length": o.array_length,
                        "base_size": o.base_size,
                    })
                }))
            }
            "dispatch_cells" => {
                let args: NativeAotDispatchCellsArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                let limit = args.limit.clamp(1, MAX_QUERY_LIMIT);
                let kind = args.kind.as_deref().map(str::to_ascii_lowercase);
                let query = args.query.as_deref().and_then(AsciiQuery::new);
                let page = Page::scan(
                    &session.dispatch_cells,
                    (kind.is_some() || query.is_some()).then_some(|c: &RecoveredDispatchCell| {
                        kind.as_ref().is_none_or(|k| c.kind == k.as_str())
                            && query.as_ref().is_none_or(|q| {
                                q.matches(&c.interface_name)
                                    || c.method_name.as_deref().is_some_and(|name| q.matches(name))
                            })
                    }),
                    args.offset,
                    limit,
                );
                Ok(page.render("cells", |c| {
                    json!({
                        "va": format!("0x{:x}", c.va),
                        "rva": format!("0x{:x}", c.rva),
                        "kind": c.kind,
                        "interface_mt_va": format!("0x{:x}", c.interface_mt_va),
                        "interface_name": c.interface_name,
                        "slot": c.slot,
                        "method_name": c.method_name,
                    })
                }))
            }
            "disassemble_method" => {
                let args: NativeAotDisassembleMethodArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                let (start_va, resolved_name) = if let Some(addr) = args.address {
                    let body = session.binary.follow_stubs(addr.0);
                    let name = session
                        .method_by_va
                        .get(&body)
                        .or_else(|| session.method_by_va.get(&addr.0))
                        .map(|&i| session.methods[i].full_name.clone());
                    (addr.0, name)
                } else if let Some(ref name) = args.name {
                    let needle = name.trim();
                    let lower = needle.to_ascii_lowercase();
                    let found = session
                        .methods
                        .iter()
                        .find(|m| m.full_name == needle)
                        .or_else(|| {
                            session
                                .methods
                                .iter()
                                .find(|m| m.full_name.to_ascii_lowercase() == lower)
                        })
                        .or_else(|| {
                            session
                                .methods
                                .iter()
                                .find(|m| m.full_name.to_ascii_lowercase().contains(&lower))
                        })
                        .ok_or_else(|| DebugError::InvalidParameter {
                            message: format!("Method '{needle}' not found in session"),
                        })?;
                    (found.va, Some(found.full_name.clone()))
                } else {
                    return Err(DebugError::InvalidParameter {
                        message: "Provide either name or address".to_string(),
                    });
                };

                let pdata_end = session.binary.function_end_va(start_va);
                let next_va = pdata_end.or_else(|| session.next_method_va(start_va));
                let max_bytes = args.max_bytes.clamp(1, 65_536);
                let bounded_len = match next_va {
                    Some(nv) if nv > start_va => ((nv - start_va) as usize).min(max_bytes),
                    _ => max_bytes,
                };
                let bytes = session
                    .binary
                    .read_bytes(start_va, bounded_len)
                    .ok_or_else(|| DebugError::InvalidParameter {
                        message: format!("Address 0x{start_va:x} is not readable in image"),
                    })?;
                let max_insns = args.max_instructions.clamp(1, 2_000);

                match session.binary.arch {
                    BinaryArch::X64 | BinaryArch::X86 => {
                        let bitness = if session.binary.arch == BinaryArch::X64 {
                            64
                        } else {
                            32
                        };
                        let analysis = iced_analyze_bytes(
                            bytes,
                            start_va,
                            bitness,
                            IcedSyntax::Intel,
                            max_insns,
                            false,
                            true,
                        )?;
                        let insns: Vec<Value> = analysis
                            .instructions
                            .iter()
                            .map(|insn| {
                                let mut ann = None;
                                if let Some(rip) = insn.ip_rel_target {
                                    ann = session.resolve_target_annotation(rip.0);
                                }
                                if ann.is_none() {
                                    if let Some(br) = insn.branch_target {
                                        ann = session.resolve_target_annotation(br.0);
                                    }
                                }
                                json!({
                                    "address": format!("0x{:x}", insn.address.0),
                                    "hex": insn.hex,
                                    "text": insn.text,
                                    "flow_control": insn.flow_control,
                                    "ip_rel_target": insn.ip_rel_target.map(|a| format!("0x{:x}", a.0)),
                                    "branch_target": insn.branch_target.map(|a| format!("0x{:x}", a.0)),
                                    "annotation": ann,
                                })
                            })
                            .collect();
                        Ok(json!({
                            "method": resolved_name,
                            "start_va": format!("0x{start_va:x}"),
                            "start_rva": format!("0x{:x}", session.binary.va_to_rva(start_va)),
                            "bound_source": if pdata_end.is_some() { "pdata" } else { "next_method" },
                            "next_method_va": next_va.map(|v| format!("0x{v:x}")),
                            "decoder": "iced-x86",
                            "bytes_decoded": analysis.bytes_decoded,
                            "stopped_at_ret": analysis.stopped_at_ret,
                            "instructions": insns,
                        }))
                    }
                    BinaryArch::Arm64 => {
                        let dis = capstone_disassemble_bytes(
                            bytes, start_va, "arm64", None, max_insns, false, true,
                        )?;
                        let insns: Vec<Value> = dis
                            .instructions
                            .iter()
                            .map(|insn| {
                                json!({
                                    "address": format!("0x{:x}", insn.address.0),
                                    "hex": insn.hex,
                                    "text": format!("{} {}", insn.mnemonic, insn.operands).trim().to_string(),
                                })
                            })
                            .collect();
                        Ok(json!({
                            "method": resolved_name,
                            "start_va": format!("0x{start_va:x}"),
                            "start_rva": format!("0x{:x}", session.binary.va_to_rva(start_va)),
                            "bound_source": "next_method",
                            "next_method_va": next_va.map(|v| format!("0x{v:x}")),
                            "decoder": "capstone",
                            "bytes_decoded": dis.bytes_decoded,
                            "stopped_at_ret": dis.stopped_at_ret,
                            "instructions": insns,
                        }))
                    }
                    BinaryArch::Unknown => Err(DebugError::NotSupported {
                        message: "Unsupported architecture for disassembly".to_string(),
                    }),
                }
            }
            "export" => {
                let args: NativeAotExportArgs = serde_json::from_value(arguments)?;
                let session = self.get_session(&args.session_id)?;
                let out_dir = Path::new(&args.output_dir);
                std::fs::create_dir_all(out_dir).map_err(|e| DebugError::Target {
                    message: format!("Failed to create export dir '{}': {e}", out_dir.display()),
                })?;

                let max_types = args.max_types.clamp(1, 50_000);
                let max_methods = args.max_methods.clamp(1, 200_000);
                let max_strings = args.max_strings.clamp(1, 200_000);
                let filter_lower = args
                    .filter_prefix
                    .as_deref()
                    .map(|s| s.to_ascii_lowercase());
                let assembly_by_type: HashMap<&str, &str> = session
                    .method_tables
                    .iter()
                    .filter(|t| !t.assembly.is_empty())
                    .map(|t| (t.name.as_str(), t.assembly.as_str()))
                    .collect();

                let selected_mts: Vec<&RecoveredMethodTable> = session
                    .method_tables
                    .iter()
                    .filter(|t| {
                        filter_lower.as_deref().is_none_or(|p| {
                            t.name.to_ascii_lowercase().starts_with(p)
                                || t.assembly.to_ascii_lowercase().starts_with(p)
                        })
                    })
                    .take(max_types)
                    .collect();

                let mut cbuilder = CTypeBuilder::new(
                    &session.method_tables,
                    session.binary.ptr_size,
                    session.rtr.major_version <= 8,
                );
                let types_h = cbuilder.build_header(&selected_mts);
                std::fs::write(out_dir.join("types.h"), &types_h).map_err(|e| {
                    DebugError::Target {
                        message: format!("Failed to write types.h: {e}"),
                    }
                })?;

                let mut symbols = Vec::new();
                let mut exported_methods = Vec::new();
                for m in session
                    .methods
                    .iter()
                    .filter(|m| {
                        filter_lower.as_deref().is_none_or(|p| {
                            m.owning_type.to_ascii_lowercase().starts_with(p)
                                || assembly_by_type
                                    .get(m.owning_type.as_str())
                                    .is_some_and(|a| a.to_ascii_lowercase().starts_with(p))
                        })
                    })
                    .take(max_methods)
                {
                    let c_name = sanitize_c_ident(&m.full_name);
                    let proto = cbuilder.prototype_for(
                        &m.owning_type,
                        &m.name,
                        &m.return_type,
                        &m.parameters,
                        m.is_instance,
                        m.is_shared_generic,
                    );
                    exported_methods.push(json!({
                        "va": format!("0x{:x}", m.va),
                        "rva": format!("0x{:x}", m.rva),
                        "entry_rva": m.entry_rva.map(|v| format!("0x{v:x}")),
                        "owning_type": m.owning_type,
                        "name": m.name,
                        "full_name": m.full_name,
                        "c_name": c_name,
                        "prototype": proto,
                        "source": m.source,
                        "vtable_slot": m.vtable_slot,
                        "sealed_slot": m.sealed_slot,
                    }));
                    symbols.push(json!({
                        "rva": m.rva,
                        "kind": "function",
                        "name": c_name,
                        "comment": format!("{} ({})", m.full_name, m.source),
                        "type": proto,
                    }));
                }

                for mt in &selected_mts {
                    symbols.push(json!({
                        "rva": mt.rva,
                        "kind": "data",
                        "name": format!("MT_{}", sanitize_c_ident(&mt.name)),
                        "comment": format!("MethodTable {} (size 0x{:x})", mt.name, mt.base_size),
                        "type": Value::Null,
                    }));
                }

                let mut exported_strings = Vec::new();
                for (i, s) in session.frozen_strings.iter().take(max_strings).enumerate() {
                    exported_strings.push(json!({
                        "va": format!("0x{:x}", s.va),
                        "rva": format!("0x{:x}", s.rva),
                        "length": s.length,
                        "value": s.value,
                    }));
                    symbols.push(json!({
                        "rva": s.rva,
                        "kind": "data",
                        "name": format!("dn_str_{i}"),
                        "comment": s.value,
                        "type": Value::Null,
                    }));
                }

                let mut exported_cells = Vec::new();
                for (i, c) in session.dispatch_cells.iter().take(max_methods).enumerate() {
                    let cname = match c.method_name {
                        Some(ref mn) => format!(
                            "cell_{}_{}",
                            sanitize_c_ident(&c.interface_name),
                            sanitize_c_ident(mn)
                        ),
                        None => format!(
                            "cell_{}_slot{}_{i}",
                            sanitize_c_ident(&c.interface_name),
                            c.slot
                        ),
                    };
                    let cmt = match c.method_name {
                        Some(ref mn) => format!("DispatchCell {}::{}", c.interface_name, mn),
                        None => format!("DispatchCell {} slot {}", c.interface_name, c.slot),
                    };
                    exported_cells.push(json!({
                        "va": format!("0x{:x}", c.va),
                        "rva": format!("0x{:x}", c.rva),
                        "kind": c.kind,
                        "interface_name": c.interface_name,
                        "slot": c.slot,
                        "method_name": c.method_name,
                    }));
                    symbols.push(json!({
                        "rva": c.rva,
                        "kind": "data",
                        "name": cname,
                        "comment": cmt,
                        "type": Value::Null,
                    }));
                }

                for (&va, name) in &session.static_field_by_va {
                    symbols.push(json!({
                        "rva": session.binary.va_to_rva(va),
                        "kind": "data",
                        "name": format!("static_{}", sanitize_c_ident(name)),
                        "comment": format!("Static {name}"),
                        "type": Value::Null,
                    }));
                }

                let dump_json = json!({
                    "image_base": format!("0x{:x}", session.binary.image_base),
                    "declarations": types_h,
                    "symbols": symbols,
                });
                std::fs::write(
                    out_dir.join("dump.json"),
                    serde_json::to_string_pretty(&dump_json).unwrap_or_default(),
                )
                .map_err(|e| DebugError::Target {
                    message: format!("Failed to write dump.json: {e}"),
                })?;
                std::fs::write(
                    out_dir.join("methods.json"),
                    serde_json::to_string_pretty(&exported_methods).unwrap_or_default(),
                )
                .map_err(|e| DebugError::Target {
                    message: format!("Failed to write methods.json: {e}"),
                })?;
                std::fs::write(
                    out_dir.join("strings.json"),
                    serde_json::to_string_pretty(&exported_strings).unwrap_or_default(),
                )
                .map_err(|e| DebugError::Target {
                    message: format!("Failed to write strings.json: {e}"),
                })?;
                std::fs::write(
                    out_dir.join("dispatch_cells.json"),
                    serde_json::to_string_pretty(&exported_cells).unwrap_or_default(),
                )
                .map_err(|e| DebugError::Target {
                    message: format!("Failed to write dispatch_cells.json: {e}"),
                })?;

                let mut hydrated_written = false;
                if args.write_hydrated_bin {
                    if let Some(base) = session.hydration.hydration_base {
                        let sz = session.hydration.hydrated_size;
                        if sz > 0 {
                            if let Some(bytes) = session.binary.read_bytes(base, sz) {
                                std::fs::write(out_dir.join("hydrated.bin"), bytes).map_err(
                                    |e| DebugError::Target {
                                        message: format!("Failed to write hydrated.bin: {e}"),
                                    },
                                )?;
                                hydrated_written = true;
                            }
                        }
                    }
                }

                let mut dummy_dlls = Vec::new();
                if args.write_dummy_dlls {
                    let dummy_dir = out_dir.join("dummy_dlls");
                    match write_dummy_dlls(
                        &session.binary,
                        &session.sections,
                        &session.method_tables,
                        &session.methods,
                        &dummy_dir,
                        args.filter_prefix.as_deref(),
                    ) {
                        Ok(list) => dummy_dlls = list,
                        Err(msg) => {
                            return Err(DebugError::Target {
                                message: format!("Dummy DLL export failed: {msg}"),
                            });
                        }
                    }
                }

                std::fs::write(out_dir.join("ida_apply.py"), build_ida_script()).map_err(|e| {
                    DebugError::Target {
                        message: format!("Failed to write ida_apply.py: {e}"),
                    }
                })?;
                std::fs::write(out_dir.join("ghidra_apply.py"), build_ghidra_script()).map_err(
                    |e| DebugError::Target {
                        message: format!("Failed to write ghidra_apply.py: {e}"),
                    },
                )?;
                std::fs::write(out_dir.join("binja_apply.py"), build_binja_script()).map_err(
                    |e| DebugError::Target {
                        message: format!("Failed to write binja_apply.py: {e}"),
                    },
                )?;

                let mut files = vec![
                    "types.h",
                    "dump.json",
                    "methods.json",
                    "strings.json",
                    "dispatch_cells.json",
                    "ida_apply.py",
                    "ghidra_apply.py",
                    "binja_apply.py",
                ];
                if hydrated_written {
                    files.push("hydrated.bin");
                }
                Ok(json!({
                    "output_dir": out_dir.display().to_string(),
                    "types_exported": selected_mts.len(),
                    "methods_exported": exported_methods.len(),
                    "strings_exported": exported_strings.len(),
                    "dispatch_cells_exported": exported_cells.len(),
                    "symbols_exported": symbols.len(),
                    "dummy_dll_count": dummy_dlls.len(),
                    "dummy_dlls": dummy_dlls,
                    "hydrated_bin_written": hydrated_written,
                    "files": files,
                }))
            }
            other => Err(DebugError::NotSupported {
                message: format!("Unknown static.nativeaot operation '{other}'"),
            }),
        }
    }
}

fn build_ida_script() -> &'static str {
    "import json, os, ida_bytes, ida_funcs, ida_nalt, ida_name, ida_typeinf, idc\nFLAGS = ida_name.SN_NOCHECK | ida_name.SN_FORCE | ida_name.SN_NOWARN\nbase = os.path.dirname(os.path.abspath(__file__))\ndump = json.load(open(os.path.join(base, 'dump.json'), 'r', encoding='utf-8'))\nimg = ida_nalt.get_imagebase()\nif dump.get('declarations'):\n    ida_typeinf.idc_parse_types(dump['declarations'], 0)\nfor s in dump.get('symbols', []):\n    ea = img + int(s['rva'])\n    if s.get('kind') == 'function':\n        ida_funcs.add_func(ea)\n    ida_name.set_name(ea, s['name'], FLAGS)\n    f = ida_funcs.get_func(ea)\n    if f and f.start_ea == ea:\n        ida_funcs.set_func_cmt(f, s.get('comment', ''), True)\n    else:\n        ida_bytes.set_cmt(ea, s.get('comment', ''), True)\n    if s.get('type'):\n        idc.SetType(ea, s['type'])\n"
}

fn build_ghidra_script() -> &'static str {
    "import json, os\nfrom ghidra.program.model.symbol import SourceType\nbase = os.path.dirname(os.path.abspath(__file__))\ndump = json.load(open(os.path.join(base, 'dump.json'), 'r', encoding='utf-8'))\nimg = currentProgram.getImageBase()\nst = currentProgram.getSymbolTable()\nlisting = currentProgram.getListing()\nfor s in dump.get('symbols', []):\n    addr = img.add(int(s['rva']))\n    st.createLabel(addr, s['name'], SourceType.ANALYSIS)\n    if s.get('comment'):\n        cu = listing.getCodeUnitAt(addr)\n        if cu is not None:\n            cu.setComment(cu.EOL_COMMENT, s['comment'])\n"
}

fn build_binja_script() -> &'static str {
    "import json, os\nfrom binaryninja import Symbol, SymbolType\nbase = os.path.dirname(os.path.abspath(__file__))\ndump = json.load(open(os.path.join(base, 'dump.json'), 'r', encoding='utf-8'))\nif dump.get('declarations'):\n    for name, t in bv.parse_types_from_string(dump['declarations']).types.items():\n        bv.define_user_type(name, t)\nfor s in dump.get('symbols', []):\n    addr = bv.start + int(s['rva'])\n    if s.get('kind') == 'function':\n        bv.create_user_function(addr)\n        bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, s['name']))\n    else:\n        bv.define_user_symbol(Symbol(SymbolType.DataSymbol, addr, s['name']))\n    if s.get('comment'):\n        bv.set_comment_at(addr, s['comment'])\n    if s.get('type') and bv.get_function_at(addr):\n        try:\n            bv.get_function_at(addr).type = bv.parse_type_string(s['type'])[0]\n        except SyntaxError:\n            pass\n"
}
