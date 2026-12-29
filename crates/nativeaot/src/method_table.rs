use crate::binary::VirtualImage;
use crate::native_format::{generic_name, ReflectionTypeInfo};
use crate::rehydrate::HydrationResult;
use crate::rtr::RtrHeader;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub const ELEM_UNKNOWN: u8 = 0x00;
pub const ELEM_VOID: u8 = 0x01;
pub const ELEM_BOOLEAN: u8 = 0x02;
pub const ELEM_CHAR: u8 = 0x03;
pub const ELEM_SBYTE: u8 = 0x04;
pub const ELEM_BYTE: u8 = 0x05;
pub const ELEM_INT16: u8 = 0x06;
pub const ELEM_UINT16: u8 = 0x07;
pub const ELEM_INT32: u8 = 0x08;
pub const ELEM_UINT32: u8 = 0x09;
pub const ELEM_INT64: u8 = 0x0A;
pub const ELEM_UINT64: u8 = 0x0B;
pub const ELEM_INTPTR: u8 = 0x0C;
pub const ELEM_UINTPTR: u8 = 0x0D;
pub const ELEM_SINGLE: u8 = 0x0E;
pub const ELEM_DOUBLE: u8 = 0x0F;
pub const ELEM_VALUETYPE: u8 = 0x10;
pub const ELEM_NULLABLE: u8 = 0x12;
pub const ELEM_CLASS: u8 = 0x14;
pub const ELEM_INTERFACE: u8 = 0x15;
pub const ELEM_SYSTEM_ARRAY: u8 = 0x16;
pub const ELEM_ARRAY: u8 = 0x17;
pub const ELEM_SZARRAY: u8 = 0x18;
pub const ELEM_BYREF: u8 = 0x19;
pub const ELEM_POINTER: u8 = 0x1A;
pub const ELEM_FUNCTION_POINTER: u8 = 0x1B;

pub const KIND_MASK: u32 = 0x0003_0000;
pub const KIND_CANONICAL: u32 = 0x0000_0000;
pub const KIND_FUNCTION_POINTER: u32 = 0x0001_0000;
pub const KIND_PARAMETERIZED: u32 = 0x0002_0000;
pub const KIND_GENERIC_TYPE_DEF: u32 = 0x0003_0000;

const FLAG_HAS_DISPATCH_MAP: u32 = 0x0004_0000;
const FLAG_HAS_FINALIZER: u32 = 0x0010_0000;
const FLAG_HAS_SEALED_VTABLE: u32 = 0x0040_0000;
const FLAG_HAS_POINTERS: u32 = 0x0100_0000;
const FLAG_IS_GENERIC: u32 = 0x0200_0000;
const FLAG_HAS_COMPONENT_SIZE: u32 = 0x8000_0000;

const NET8_ELEMENT_TYPE_MASK: u32 = 0x7C00_0000;
const NET8_ELEMENT_TYPE_SHIFT: u32 = 26;
const NET7_ELEMENT_TYPE_MASK: u16 = 0xF800;
const NET7_ELEMENT_TYPE_SHIFT: u16 = 11;

const MAX_VTABLE_SLOTS: usize = 2048;
const MAX_SEALED_SLOTS: usize = 1024;
const MAX_INTERFACES: usize = 1024;
const MAX_DISPATCH_ENTRIES: usize = 2048;
const MAX_CRAWL_PASSES: usize = 100;
const MAX_NAME_DEPTH: usize = 16;
const RELATED_TYPE_OFFSET: u64 = 8;

#[derive(Clone, Debug, Serialize)]
pub struct VTableSlotInfo {
    pub index: usize,
    pub target_va: u64,
    pub body_va: u64,
    pub target_rva: u64,
    pub name: String,
    pub status: &'static str,
    pub is_sealed: bool,
    pub is_code: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct InterfaceImplInfo {
    pub interface_mt_va: u64,
    pub interface_slot: u16,
    pub impl_slot: u16,
    pub is_sealed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredMethodTable {
    pub va: u64,
    pub rva: u64,
    pub assembly: String,
    pub name: String,
    pub namespace: String,
    pub named: bool,
    pub name_source: &'static str,
    pub kind: &'static str,
    pub element_type: u8,
    pub element_type_name: &'static str,
    pub is_value_type: bool,
    pub flags: u32,
    pub component_size: u16,
    pub base_size: u32,
    pub instance_size: u32,
    pub data_size: u32,
    pub hash_code: u32,
    pub has_pointers: bool,
    pub has_finalizer: bool,
    pub is_generic: bool,
    pub has_dispatch_map: bool,
    pub has_sealed_vtable: bool,
    pub generic_def_mt_va: Option<u64>,
    pub related_type_va: u64,
    pub related_type_name: Option<String>,
    pub interface_vas: Vec<u64>,
    pub interface_impls: Vec<InterfaceImplInfo>,
    pub derived_type_vas: Vec<u64>,
    pub vtable_slots: Vec<VTableSlotInfo>,
    pub sealed_vtable_slots: Vec<VTableSlotInfo>,
    pub metadata_token: Option<u32>,
    pub typedef_offset: Option<usize>,
    pub fields: Vec<crate::native_format::ReflectionField>,
    pub reflection_methods: Vec<crate::native_format::ReflectionMethod>,
    pub properties: Vec<String>,
}

pub struct CrawlResult {
    pub tables: Vec<RecoveredMethodTable>,
    pub va_to_index: HashMap<u64, usize>,
    pub object_mt_va: Option<u64>,
    pub string_mt_va: Option<u64>,
    pub warnings: Vec<String>,
}

pub fn name_hash(s: &str) -> u32 {
    if s.is_empty() {
        return 0;
    }
    let mut hash1: u32 = 0x6DA3_B944;
    let mut hash2: u32 = 0;
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut i = 0usize;
    while i < units.len() {
        hash1 = hash1.wrapping_add(hash1.rotate_left(5)) ^ (units[i] as u32);
        if i + 1 < units.len() {
            hash2 = hash2.wrapping_add(hash2.rotate_left(5)) ^ (units[i + 1] as u32);
        }
        i += 2;
    }
    hash1.wrapping_add(hash1.rotate_left(8)) ^ hash2.wrapping_add(hash2.rotate_left(8))
}

pub fn element_type_name(elem: u8) -> &'static str {
    match elem {
        ELEM_UNKNOWN => "Unknown",
        ELEM_VOID => "Void",
        ELEM_BOOLEAN => "Boolean",
        ELEM_CHAR => "Char",
        ELEM_SBYTE => "SByte",
        ELEM_BYTE => "Byte",
        ELEM_INT16 => "Int16",
        ELEM_UINT16 => "UInt16",
        ELEM_INT32 => "Int32",
        ELEM_UINT32 => "UInt32",
        ELEM_INT64 => "Int64",
        ELEM_UINT64 => "UInt64",
        ELEM_INTPTR => "IntPtr",
        ELEM_UINTPTR => "UIntPtr",
        ELEM_SINGLE => "Single",
        ELEM_DOUBLE => "Double",
        ELEM_VALUETYPE => "ValueType",
        ELEM_NULLABLE => "Nullable",
        ELEM_CLASS => "Class",
        ELEM_INTERFACE => "Interface",
        ELEM_SYSTEM_ARRAY => "SystemArray",
        ELEM_ARRAY => "Array",
        ELEM_SZARRAY => "SzArray",
        ELEM_BYREF => "ByRef",
        ELEM_POINTER => "Pointer",
        ELEM_FUNCTION_POINTER => "FunctionPointer",
        _ => "Unknown",
    }
}

fn kind_label(elem: u8) -> &'static str {
    match elem {
        ELEM_CLASS => "class",
        ELEM_INTERFACE => "interface",
        ELEM_VALUETYPE => "struct",
        ELEM_NULLABLE => "nullable",
        ELEM_ARRAY | ELEM_SZARRAY | ELEM_SYSTEM_ARRAY => "array",
        ELEM_BOOLEAN..=ELEM_DOUBLE => "enum",
        ELEM_BYREF => "byref",
        ELEM_POINTER => "pointer",
        ELEM_FUNCTION_POINTER => "fnptr",
        _ => "type",
    }
}

fn compute_is_value_type(flags: u32, element_type: u8, is_net7: bool) -> bool {
    if is_net7 {
        (ELEM_BOOLEAN..=ELEM_NULLABLE).contains(&element_type)
    } else {
        (flags & KIND_MASK) == 0
            && (flags & FLAG_HAS_COMPONENT_SIZE) == 0
            && (ELEM_BOOLEAN..=ELEM_NULLABLE).contains(&element_type)
    }
}

fn compute_instance_size(
    flags: u32,
    base_size: u32,
    is_vt: bool,
    ptr_size: u32,
    is_net7: bool,
) -> u32 {
    if (!is_net7 && (flags & KIND_MASK) != 0) || base_size < 2 * ptr_size {
        return 0;
    }
    if is_vt {
        let pad = if is_net7 { 0 } else { (flags >> 5) & 7 };
        base_size.saturating_sub(2 * ptr_size + pad)
    } else {
        base_size.saturating_sub(ptr_size)
    }
}

struct RawMt {
    va: u64,
    flags: u32,
    component_size: u16,
    element_type: u8,
    is_value_type: bool,
    base_size: u32,
    instance_size: u32,
    related_type_va: u64,
    hash_code: u32,
    has_pointers: bool,
    has_finalizer: bool,
    is_generic: bool,
    has_dispatch_map: bool,
    has_sealed_vtable: bool,
    vtable: Vec<u64>,
    sealed_vtable: Vec<u64>,
    interfaces: Vec<u64>,
    interface_impls: Vec<InterfaceImplInfo>,
    generic_def_mt_va: Option<u64>,
    generic_comp_va: Option<u64>,
}

struct HashLookup {
    by_hash_and_arity: HashMap<(u32, usize), Vec<String>>,
}

impl HashLookup {
    fn build(known_names: &[String]) -> Self {
        let mut stems: HashSet<(String, String)> = HashSet::new();
        for name in known_names
            .iter()
            .map(String::as_str)
            .chain(std::iter::once("System.__Canon"))
        {
            if name.contains('+') {
                continue;
            }
            let (ns, rest) = match name.rfind('.') {
                Some(idx) => (&name[..idx], &name[idx + 1..]),
                None => ("", name),
            };
            let stem = rest.split('`').next().unwrap_or(rest);
            if !stem.is_empty() {
                stems.insert((ns.to_string(), stem.to_string()));
            }
        }
        let mut by_hash_and_arity: HashMap<(u32, usize), Vec<String>> = HashMap::new();
        for (ns, stem) in stems {
            for arity in 0..=8usize {
                let short = if arity == 0 {
                    stem.clone()
                } else {
                    format!("{stem}`{arity}")
                };
                let full = if ns.is_empty() {
                    short.clone()
                } else {
                    format!("{ns}.{short}")
                };
                let h10 = name_hash(&full);
                let h11 = name_hash(&ns) ^ name_hash(&short);
                by_hash_and_arity
                    .entry((h10, arity))
                    .or_default()
                    .push(full.clone());
                if h11 != h10 {
                    by_hash_and_arity
                        .entry((h11, arity))
                        .or_default()
                        .push(full);
                }
            }
        }
        for list in by_hash_and_arity.values_mut() {
            list.sort();
            list.dedup();
        }
        Self { by_hash_and_arity }
    }

    fn resolve(&self, hash: u32, arity: usize) -> Option<String> {
        let list = self.by_hash_and_arity.get(&(hash, arity))?;
        if list.len() == 1 {
            Some(list[0].clone())
        } else {
            None
        }
    }
}

pub fn crawl_method_tables(
    image: &VirtualImage,
    rtr: &RtrHeader,
    hydration: &HydrationResult,
    type_map: &HashMap<u64, ReflectionTypeInfo>,
    extra_seed_mts: &[u64],
    known_typedef_names: &[String],
) -> CrawlResult {
    let is_net7 = rtr.major_version <= 8;
    let is_net10_plus = rtr.major_version >= 16 && image.ptr_size == 8;
    let mut warnings = Vec::new();
    let mut map: HashMap<u64, RawMt> = HashMap::new();
    let mut rejected: HashSet<u64> = HashSet::new();

    for &mt_va in type_map.keys().chain(extra_seed_mts.iter()) {
        if mt_va == 0 || map.contains_key(&mt_va) || rejected.contains(&mt_va) {
            continue;
        }
        if let Some(raw) = parse_mt(image, mt_va, is_net7, is_net10_plus) {
            map.insert(mt_va, raw);
        } else {
            rejected.insert(mt_va);
        }
    }

    let mut object_mt_va = type_map
        .values()
        .find(|info| info.full_name == "System.Object")
        .map(|info| info.mt_va)
        .filter(|va| map.contains_key(va));

    if object_mt_va.is_none() {
        let candidates =
            find_system_object_candidates(image, &hydration.pointer_locations, is_net7);
        if candidates.len() == 1 {
            object_mt_va = Some(candidates[0]);
        } else if candidates.len() > 1 {
            let mut best = candidates[0];
            let mut best_refs = 0usize;
            for &c in &candidates {
                let refs = hydration
                    .pointer_locations
                    .iter()
                    .filter(|&&loc| image.read_ptr(loc) == Some(c))
                    .count();
                if refs > best_refs {
                    best_refs = refs;
                    best = c;
                }
            }
            warnings.push(format!(
                "Multiple System.Object candidates ({}); selected 0x{best:x} with {best_refs} refs",
                candidates.len()
            ));
            object_mt_va = Some(best);
        } else {
            warnings.push("No System.Object MethodTable candidate found".to_string());
        }
    }

    if let Some(obj_va) = object_mt_va {
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(obj_va) {
            if let Some(raw) = parse_mt(image, obj_va, is_net7, is_net10_plus) {
                e.insert(raw);
            }
        }
    }

    let (scan_min, scan_max) = hydration.scan_range;
    let mut unmatched = hydration.pointer_locations.clone();
    let mut agenda = Vec::with_capacity(unmatched.len());
    let mut seeded_ifaces: Vec<u64> = Vec::new();
    for mt in map.values() {
        for &iface_va in &mt.interfaces {
            if iface_va != 0 {
                seeded_ifaces.push(iface_va);
            }
        }
        if let Some(gdef) = mt.generic_def_mt_va {
            if gdef != 0 {
                seeded_ifaces.push(gdef);
            }
        }
    }
    for iface_va in seeded_ifaces {
        if !map.contains_key(&iface_va) && !rejected.contains(&iface_va) {
            if let Some(raw) = parse_mt(image, iface_va, is_net7, is_net10_plus) {
                map.insert(iface_va, raw);
            } else {
                rejected.insert(iface_va);
            }
        }
    }

    for _pass in 0..MAX_CRAWL_PASSES {
        let prev_count = map.len();
        std::mem::swap(&mut agenda, &mut unmatched);
        unmatched.clear();

        for &loc in &agenda {
            let Some(deref) = image.read_ptr(loc) else {
                continue;
            };
            if deref < scan_min || deref >= scan_max {
                continue;
            }
            if !map.contains_key(&deref) {
                unmatched.push(loc);
                continue;
            }
            if loc < RELATED_TYPE_OFFSET {
                continue;
            }
            let cand_va = loc - RELATED_TYPE_OFFSET;
            if map.contains_key(&cand_va) || rejected.contains(&cand_va) {
                continue;
            }
            if let Some(raw) = parse_mt(image, cand_va, is_net7, is_net10_plus) {
                let ifaces = raw.interfaces.clone();
                let gdef = raw.generic_def_mt_va;
                map.insert(cand_va, raw);
                for iface_va in ifaces {
                    if iface_va == 0 || map.contains_key(&iface_va) || rejected.contains(&iface_va)
                    {
                        continue;
                    }
                    if let Some(iface_raw) = parse_mt(image, iface_va, is_net7, is_net10_plus) {
                        map.insert(iface_va, iface_raw);
                    } else {
                        rejected.insert(iface_va);
                    }
                }
                if let Some(g) = gdef {
                    if g != 0 && !map.contains_key(&g) && !rejected.contains(&g) {
                        if let Some(g_raw) = parse_mt(image, g, is_net7, is_net10_plus) {
                            map.insert(g, g_raw);
                        } else {
                            rejected.insert(g);
                        }
                    }
                }
            } else {
                rejected.insert(cand_va);
            }
        }

        if map.len() == prev_count {
            break;
        }
    }

    let expected_string_size = (2 * image.ptr_size + 6) as u32;
    let mut string_mt_va = type_map
        .values()
        .find(|info| info.full_name == "System.String")
        .map(|info| info.mt_va)
        .filter(|va| map.contains_key(va));

    if string_mt_va.is_none() {
        if let Some(obj_va) = object_mt_va {
            let candidates: Vec<u64> = map
                .values()
                .filter(|mt| {
                    mt.related_type_va == obj_va
                        && mt.element_type == ELEM_CLASS
                        && mt.base_size == expected_string_size
                })
                .map(|mt| mt.va)
                .collect();
            if candidates.len() == 1 {
                string_mt_va = Some(candidates[0]);
            } else if candidates.len() > 1 {
                warnings.push(format!(
                    "Multiple System.String candidates ({}); using 0x{:x}",
                    candidates.len(),
                    candidates[0]
                ));
                string_mt_va = Some(candidates[0]);
            }
        }
    }

    let name_sources = MethodTableNameSources {
        image,
        map: &map,
        type_map,
        object_mt_va,
        string_mt_va,
        hash_lookup: HashLookup::build(known_typedef_names),
    };
    let mut name_cache: HashMap<u64, (String, String, bool, &'static str)> = HashMap::new();
    let all_vas: Vec<u64> = map.keys().copied().collect();
    for va in all_vas {
        let resolved = resolve_mt_name(va, &name_sources, &mut name_cache, 0);
        name_cache.insert(va, resolved);
    }

    let mut derived_map: HashMap<u64, Vec<u64>> = HashMap::new();
    for mt in map.values() {
        let is_param = !is_net7 && (mt.flags & KIND_MASK) == KIND_PARAMETERIZED;
        if !is_param && mt.related_type_va != 0 && map.contains_key(&mt.related_type_va) {
            derived_map
                .entry(mt.related_type_va)
                .or_default()
                .push(mt.va);
        }
    }
    for list in derived_map.values_mut() {
        list.sort_unstable();
    }

    let mut sorted_vas: Vec<u64> = map.keys().copied().collect();
    sorted_vas.sort_unstable();

    let hdr_overhead = (2 * image.ptr_size) as u32;
    let has_pdata = !image.function_starts.is_empty();
    let mut tables = Vec::with_capacity(sorted_vas.len());
    let mut va_to_index = HashMap::with_capacity(sorted_vas.len());

    for va in sorted_vas {
        let raw = &map[&va];
        let (name, namespace, named, name_source) = name_cache[&va].clone();
        let is_array = matches!(raw.element_type, ELEM_ARRAY | ELEM_SZARRAY);
        let related_type_name = if is_array {
            Some("System.Array".to_string())
        } else if raw.related_type_va != 0 {
            name_cache
                .get(&raw.related_type_va)
                .map(|(n, _, _, _)| n.clone())
        } else {
            None
        };
        let parent_vtable = if !is_array && raw.related_type_va != 0 {
            map.get(&raw.related_type_va).map(|p| p.vtable.as_slice())
        } else {
            None
        };

        let mut vtable_slots = Vec::with_capacity(raw.vtable.len());
        for (i, &target_va) in raw.vtable.iter().enumerate() {
            let body_va = if target_va != 0 {
                image.follow_stubs(target_va)
            } else {
                0
            };
            let is_code = if target_va == 0 {
                false
            } else if has_pdata {
                body_va != target_va || image.is_function_start(target_va)
            } else {
                image.is_exec_va(target_va)
            };
            let status = if let Some(pv) = parent_vtable {
                if let Some(&p_target) = pv.get(i) {
                    if target_va == p_target {
                        "inherited"
                    } else {
                        "overridden"
                    }
                } else {
                    "introduced"
                }
            } else {
                "introduced"
            };
            let slot_name = match i {
                0 => "ToString".to_string(),
                1 => "Equals".to_string(),
                2 => "GetHashCode".to_string(),
                _ => format!("vtbl_{i}"),
            };
            vtable_slots.push(VTableSlotInfo {
                index: i,
                target_va,
                body_va,
                target_rva: if body_va != 0 {
                    image.va_to_rva(body_va)
                } else {
                    0
                },
                name: slot_name,
                status,
                is_sealed: false,
                is_code,
            });
        }

        let mut sealed_vtable_slots = Vec::with_capacity(raw.sealed_vtable.len());
        for (i, &target_va) in raw.sealed_vtable.iter().enumerate() {
            let body_va = if target_va != 0 {
                image.follow_stubs(target_va)
            } else {
                0
            };
            let is_code = target_va != 0
                && if has_pdata {
                    body_va != target_va || image.is_function_start(target_va)
                } else {
                    image.is_exec_va(target_va)
                };
            sealed_vtable_slots.push(VTableSlotInfo {
                index: i,
                target_va,
                body_va,
                target_rva: if body_va != 0 {
                    image.va_to_rva(body_va)
                } else {
                    0
                },
                name: format!("sealed_{i}"),
                status: "sealed",
                is_sealed: true,
                is_code,
            });
        }

        let refl = type_map.get(&va);
        let assembly = refl.map(|r| r.assembly.clone()).unwrap_or_default();
        let idx = tables.len();
        va_to_index.insert(va, idx);
        tables.push(RecoveredMethodTable {
            va,
            rva: image.va_to_rva(va),
            assembly,
            name,
            namespace,
            named,
            name_source,
            kind: kind_label(raw.element_type),
            element_type: raw.element_type,
            element_type_name: element_type_name(raw.element_type),
            is_value_type: raw.is_value_type,
            flags: raw.flags,
            component_size: raw.component_size,
            base_size: raw.base_size,
            instance_size: raw.instance_size,
            data_size: raw.base_size.saturating_sub(hdr_overhead),
            hash_code: raw.hash_code,
            has_pointers: raw.has_pointers,
            has_finalizer: raw.has_finalizer,
            is_generic: raw.is_generic,
            has_dispatch_map: raw.has_dispatch_map,
            has_sealed_vtable: raw.has_sealed_vtable,
            generic_def_mt_va: raw.generic_def_mt_va,
            related_type_va: raw.related_type_va,
            related_type_name,
            interface_vas: raw.interfaces.clone(),
            interface_impls: raw.interface_impls.clone(),
            derived_type_vas: derived_map.remove(&va).unwrap_or_default(),
            vtable_slots,
            sealed_vtable_slots,
            metadata_token: refl.map(|r| r.token),
            typedef_offset: refl.map(|r| r.typedef_offset),
            fields: refl.map(|r| r.fields.clone()).unwrap_or_default(),
            reflection_methods: refl.map(|r| r.methods.clone()).unwrap_or_default(),
            properties: refl.map(|r| r.properties.clone()).unwrap_or_default(),
        });
    }

    CrawlResult {
        tables,
        va_to_index,
        object_mt_va,
        string_mt_va,
        warnings,
    }
}

struct MethodTableNameSources<'a> {
    image: &'a VirtualImage,
    map: &'a HashMap<u64, RawMt>,
    type_map: &'a HashMap<u64, ReflectionTypeInfo>,
    object_mt_va: Option<u64>,
    string_mt_va: Option<u64>,
    hash_lookup: HashLookup,
}

fn resolve_mt_name(
    va: u64,
    sources: &MethodTableNameSources<'_>,
    cache: &mut HashMap<u64, (String, String, bool, &'static str)>,
    depth: usize,
) -> (String, String, bool, &'static str) {
    let image = sources.image;
    if let Some(cached) = cache.get(&va) {
        return cached.clone();
    }
    if depth >= MAX_NAME_DEPTH {
        return (format!("MT_{va:x}"), String::new(), false, "generated");
    }
    if let Some(info) = sources.type_map.get(&va) {
        let val = (
            info.full_name.clone(),
            info.namespace.clone(),
            true,
            "native_format",
        );
        cache.insert(va, val.clone());
        return val;
    }
    if Some(va) == sources.object_mt_va {
        let val = (
            "System.Object".to_string(),
            "System".to_string(),
            true,
            "structural_heuristic",
        );
        cache.insert(va, val.clone());
        return val;
    }
    if Some(va) == sources.string_mt_va {
        let val = (
            "System.String".to_string(),
            "System".to_string(),
            true,
            "structural_heuristic",
        );
        cache.insert(va, val.clone());
        return val;
    }

    let Some(raw) = sources.map.get(&va) else {
        let fallback = (format!("MT_{va:x}"), String::new(), false, "generated");
        if image.is_valid_va(va) {
            if let Some(flags) = image.read_u32(va) {
                let kind = flags & KIND_MASK;
                let elem = ((flags & NET8_ELEMENT_TYPE_MASK) >> NET8_ELEMENT_TYPE_SHIFT) as u8;
                let hash = image.read_u32(va + 20).unwrap_or(0);
                let base_size = image.read_u32(va + 4).unwrap_or(0);
                if kind == KIND_GENERIC_TYPE_DEF {
                    if let Some(found) = sources.hash_lookup.resolve(hash, base_size as usize) {
                        let ns = found
                            .rfind('.')
                            .map(|i| found[..i].to_string())
                            .unwrap_or_default();
                        let val = (found, ns, true, "hash_reversal");
                        cache.insert(va, val.clone());
                        return val;
                    }
                } else if elem == ELEM_CLASS || elem == ELEM_VALUETYPE || elem == ELEM_INTERFACE {
                    if let Some(found) = sources.hash_lookup.resolve(hash, 0) {
                        let ns = found
                            .rfind('.')
                            .map(|i| found[..i].to_string())
                            .unwrap_or_default();
                        let val = (found, ns, true, "hash_reversal");
                        cache.insert(va, val.clone());
                        return val;
                    }
                }
            }
        }
        return fallback;
    };

    cache.insert(
        va,
        (
            default_mt_name(va, raw.element_type),
            String::new(),
            false,
            "generated",
        ),
    );

    let kind = raw.flags & KIND_MASK;
    let res = if kind == KIND_FUNCTION_POINTER {
        (
            "fnptr".to_string(),
            String::new(),
            true,
            "structural_heuristic",
        )
    } else if kind == KIND_PARAMETERIZED && raw.related_type_va != 0 {
        let (elem_name, _, _, _) = resolve_mt_name(raw.related_type_va, sources, cache, depth + 1);
        let formatted = match raw.element_type {
            ELEM_SZARRAY => format!("{elem_name}[]"),
            ELEM_ARRAY => {
                let rank = ((raw.base_size.saturating_sub(0x18)) / 8).max(1) as usize;
                let commas = ",".repeat(rank.saturating_sub(1));
                format!("{elem_name}[{commas}]")
            }
            ELEM_BYREF => format!("{elem_name}&"),
            ELEM_POINTER => format!("{elem_name}*"),
            _ => default_mt_name(va, raw.element_type),
        };
        let is_named = !formatted.starts_with("MT_") && !formatted.starts_with("Array_");
        (formatted, String::new(), is_named, "structural_heuristic")
    } else if kind == KIND_GENERIC_TYPE_DEF {
        if let Some(found) = sources
            .hash_lookup
            .resolve(raw.hash_code, raw.base_size as usize)
        {
            let ns = found
                .rfind('.')
                .map(|i| found[..i].to_string())
                .unwrap_or_default();
            (found, ns, true, "hash_reversal")
        } else {
            (
                default_mt_name(va, raw.element_type),
                String::new(),
                false,
                "generated",
            )
        }
    } else if raw.is_generic {
        if let (Some(gdef_va), Some(comp_va)) = (raw.generic_def_mt_va, raw.generic_comp_va) {
            let arity = image.read_u32(gdef_va + 4).unwrap_or(0) as usize;
            if (1..=32).contains(&arity) {
                let (def_name, def_ns, _, _) = resolve_mt_name(gdef_va, sources, cache, depth + 1);
                let mut args = Vec::with_capacity(arity);
                for i in 0..arity {
                    let arg_mt = if arity == 1 {
                        comp_va
                    } else {
                        image
                            .read_relptr32(comp_va + (i as u64) * 4)
                            .unwrap_or_default()
                    };
                    if arg_mt != 0 && image.is_valid_va(arg_mt) {
                        let (an, _, _, _) = resolve_mt_name(arg_mt, sources, cache, depth + 1);
                        args.push(an);
                    } else {
                        args.push("?".to_string());
                    }
                }
                (
                    generic_name(&def_name, &args),
                    def_ns,
                    true,
                    "generic_composition",
                )
            } else {
                (
                    default_mt_name(va, raw.element_type),
                    String::new(),
                    false,
                    "generated",
                )
            }
        } else {
            (
                default_mt_name(va, raw.element_type),
                String::new(),
                false,
                "generated",
            )
        }
    } else if let Some(found) = sources.hash_lookup.resolve(raw.hash_code, 0) {
        let ns = found
            .rfind('.')
            .map(|i| found[..i].to_string())
            .unwrap_or_default();
        (found, ns, true, "hash_reversal")
    } else if raw.element_type == ELEM_SZARRAY && raw.related_type_va != 0 {
        let (elem_name, _, elem_named, _) =
            resolve_mt_name(raw.related_type_va, sources, cache, depth + 1);
        if elem_named {
            (
                format!("{elem_name}[]"),
                String::new(),
                true,
                "structural_heuristic",
            )
        } else {
            (
                default_mt_name(va, raw.element_type),
                String::new(),
                false,
                "generated",
            )
        }
    } else {
        (
            default_mt_name(va, raw.element_type),
            String::new(),
            false,
            "generated",
        )
    };

    cache.insert(va, res.clone());
    res
}

fn default_mt_name(va: u64, elem: u8) -> String {
    match elem {
        ELEM_CLASS => format!("Class_{va:x}"),
        ELEM_VALUETYPE => format!("Struct_{va:x}"),
        ELEM_NULLABLE => format!("Nullable_{va:x}"),
        ELEM_INTERFACE => format!("IInterface_{va:x}"),
        ELEM_ARRAY => format!("Array_{va:x}"),
        ELEM_SZARRAY => format!("SzArray_{va:x}"),
        ELEM_BOOLEAN..=ELEM_DOUBLE => format!("Enum_{}_{va:x}", element_type_name(elem)),
        _ => format!("Type_{va:x}"),
    }
}

fn is_likely_code_or_null(image: &VirtualImage, va: u64) -> bool {
    va == 0 || image.is_exec_va(va)
}

fn find_system_object_candidates(
    image: &VirtualImage,
    pointer_locations: &[u64],
    is_net7: bool,
) -> Vec<u64> {
    let ptr_size = image.ptr_size as u64;
    let header_size = 16 + ptr_size;
    let expected_base_size = (3 * image.ptr_size) as u32;
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for &loc in pointer_locations {
        if loc < header_size {
            continue;
        }
        let mt_va = loc - header_size;
        if seen.contains(&mt_va) {
            continue;
        }
        let Some(v0) = image.read_ptr(loc) else {
            continue;
        };
        let Some(v1) = image.read_ptr(loc + ptr_size) else {
            continue;
        };
        let Some(v2) = image.read_ptr(loc + 2 * ptr_size) else {
            continue;
        };
        if !(is_likely_code_or_null(image, v0)
            && is_likely_code_or_null(image, v1)
            && is_likely_code_or_null(image, v2))
        {
            continue;
        }
        if v0 == 0 && v1 == 0 && v2 == 0 {
            continue;
        }
        if let Some(after) = image.read_ptr(loc + 3 * ptr_size) {
            if after != 0 && image.is_exec_va(after) {
                continue;
            }
        }
        let Some(vtable_slots) = image.read_u16(mt_va + 8 + ptr_size) else {
            continue;
        };
        let Some(iface_count) = image.read_u16(mt_va + 10 + ptr_size) else {
            continue;
        };
        let Some(related_type) = image.read_ptr(mt_va + 8) else {
            continue;
        };
        let Some(base_size) = image.read_u32(mt_va + 4) else {
            continue;
        };
        if vtable_slots != 3
            || iface_count != 0
            || related_type != 0
            || base_size != expected_base_size
        {
            continue;
        }
        let ok_flags = if is_net7 {
            let Some(flags) = image.read_u16(mt_va + 2) else {
                continue;
            };
            ((flags & NET7_ELEMENT_TYPE_MASK) >> NET7_ELEMENT_TYPE_SHIFT) as u8 == ELEM_CLASS
        } else {
            let Some(flags) = image.read_u32(mt_va) else {
                continue;
            };
            flags == 0x5000_0000
        };
        if ok_flags {
            seen.insert(mt_va);
            out.push(mt_va);
        }
    }

    out.sort_unstable();
    out
}

fn parse_mt(image: &VirtualImage, va: u64, is_net7: bool, is_net10_plus: bool) -> Option<RawMt> {
    let ptr_size = image.ptr_size as u64;
    let (
        flags,
        component_size,
        element_type,
        has_pointers,
        has_finalizer,
        is_generic,
        has_dispatch_map,
        has_sealed_vtable,
    ) = if is_net7 {
        let comp = image.read_u16(va)?;
        let f16 = image.read_u16(va + 2)?;
        let elem = ((f16 & NET7_ELEMENT_TYPE_MASK) >> NET7_ELEMENT_TYPE_SHIFT) as u8;
        (
            f16 as u32,
            comp,
            elem,
            (f16 & 0x0010) != 0,
            (f16 & 0x0020) != 0,
            (f16 & 0x0100) != 0,
            false,
            false,
        )
    } else {
        let f32 = image.read_u32(va)?;
        let elem = ((f32 & NET8_ELEMENT_TYPE_MASK) >> NET8_ELEMENT_TYPE_SHIFT) as u8;
        let comp = if (f32 & FLAG_HAS_COMPONENT_SIZE) != 0 {
            (f32 & 0xFFFF) as u16
        } else {
            0
        };
        (
            f32,
            comp,
            elem,
            (f32 & FLAG_HAS_POINTERS) != 0,
            (f32 & FLAG_HAS_FINALIZER) != 0,
            (f32 & FLAG_IS_GENERIC) != 0,
            (f32 & FLAG_HAS_DISPATCH_MAP) != 0,
            (f32 & FLAG_HAS_SEALED_VTABLE) != 0,
        )
    };

    if element_type > ELEM_FUNCTION_POINTER {
        return None;
    }

    let base_size = image.read_u32(va + 4)?;
    let related_type_va = image.read_ptr(va + 8)?;
    let num_vtable_slots = image.read_u16(va + 8 + ptr_size)? as usize;
    let num_interfaces = image.read_u16(va + 10 + ptr_size)? as usize;
    let hash_code = image.read_u32(va + 12 + ptr_size)?;

    if num_vtable_slots >= MAX_VTABLE_SLOTS || num_interfaces >= MAX_INTERFACES {
        return None;
    }

    let kind = flags & KIND_MASK;
    if element_type == ELEM_INTERFACE {
        if base_size != 0 || related_type_va != 0 {
            return None;
        }
    } else if !is_net7 {
        if kind == KIND_CANONICAL && base_size < (2 * image.ptr_size) as u32 {
            return None;
        }
        if matches!(
            kind,
            KIND_FUNCTION_POINTER | KIND_GENERIC_TYPE_DEF | KIND_PARAMETERIZED
        ) && base_size > 0x0010_0000
        {
            return None;
        }
    } else if base_size < (2 * image.ptr_size) as u32 {
        return None;
    }

    let mut cur = va + 16 + ptr_size;
    let mut vtable = Vec::with_capacity(num_vtable_slots);
    let has_pdata = !image.function_starts.is_empty();
    for _ in 0..num_vtable_slots {
        let slot = image.read_ptr(cur)?;
        let valid_slot = is_likely_code_or_null(image, slot)
            || (has_pdata && is_generic && image.is_valid_va(slot));
        if !valid_slot {
            return None;
        }
        vtable.push(slot);
        cur += ptr_size;
    }

    let ifaces_start = cur;
    let mut interfaces = Vec::with_capacity(num_interfaces);
    for _ in 0..num_interfaces {
        let iface = image.read_ptr(cur)?;
        if iface != 0 && !image.is_valid_va(iface) {
            return None;
        }
        interfaces.push(iface);
        cur += ptr_size;
    }

    let mut interface_impls = Vec::new();
    let mut sealed_vtable = Vec::new();
    let mut generic_def_mt_va = None;
    let mut generic_comp_va = None;

    if is_net10_plus && !is_net7 && kind == KIND_CANONICAL {
        let mut opt_at = ifaces_start + (num_interfaces as u64) * ptr_size + 8;
        let dispatch_map_va = if has_dispatch_map {
            let v = image.read_relptr32(opt_at);
            opt_at += 4;
            v.filter(|&a| image.is_valid_va(a))
        } else {
            None
        };
        if has_finalizer {
            opt_at += 4;
        }
        let sealed_table_va = if has_sealed_vtable {
            let v = image.read_relptr32(opt_at);
            opt_at += 4;
            v.filter(|&a| image.is_valid_va(a))
        } else {
            None
        };
        if is_generic {
            let gdef = image
                .read_relptr32(opt_at)
                .filter(|&a| image.is_valid_va(a));
            let gcomp = image
                .read_relptr32(opt_at + 4)
                .filter(|&a| image.is_valid_va(a));
            if gdef.is_some() && gcomp.is_some() {
                generic_def_mt_va = gdef;
                generic_comp_va = gcomp;
            }
        }

        let mut sealed_count = 0usize;
        if let Some(dm_va) = dispatch_map_va {
            if let (Some(c0), Some(c1)) = (image.read_u16(dm_va), image.read_u16(dm_va + 2)) {
                let total = (c0 as usize + c1 as usize).min(MAX_DISPATCH_ENTRIES);
                for e in 0..total {
                    let eo = dm_va + 8 + (e as u64) * 6;
                    let (Some(iface_idx), Some(iface_slot), Some(impl_slot)) = (
                        image.read_u16(eo),
                        image.read_u16(eo + 2),
                        image.read_u16(eo + 4),
                    ) else {
                        break;
                    };
                    let is_sealed = (impl_slot as usize) >= num_vtable_slots;
                    if is_sealed {
                        let need = (impl_slot as usize) - num_vtable_slots + 1;
                        if need <= MAX_SEALED_SLOTS {
                            sealed_count = sealed_count.max(need);
                        }
                    }
                    if let Some(&iface_mt_va) = interfaces.get(iface_idx as usize) {
                        if iface_mt_va != 0 {
                            interface_impls.push(InterfaceImplInfo {
                                interface_mt_va: iface_mt_va,
                                interface_slot: iface_slot,
                                impl_slot,
                                is_sealed,
                            });
                        }
                    }
                }
            }
        }

        if let (Some(st_va), true) = (sealed_table_va, sealed_count > 0) {
            for s in 0..sealed_count {
                if let Some(target) = image.read_relptr32(st_va + (s as u64) * 4) {
                    if image.is_exec_va(target) {
                        sealed_vtable.push(target);
                    } else {
                        sealed_vtable.push(0);
                    }
                } else {
                    break;
                }
            }
        }
    }

    let is_value_type = compute_is_value_type(flags, element_type, is_net7);
    let instance_size = compute_instance_size(
        flags,
        base_size,
        is_value_type,
        image.ptr_size as u32,
        is_net7,
    );

    Some(RawMt {
        va,
        flags,
        component_size,
        element_type,
        is_value_type,
        base_size,
        instance_size,
        related_type_va,
        hash_code,
        has_pointers,
        has_finalizer,
        is_generic,
        has_dispatch_map,
        has_sealed_vtable,
        vtable,
        sealed_vtable,
        interfaces,
        interface_impls,
        generic_def_mt_va,
        generic_comp_va,
    })
}
