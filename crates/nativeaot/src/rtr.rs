use crate::binary::VirtualImage;
use crate::simd::{scan_rtr_magic, RTR_MAGIC};
use common::{DebugError, Result};
use serde::Serialize;

pub const SECTION_STRING_TABLE: u32 = 200;
pub const SECTION_GC_STATIC_REGION: u32 = 201;
pub const SECTION_THREAD_STATIC_REGION: u32 = 202;
pub const SECTION_TYPE_MANAGER_INDIRECTION: u32 = 204;
pub const SECTION_EAGER_CCTOR: u32 = 205;
pub const SECTION_FROZEN_OBJECT_REGION: u32 = 206;
pub const SECTION_DEHYDRATED_DATA: u32 = 207;
pub const SECTION_THREAD_STATIC_OFFSET_REGION: u32 = 208;
pub const SECTION_INTERFACE_DISPATCH_CELL_INFO: u32 = 209;
pub const SECTION_INTERFACE_DISPATCH_CELL_REGION: u32 = 210;
pub const SECTION_IMPORT_ADDRESS_TABLES: u32 = 212;
pub const SECTION_MODULE_INITIALIZER_LIST: u32 = 213;
pub const SECTION_GVM_DISPATCH_CELL_INFO: u32 = 214;
pub const SECTION_GVM_DISPATCH_CELL_REGION: u32 = 215;

pub const BLOB_TYPE_MAP: u32 = 301;
pub const BLOB_ARRAY_MAP: u32 = 302;
pub const BLOB_POINTER_TYPE_MAP: u32 = 303;
pub const BLOB_FUNCTION_POINTER_TYPE_MAP: u32 = 304;
pub const BLOB_INVOKE_MAP: u32 = 306;
pub const BLOB_VIRTUAL_INVOKE_MAP: u32 = 307;
pub const BLOB_COMMON_FIXUPS_TABLE: u32 = 308;
pub const BLOB_FIELD_ACCESS_MAP: u32 = 309;
pub const BLOB_CCTOR_CONTEXT_MAP: u32 = 310;
pub const BLOB_BYREF_TYPE_MAP: u32 = 311;
pub const BLOB_EMBEDDED_METADATA: u32 = 313;
pub const BLOB_STRUCT_MARSHALLING_STUB_MAP: u32 = 316;
pub const BLOB_DELEGATE_MARSHALLING_STUB_MAP: u32 = 317;
pub const BLOB_GVM_TABLE: u32 = 318;
pub const BLOB_INTERFACE_GVM_TABLE: u32 = 319;
pub const BLOB_TYPE_TEMPLATE_MAP: u32 = 321;
pub const BLOB_GENERIC_METHODS_TEMPLATE_MAP: u32 = 322;
pub const BLOB_RESOURCE_INDEX: u32 = 324;
pub const BLOB_RESOURCE_DATA: u32 = 325;
pub const BLOB_STACKTRACE_EMBEDDED_METADATA: u32 = 326;
pub const BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN: u32 = 327;
pub const BLOB_STACKTRACE_LINE_NUMBERS: u32 = 328;
pub const BLOB_STACKTRACE_DOCUMENTS: u32 = 329;
pub const BLOB_NATIVE_LAYOUT_INFO: u32 = 330;
pub const BLOB_NATIVE_REFERENCES: u32 = 331;
pub const BLOB_GENERICS_HASHTABLE: u32 = 332;
pub const BLOB_NATIVE_STATICS: u32 = 333;
pub const BLOB_STATICS_INFO_HASHTABLE: u32 = 334;
pub const BLOB_GENERIC_METHODS_HASHTABLE: u32 = 335;
pub const BLOB_EXACT_METHOD_INSTANTIATIONS_HASHTABLE: u32 = 336;
pub const BLOB_UNBOXING_STUB_MAP: u32 = 337;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RtrEntryLayout {
    StartEnd,
    SizeStart,
}

#[derive(Clone, Debug, Serialize)]
pub struct RtrHeader {
    pub va: u64,
    pub major_version: u16,
    pub minor_version: u16,
    pub flags: u32,
    pub section_count: u16,
    pub entry_size: u8,
    pub entry_type: u8,
    pub layout: RtrEntryLayout,
    pub discovery: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RtrSection {
    pub id: u32,
    pub name: &'static str,
    pub flags_or_size: u32,
    pub start: u64,
    pub end: u64,
}

impl RtrSection {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

pub fn section_name(id: u32) -> &'static str {
    match id {
        100 => "CompilerIdentifier",
        101 => "ImportSections",
        102 => "RuntimeFunctions",
        103 => "MethodDefEntryPoints",
        104 => "ExceptionInfo",
        105 => "DebugInfo",
        106 => "DelayLoadMethodCallThunks",
        108 => "AvailableTypes",
        109 => "InstanceMethodEntryPoints",
        112 => "ManifestMetadata",
        SECTION_STRING_TABLE => "StringTable",
        SECTION_GC_STATIC_REGION => "GCStaticRegion",
        SECTION_THREAD_STATIC_REGION => "ThreadStaticRegion",
        SECTION_TYPE_MANAGER_INDIRECTION => "TypeManagerIndirection",
        SECTION_EAGER_CCTOR => "EagerCctor",
        SECTION_FROZEN_OBJECT_REGION => "FrozenObjectRegion",
        SECTION_DEHYDRATED_DATA => "DehydratedData",
        SECTION_THREAD_STATIC_OFFSET_REGION => "ThreadStaticOffsetRegion",
        SECTION_INTERFACE_DISPATCH_CELL_INFO => "InterfaceDispatchCellInfoRegion",
        SECTION_INTERFACE_DISPATCH_CELL_REGION => "InterfaceDispatchCellRegion",
        SECTION_IMPORT_ADDRESS_TABLES => "ImportAddressTables",
        SECTION_MODULE_INITIALIZER_LIST => "ModuleInitializerList",
        SECTION_GVM_DISPATCH_CELL_INFO => "GvmDispatchCellInfoRegion",
        SECTION_GVM_DISPATCH_CELL_REGION => "GvmDispatchCellRegion",
        BLOB_TYPE_MAP => "TypeMap",
        BLOB_ARRAY_MAP => "ArrayMap",
        BLOB_POINTER_TYPE_MAP => "PointerTypeMap",
        BLOB_FUNCTION_POINTER_TYPE_MAP => "FunctionPointerTypeMap",
        BLOB_INVOKE_MAP => "InvokeMap",
        BLOB_VIRTUAL_INVOKE_MAP => "VirtualInvokeMap",
        BLOB_COMMON_FIXUPS_TABLE => "CommonFixupsTable",
        BLOB_FIELD_ACCESS_MAP => "FieldAccessMap",
        BLOB_CCTOR_CONTEXT_MAP => "CCtorContextMap",
        BLOB_BYREF_TYPE_MAP => "ByRefTypeMap",
        BLOB_EMBEDDED_METADATA => "EmbeddedMetadata",
        BLOB_STRUCT_MARSHALLING_STUB_MAP => "StructMarshallingStubMap",
        BLOB_DELEGATE_MARSHALLING_STUB_MAP => "DelegateMarshallingStubMap",
        BLOB_GVM_TABLE => "GenericVirtualMethodTable",
        BLOB_INTERFACE_GVM_TABLE => "InterfaceGenericVirtualMethodTable",
        BLOB_TYPE_TEMPLATE_MAP => "TypeTemplateMap",
        BLOB_GENERIC_METHODS_TEMPLATE_MAP => "GenericMethodsTemplateMap",
        BLOB_RESOURCE_INDEX => "ResourceIndex",
        BLOB_RESOURCE_DATA => "ResourceData",
        BLOB_STACKTRACE_EMBEDDED_METADATA => "StackTraceEmbeddedMetadata",
        BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN => "StackTraceMethodRvaToTokenMapping",
        BLOB_STACKTRACE_LINE_NUMBERS => "StackTraceLineNumbers",
        BLOB_STACKTRACE_DOCUMENTS => "StackTraceDocuments",
        BLOB_NATIVE_LAYOUT_INFO => "NativeLayoutInfo",
        BLOB_NATIVE_REFERENCES => "NativeReferences",
        BLOB_GENERICS_HASHTABLE => "GenericsHashtable",
        BLOB_NATIVE_STATICS => "NativeStatics",
        BLOB_STATICS_INFO_HASHTABLE => "StaticsInfoHashtable",
        BLOB_GENERIC_METHODS_HASHTABLE => "GenericMethodsHashtable",
        BLOB_EXACT_METHOD_INSTANTIATIONS_HASHTABLE => "ExactMethodInstantiationsHashtable",
        BLOB_UNBOXING_STUB_MAP => "UnboxingStubMap",
        _ => "Unknown",
    }
}

pub fn find_section(sections: &[RtrSection], id: u32) -> Option<&RtrSection> {
    sections.iter().find(|s| s.id == id)
}

pub fn discover_rtr(
    image: &VirtualImage,
    explicit_va: Option<u64>,
) -> Result<(RtrHeader, Vec<RtrSection>)> {
    if let Some(va) = explicit_va {
        return parse_rtr_at(image, va, "explicit_override").ok_or_else(|| {
            DebugError::InvalidParameter {
                message: format!("No valid ReadyToRun header found at explicit address 0x{va:x}"),
            }
        });
    }

    for sym_name in [
        "__ReadyToRunHeader",
        "ReadyToRunHeader",
        "_ReadyToRunHeader",
    ] {
        if let Some(&va) = image.symbols.get(sym_name) {
            if let Some(parsed) = parse_rtr_at(image, va, "symbol") {
                return Ok(parsed);
            }
        }
    }

    for sym_name in ["__modules_a", "_modules_a"] {
        if let Some(&arr_va) = image.symbols.get(sym_name) {
            for i in 0..8u64 {
                let slot = arr_va.saturating_add(i * image.ptr_size as u64);
                let Some(ptr) = image.read_ptr(slot) else {
                    break;
                };
                if ptr == 0 {
                    continue;
                }
                if let Some(parsed) = parse_rtr_at(image, ptr, "modules_a_symbol") {
                    return Ok(parsed);
                }
            }
        }
    }

    let mut best: Option<(i32, RtrHeader, Vec<RtrSection>)> = None;
    let align = image.ptr_size;
    for sec in &image.sections {
        if !sec.is_read || sec.is_exec || sec.data.len() < 16 {
            continue;
        }
        for off in scan_rtr_magic(&sec.data, align) {
            let va = sec.va.saturating_add(off as u64);
            let Some((header, entries)) = parse_rtr_at(image, va, "simd_signature_scan") else {
                continue;
            };
            let score = score_rtr_candidate(&entries, image);
            if score < 2 {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|(best_score, _, _)| score > *best_score)
            {
                best = Some((score, header, entries));
            }
        }
    }

    if let Some((_, header, entries)) = best {
        Ok((header, entries))
    } else {
        Err(DebugError::InvalidParameter {
            message: "No valid .NET NativeAOT ReadyToRun (RTR\\0) directory found in binary"
                .to_string(),
        })
    }
}

fn score_rtr_candidate(entries: &[RtrSection], image: &VirtualImage) -> i32 {
    let mut score = 0i32;
    let mut valid_starts = 0i32;
    for e in entries {
        if image.is_valid_va(e.start) {
            valid_starts += 1;
        }
        match e.id {
            SECTION_TYPE_MANAGER_INDIRECTION => score += 10,
            SECTION_FROZEN_OBJECT_REGION => score += 12,
            SECTION_DEHYDRATED_DATA => score += 15,
            SECTION_GC_STATIC_REGION => score += 6,
            BLOB_TYPE_MAP | BLOB_EMBEDDED_METADATA | BLOB_COMMON_FIXUPS_TABLE => score += 8,
            BLOB_STACKTRACE_EMBEDDED_METADATA | BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN => score += 8,
            _ if (200..=399).contains(&e.id) => score += 2,
            _ => {}
        }
    }
    if valid_starts < 2 {
        return 0;
    }
    score + valid_starts
}

pub fn parse_rtr_at(
    image: &VirtualImage,
    va: u64,
    discovery: &str,
) -> Option<(RtrHeader, Vec<RtrSection>)> {
    let sig = image.read_u32(va)?;
    if sig != RTR_MAGIC {
        return None;
    }
    let major_version = image.read_u16(va + 4)?;
    let minor_version = image.read_u16(va + 6)?;
    let flags = image.read_u32(va + 8)?;
    let section_count = image.read_u16(va + 12)?;
    let entry_size = image.read_u8(va + 14)?;
    let entry_type = image.read_u8(va + 15)?;

    if !(1..=64).contains(&major_version) || !(1..=0x60).contains(&section_count) || entry_type != 1
    {
        return None;
    }

    let start_end_size = (8 + 2 * image.ptr_size) as u8;
    let size_start_size = (8 + image.ptr_size) as u8;
    let layout = if entry_size == start_end_size {
        RtrEntryLayout::StartEnd
    } else if entry_size == size_start_size {
        RtrEntryLayout::SizeStart
    } else {
        return None;
    };

    let mut entries = Vec::with_capacity(section_count as usize);
    let mut cur = va + 16;
    for _ in 0..section_count {
        let id = image.read_u32(cur)?;
        let flags_or_size = image.read_u32(cur + 4)?;
        let (start, end) = match layout {
            RtrEntryLayout::StartEnd => {
                let s = image.read_ptr(cur + 8)?;
                let e = image.read_ptr(cur + 8 + image.ptr_size as u64)?;
                let clamped_end = if e >= s { e } else { s };
                (s, clamped_end)
            }
            RtrEntryLayout::SizeStart => {
                let s = image.read_ptr(cur + 8)?;
                let e = s.saturating_add(flags_or_size as u64);
                (s, e)
            }
        };
        entries.push(RtrSection {
            id,
            name: section_name(id),
            flags_or_size,
            start,
            end,
        });
        cur += entry_size as u64;
    }

    Some((
        RtrHeader {
            va,
            major_version,
            minor_version,
            flags,
            section_count,
            entry_size,
            entry_type,
            layout,
            discovery: discovery.to_string(),
        },
        entries,
    ))
}
