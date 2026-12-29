use crate::binary::VirtualImage;
use crate::method_table::CrawlResult;
use crate::native_format::NativeArray;
use crate::rtr::{
    find_section, RtrSection, BLOB_NATIVE_REFERENCES, SECTION_GVM_DISPATCH_CELL_INFO,
    SECTION_GVM_DISPATCH_CELL_REGION, SECTION_INTERFACE_DISPATCH_CELL_INFO,
    SECTION_INTERFACE_DISPATCH_CELL_REGION,
};
use serde::Serialize;
use std::collections::HashMap;

const MAX_LOOKBACK: u32 = 100;
const CELL_SIZE: u64 = 16;

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredDispatchCell {
    pub va: u64,
    pub rva: u64,
    pub kind: &'static str,
    pub interface_mt_va: u64,
    pub interface_name: String,
    pub slot: u32,
    pub method_name: Option<String>,
}

pub fn parse_dispatch_cells(
    image: &VirtualImage,
    sections: &[RtrSection],
    crawl: &CrawlResult,
    method_name_by_va: &HashMap<u64, String>,
) -> Vec<RecoveredDispatchCell> {
    let mut out = Vec::new();
    let Some(refs_sec) = find_section(sections, BLOB_NATIVE_REFERENCES) else {
        return out;
    };

    let mut slot_names: HashMap<(u64, u16), String> = HashMap::new();
    for mt in &crawl.tables {
        for imp in &mt.interface_impls {
            let target_va = if imp.is_sealed {
                let s_idx = (imp.impl_slot as usize).saturating_sub(mt.vtable_slots.len());
                mt.sealed_vtable_slots
                    .get(s_idx)
                    .map(|s| s.body_va)
                    .unwrap_or(0)
            } else {
                mt.vtable_slots
                    .get(imp.impl_slot as usize)
                    .map(|s| s.body_va)
                    .unwrap_or(0)
            };
            if target_va == 0 {
                continue;
            }
            if let Some(full) = method_name_by_va.get(&target_va) {
                let short = full.rsplit("::").next().unwrap_or(full).to_string();
                let gdef = crawl
                    .va_to_index
                    .get(&imp.interface_mt_va)
                    .and_then(|&i| crawl.tables[i].generic_def_mt_va)
                    .unwrap_or(imp.interface_mt_va);
                slot_names
                    .entry((gdef, imp.interface_slot))
                    .or_insert(short);
            }
        }
    }

    if let (Some(info_sec), Some(cells_sec)) = (
        find_section(sections, SECTION_INTERFACE_DISPATCH_CELL_INFO),
        find_section(sections, SECTION_INTERFACE_DISPATCH_CELL_REGION),
    ) {
        if let Some(info_bytes) = image.read_slice_clamped(info_sec.start, info_sec.end) {
            if let Some(targets) = NativeArray::parse(info_bytes) {
                let cell_count = (cells_sec.len() / CELL_SIZE) as u32;
                let reader = targets.reader();
                for i in 0..cell_count {
                    let mut j = i;
                    let floor = i.saturating_sub(MAX_LOOKBACK.saturating_sub(1));
                    loop {
                        if let Some(off) = targets.try_get_at(j) {
                            if let (Some((ref_idx, next)), true) =
                                (reader.decode_unsigned(off), true)
                            {
                                if let Some((slot, _)) = reader.decode_unsigned(next) {
                                    let ref_slot = refs_sec
                                        .start
                                        .saturating_add((ref_idx as u64).saturating_mul(4));
                                    if ref_slot + 4 <= refs_sec.end {
                                        if let Some(iface_va) = image.read_relptr32(ref_slot) {
                                            if iface_va != 0 && image.is_valid_va(iface_va) {
                                                let (iface_name, gdef) = match crawl
                                                    .va_to_index
                                                    .get(&iface_va)
                                                {
                                                    Some(&idx) => {
                                                        let mt = &crawl.tables[idx];
                                                        (
                                                            mt.name.clone(),
                                                            mt.generic_def_mt_va
                                                                .unwrap_or(iface_va),
                                                        )
                                                    }
                                                    None => (format!("MT_{iface_va:x}"), iface_va),
                                                };
                                                let method_name =
                                                    slot_names.get(&(gdef, slot as u16)).cloned();
                                                let va = cells_sec
                                                    .start
                                                    .saturating_add((i as u64) * CELL_SIZE);
                                                out.push(RecoveredDispatchCell {
                                                    va,
                                                    rva: image.va_to_rva(va),
                                                    kind: "interface",
                                                    interface_mt_va: iface_va,
                                                    interface_name: iface_name,
                                                    slot,
                                                    method_name,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                            break;
                        }
                        if j <= floor {
                            break;
                        }
                        j -= 1;
                    }
                }
            }
        }
    }

    if let (Some(info_sec), Some(cells_sec)) = (
        find_section(sections, SECTION_GVM_DISPATCH_CELL_INFO),
        find_section(sections, SECTION_GVM_DISPATCH_CELL_REGION),
    ) {
        if let Some(info_bytes) = image.read_slice_clamped(info_sec.start, info_sec.end) {
            if let Some(targets) = NativeArray::parse(info_bytes) {
                let cell_count = (cells_sec.len() / CELL_SIZE) as u32;
                let reader = targets.reader();
                for i in 0..cell_count {
                    if let Some(off) = targets.try_get_at(i) {
                        if let Some((ref_idx, _)) = reader.decode_unsigned(off) {
                            let ref_slot = refs_sec
                                .start
                                .saturating_add((ref_idx as u64).saturating_mul(4));
                            let target_va = if ref_slot + 4 <= refs_sec.end {
                                image.read_relptr32(ref_slot).unwrap_or(0)
                            } else {
                                0
                            };
                            let va = cells_sec.start.saturating_add((i as u64) * CELL_SIZE);
                            out.push(RecoveredDispatchCell {
                                va,
                                rva: image.va_to_rva(va),
                                kind: "gvm",
                                interface_mt_va: target_va,
                                interface_name: format!("GVM_{target_va:x}"),
                                slot: i,
                                method_name: None,
                            });
                        }
                    }
                }
            }
        }
    }

    out
}
