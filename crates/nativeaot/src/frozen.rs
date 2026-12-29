use crate::binary::VirtualImage;
use crate::method_table::{CrawlResult, ELEM_CLASS, ELEM_SZARRAY, ELEM_VALUETYPE};
use crate::rehydrate::HydrationResult;
use crate::rtr::{find_section, RtrSection, SECTION_FROZEN_OBJECT_REGION};
use crate::simd::{scan_aligned_u32_in_range, scan_aligned_u64_in_range};
use serde::Serialize;
use std::collections::HashSet;

const MAX_STRING_LEN: usize = 0x1_0000;
const MAX_ARRAY_LEN: u32 = 0x1_0000;

#[derive(Clone, Debug, Serialize)]
pub struct FrozenString {
    pub va: u64,
    pub rva: u64,
    pub length: usize,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FrozenObject {
    pub kind: &'static str,
    pub va: u64,
    pub rva: u64,
    pub mt_va: u64,
    pub type_name: String,
    pub array_length: Option<u32>,
    pub base_size: u32,
}

pub struct FrozenExtractResult {
    pub strings: Vec<FrozenString>,
    pub objects: Vec<FrozenObject>,
}

pub fn extract_frozen_objects(
    image: &VirtualImage,
    sections: &[RtrSection],
    hydration: &HydrationResult,
    crawl: &CrawlResult,
) -> FrozenExtractResult {
    let mut strings = Vec::new();
    let mut objects = Vec::new();
    let Some(frozen_sec) = find_section(sections, SECTION_FROZEN_OBJECT_REGION) else {
        return FrozenExtractResult { strings, objects };
    };
    if frozen_sec.is_empty() {
        return FrozenExtractResult { strings, objects };
    }

    let ptr_size = image.ptr_size as u64;
    let mut cur = frozen_sec.start;
    let end = frozen_sec.end;
    let mut linear_ok = false;

    while cur + 2 * ptr_size <= end {
        let mt_loc = cur + ptr_size;
        let Some(mt_va) = image.read_ptr(mt_loc) else {
            break;
        };
        if mt_va == 0 {
            break;
        }
        let Some(&mt_idx) = crawl.va_to_index.get(&mt_va) else {
            break;
        };
        let mt = &crawl.tables[mt_idx];
        if mt.base_size == 0 {
            break;
        }
        let length = if mt.component_size == 0 {
            0u64
        } else {
            image.read_u32(cur + 2 * ptr_size).unwrap_or(0) as u64
        };
        let raw_size =
            (mt.base_size as u64).saturating_add(length.saturating_mul(mt.component_size as u64));
        let size = raw_size.max(3 * ptr_size);
        if size > end.saturating_sub(cur) {
            break;
        }
        linear_ok = true;

        if Some(mt_va) == crawl.string_mt_va {
            let str_len = length as usize;
            if str_len <= MAX_STRING_LEN {
                let str_start = mt_loc + ptr_size + 4;
                if let Some(byte_len) = str_len.checked_mul(2) {
                    if let Some(raw) = image.read_bytes(str_start, byte_len) {
                        let mut units = Vec::with_capacity(str_len);
                        for &chunk in raw.as_chunks::<2>().0 {
                            units.push(u16::from_le_bytes(chunk));
                        }
                        strings.push(FrozenString {
                            va: mt_loc,
                            rva: image.va_to_rva(mt_loc),
                            length: str_len,
                            value: String::from_utf16_lossy(&units),
                        });
                    }
                }
            }
        } else if mt.element_type == ELEM_SZARRAY {
            if length <= MAX_ARRAY_LEN as u64 {
                objects.push(FrozenObject {
                    kind: "array",
                    va: mt_loc,
                    rva: image.va_to_rva(mt_loc),
                    mt_va,
                    type_name: mt.name.clone(),
                    array_length: Some(length as u32),
                    base_size: mt.base_size,
                });
            }
        } else if mt.element_type == ELEM_CLASS || mt.element_type == ELEM_VALUETYPE {
            objects.push(FrozenObject {
                kind: "object",
                va: mt_loc,
                rva: image.va_to_rva(mt_loc),
                mt_va,
                type_name: mt.name.clone(),
                array_length: None,
                base_size: mt.base_size,
            });
        }

        let aligned = (size.saturating_add(7)) & !7u64;
        if aligned == 0 {
            break;
        }
        cur = cur.saturating_add(aligned);
    }

    if linear_ok && (!strings.is_empty() || !objects.is_empty()) {
        strings.sort_by_key(|s| s.va);
        objects.sort_by_key(|o| o.va);
        return FrozenExtractResult { strings, objects };
    }

    let mut locations: Vec<u64> = hydration
        .pointer_locations
        .iter()
        .copied()
        .filter(|&va| va >= frozen_sec.start && va < frozen_sec.end)
        .collect();

    if locations.is_empty() {
        let (min_va, max_va) = image.image_va_bounds();
        if let Some(slice) = image.read_slice_clamped(frozen_sec.start, frozen_sec.end) {
            if image.ptr_size == 4 {
                for off in scan_aligned_u32_in_range(slice, min_va as u32, max_va as u32) {
                    locations.push(frozen_sec.start.saturating_add(off as u64));
                }
            } else {
                for off in scan_aligned_u64_in_range(slice, min_va, max_va) {
                    locations.push(frozen_sec.start.saturating_add(off as u64));
                }
            }
        }
    }

    let mut seen_va = HashSet::new();
    for loc in locations {
        if !seen_va.insert(loc) {
            continue;
        }
        let Some(mt_va) = image.read_ptr(loc) else {
            continue;
        };
        let Some(&mt_idx) = crawl.va_to_index.get(&mt_va) else {
            continue;
        };
        let mt = &crawl.tables[mt_idx];

        if Some(mt_va) == crawl.string_mt_va {
            let Some(len) = image.read_u32(loc + ptr_size).map(|v| v as usize) else {
                continue;
            };
            if len > MAX_STRING_LEN {
                continue;
            }
            let str_start = loc + ptr_size + 4;
            let byte_len = match len.checked_mul(2) {
                Some(n) => n,
                None => continue,
            };
            let Some(raw) = image.read_bytes(str_start, byte_len) else {
                continue;
            };
            if let Some(term) = image.read_u16(str_start + byte_len as u64) {
                if term != 0 {
                    continue;
                }
            }
            let mut units = Vec::with_capacity(len);
            for &chunk in raw.as_chunks::<2>().0 {
                units.push(u16::from_le_bytes(chunk));
            }
            let value = String::from_utf16_lossy(&units);
            strings.push(FrozenString {
                va: loc,
                rva: image.va_to_rva(loc),
                length: len,
                value,
            });
        } else if mt.element_type == ELEM_SZARRAY {
            let Some(len) = image.read_u32(loc + ptr_size) else {
                continue;
            };
            if len > MAX_ARRAY_LEN {
                continue;
            }
            objects.push(FrozenObject {
                kind: "array",
                va: loc,
                rva: image.va_to_rva(loc),
                mt_va,
                type_name: mt.name.clone(),
                array_length: Some(len),
                base_size: mt.base_size,
            });
        } else if mt.element_type == ELEM_CLASS || mt.element_type == ELEM_VALUETYPE {
            objects.push(FrozenObject {
                kind: "object",
                va: loc,
                rva: image.va_to_rva(loc),
                mt_va,
                type_name: mt.name.clone(),
                array_length: None,
                base_size: mt.base_size,
            });
        }
    }

    strings.sort_by_key(|s| s.va);
    objects.sort_by_key(|o| o.va);
    FrozenExtractResult { strings, objects }
}
