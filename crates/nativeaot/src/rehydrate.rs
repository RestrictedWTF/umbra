use crate::binary::VirtualImage;
use crate::rtr::{find_section, RtrEntryLayout, RtrHeader, RtrSection, SECTION_DEHYDRATED_DATA};
use crate::simd::{scan_aligned_u32_in_range, scan_aligned_u64_in_range};
use serde::Serialize;

const CMD_COPY: u8 = 0x00;
const CMD_ZERO_FILL: u8 = 0x01;
const CMD_REL_PTR32_RELOC: u8 = 0x02;
const CMD_PTR_RELOC: u8 = 0x03;
const CMD_INLINE_REL_PTR32_RELOC: u8 = 0x04;
const CMD_INLINE_PTR_RELOC: u8 = 0x05;

const CMD_MASK: u8 = 0x07;
const CMD_PAYLOAD_SHIFT: u8 = 3;
const MAX_SHORT_PAYLOAD: usize = (1 << (8 - CMD_PAYLOAD_SHIFT)) - 1 - 3;
const MAX_HYDRATED_BYTES: usize = 256 * 1024 * 1024;
const MAX_COMMANDS: usize = 16_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HydrationMode {
    DehydratedNet8To10,
    DehydratedNet11Plus,
    RelocationFallback,
    SimdPointerScanFallback,
}

#[derive(Clone, Debug, Serialize)]
pub struct HydrationResult {
    pub mode: HydrationMode,
    pub hydration_base: Option<u64>,
    pub hydrated_size: usize,
    pub command_count: usize,
    #[serde(skip)]
    pub pointer_locations: Vec<u64>,
    pub pointer_count: usize,
    pub scan_range: (u64, u64),
    pub warnings: Vec<String>,
}

pub fn rehydrate_or_scan(
    image: &mut VirtualImage,
    rtr: &RtrHeader,
    sections: &[RtrSection],
) -> HydrationResult {
    let mut warnings = Vec::new();
    if let Some(dehy) = find_section(sections, SECTION_DEHYDRATED_DATA) {
        if dehy.len() >= 8 {
            match try_rehydrate(image, rtr, dehy) {
                Ok(mut res) => {
                    res.warnings.extend(warnings);
                    return res;
                }
                Err(msg) => {
                    warnings.push(format!(
                        "DehydratedData rehydration failed ({msg}); falling back to pointer scan"
                    ));
                }
            }
        }
    }

    let (min_va, max_va) = image.image_va_bounds();
    if !image.reloc_vas.is_empty() {
        let pointer_locations: Vec<u64> = image
            .reloc_vas
            .iter()
            .copied()
            .filter(|&va| {
                image.is_non_exec_data_va(va)
                    && image
                        .read_ptr(va)
                        .is_some_and(|t| t >= min_va && t < max_va)
            })
            .collect();
        if !pointer_locations.is_empty() {
            let pointer_count = pointer_locations.len();
            return HydrationResult {
                mode: HydrationMode::RelocationFallback,
                hydration_base: None,
                hydrated_size: 0,
                command_count: 0,
                pointer_locations,
                pointer_count,
                scan_range: (min_va, max_va),
                warnings,
            };
        }
    }

    let mut pointer_locations = Vec::new();
    for sec in &image.sections {
        if !sec.is_read || sec.is_exec || sec.data.len() < image.ptr_size {
            continue;
        }
        if image.ptr_size == 4 {
            for off in scan_aligned_u32_in_range(&sec.data, min_va as u32, max_va as u32) {
                pointer_locations.push(sec.va.saturating_add(off as u64));
            }
        } else {
            for off in scan_aligned_u64_in_range(&sec.data, min_va, max_va) {
                pointer_locations.push(sec.va.saturating_add(off as u64));
            }
        }
    }
    let pointer_count = pointer_locations.len();
    HydrationResult {
        mode: HydrationMode::SimdPointerScanFallback,
        hydration_base: None,
        hydrated_size: 0,
        command_count: 0,
        pointer_locations,
        pointer_count,
        scan_range: (min_va, max_va),
        warnings,
    }
}

fn try_rehydrate(
    image: &mut VirtualImage,
    rtr: &RtrHeader,
    dehy: &RtrSection,
) -> Result<HydrationResult, String> {
    let hydration_base = image
        .read_relptr32(dehy.start)
        .ok_or_else(|| "cannot read hydration base relptr32".to_string())?;
    if !image.is_valid_va(hydration_base) {
        return Err(format!(
            "hydration base 0x{hydration_base:x} outside image sections"
        ));
    }

    let use_net11_header = rtr.layout == RtrEntryLayout::SizeStart || rtr.major_version >= 17;
    let (mode, mut cur, cmd_end, fixups_start) = if use_net11_header {
        let len_i32 = image
            .read_i32(dehy.start + 4)
            .ok_or_else(|| "cannot read net11 dehydrated stream length".to_string())?;
        if len_i32 < 8 {
            return Err(format!("invalid net11 dehydrated stream length {len_i32}"));
        }
        let end = dehy.start.saturating_add(len_i32 as u64);
        if end > dehy.end {
            return Err(format!(
                "net11 dehydrated stream end 0x{end:x} exceeds section end 0x{:x}",
                dehy.end
            ));
        }
        (HydrationMode::DehydratedNet11Plus, dehy.start + 8, end, end)
    } else {
        (
            HydrationMode::DehydratedNet8To10,
            dehy.start + 4,
            dehy.end,
            dehy.end,
        )
    };

    let mut out = Vec::new();
    let mut pointer_locations = Vec::new();
    let mut command_count = 0usize;
    let ptr_size = image.ptr_size;

    while cur < cmd_end {
        command_count += 1;
        if command_count > MAX_COMMANDS {
            return Err("exceeded maximum dehydrated command count".to_string());
        }
        let (cmd, payload, next_cur) = decode_command(image, cur, cmd_end)?;
        cur = next_cur;

        match cmd {
            CMD_COPY => {
                if out.len().saturating_add(payload) > MAX_HYDRATED_BYTES {
                    return Err("hydrated output exceeded safety cap".to_string());
                }
                if cur.saturating_add(payload as u64) > cmd_end {
                    return Err("COPY payload exceeded dehydrated stream".to_string());
                }
                let slice = image
                    .read_bytes(cur, payload)
                    .ok_or_else(|| format!("COPY read failed at 0x{cur:x}"))?;
                out.extend_from_slice(slice);
                cur = cur.saturating_add(payload as u64);
            }
            CMD_ZERO_FILL => {
                if out.len().saturating_add(payload) > MAX_HYDRATED_BYTES {
                    return Err("hydrated output exceeded safety cap".to_string());
                }
                out.resize(out.len() + payload, 0u8);
            }
            CMD_REL_PTR32_RELOC => {
                let fixup_va = fixups_start.saturating_add((payload as u64).saturating_mul(4));
                let target = image
                    .read_relptr32(fixup_va)
                    .ok_or_else(|| format!("RelPtr32 fixup out of bounds at 0x{fixup_va:x}"))?;
                let dest_va = hydration_base.saturating_add(out.len() as u64);
                let delta = (target as i64).wrapping_sub(dest_va as i64) as i32;
                out.extend_from_slice(&delta.to_le_bytes());
            }
            CMD_PTR_RELOC => {
                let fixup_va = fixups_start.saturating_add((payload as u64).saturating_mul(4));
                let target = image
                    .read_relptr32(fixup_va)
                    .ok_or_else(|| format!("PtrReloc fixup out of bounds at 0x{fixup_va:x}"))?;
                let dest_va = hydration_base.saturating_add(out.len() as u64);
                pointer_locations.push(dest_va);
                if ptr_size == 4 {
                    out.extend_from_slice(&(target as u32).to_le_bytes());
                } else {
                    out.extend_from_slice(&target.to_le_bytes());
                }
            }
            CMD_INLINE_REL_PTR32_RELOC => {
                for _ in 0..payload {
                    if cur.saturating_add(4) > cmd_end {
                        return Err("InlineRelPtr32Reloc exceeded stream".to_string());
                    }
                    let target = image
                        .read_relptr32(cur)
                        .ok_or_else(|| format!("InlineRelPtr32 read failed at 0x{cur:x}"))?;
                    cur = cur.saturating_add(4);
                    let dest_va = hydration_base.saturating_add(out.len() as u64);
                    let delta = (target as i64).wrapping_sub(dest_va as i64) as i32;
                    out.extend_from_slice(&delta.to_le_bytes());
                }
            }
            CMD_INLINE_PTR_RELOC => {
                for _ in 0..payload {
                    if cur.saturating_add(4) > cmd_end {
                        return Err("InlinePtrReloc exceeded stream".to_string());
                    }
                    let target = image
                        .read_relptr32(cur)
                        .ok_or_else(|| format!("InlinePtrReloc read failed at 0x{cur:x}"))?;
                    cur = cur.saturating_add(4);
                    let dest_va = hydration_base.saturating_add(out.len() as u64);
                    pointer_locations.push(dest_va);
                    if ptr_size == 4 {
                        out.extend_from_slice(&(target as u32).to_le_bytes());
                    } else {
                        out.extend_from_slice(&target.to_le_bytes());
                    }
                }
            }
            other => {
                return Err(format!(
                    "unknown dehydration opcode 0x{other:x} at 0x{cur:x}"
                ));
            }
        }
    }

    if !out.is_empty() && !image.write_bytes(hydration_base, &out) {
        return Err(format!(
            "failed to commit {} hydrated bytes to 0x{hydration_base:x}",
            out.len()
        ));
    }

    let hydrated_size = out.len();
    let hydrated_end = hydration_base.saturating_add(hydrated_size as u64);
    let pointer_count = pointer_locations.len();
    Ok(HydrationResult {
        mode,
        hydration_base: Some(hydration_base),
        hydrated_size,
        command_count,
        pointer_locations,
        pointer_count,
        scan_range: (hydration_base, hydrated_end),
        warnings: Vec::new(),
    })
}

fn decode_command(
    image: &VirtualImage,
    cur: u64,
    cmd_end: u64,
) -> Result<(u8, usize, u64), String> {
    let b = image
        .read_u8(cur)
        .ok_or_else(|| format!("failed reading command byte at 0x{cur:x}"))?;
    let cmd = b & CMD_MASK;
    let mut payload = (b >> CMD_PAYLOAD_SHIFT) as usize;
    let mut next = cur + 1;
    if payload > MAX_SHORT_PAYLOAD {
        let extra = payload - MAX_SHORT_PAYLOAD;
        if extra > 3 || next.saturating_add(extra as u64) > cmd_end {
            return Err(format!(
                "invalid extended payload length {extra} at 0x{cur:x}"
            ));
        }
        let mut val = 0usize;
        for i in 0..extra {
            let eb = image
                .read_u8(next + i as u64)
                .ok_or_else(|| "truncated command payload".to_string())?;
            val |= (eb as usize) << (i * 8);
        }
        payload = val.saturating_add(MAX_SHORT_PAYLOAD);
        next += extra as u64;
    }
    Ok((cmd, payload, next))
}
