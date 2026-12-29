use crate::catalogue::{nativeaot_entries, Dispatcher};
use crate::engine::NativeAotManager;
use crate::rehydrate::HydrationMode;
use crate::rtr::{
    RtrEntryLayout, BLOB_COMMON_FIXUPS_TABLE, BLOB_EMBEDDED_METADATA,
    BLOB_STACKTRACE_EMBEDDED_METADATA, BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN, BLOB_TYPE_MAP,
    SECTION_DEHYDRATED_DATA, SECTION_FROZEN_OBJECT_REGION,
};
use crate::simd::{
    scan_aligned_u64_in_range_scalar, scan_aligned_u64_in_range_with, scan_rtr_magic_scalar,
    scan_rtr_magic_with, SimdBackend, RTR_MAGIC,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

const IMAGE_BASE: u64 = 0x1_4000_0000;
const TEXT_RVA: u32 = 0x1000;
const TEXT_VA: u64 = IMAGE_BASE + TEXT_RVA as u64;
const RDATA_RVA: u32 = 0x2000;
const RDATA_VA: u64 = IMAGE_BASE + RDATA_RVA as u64;
const HYDRATED_RVA: u32 = 0x4000;
const HYDRATED_VA: u64 = IMAGE_BASE + HYDRATED_RVA as u64;
const SEC_SIZE: usize = 0x1000;

fn enc_unsigned(out: &mut Vec<u8>, val: u32) {
    if val < 0x80 {
        out.push((val << 1) as u8);
    } else if val < 0x4000 {
        let v = (val << 2) | 1;
        out.push(v as u8);
        out.push((v >> 8) as u8);
    } else if val < 0x20_0000 {
        let v = (val << 3) | 3;
        out.push(v as u8);
        out.push((v >> 8) as u8);
        out.push((v >> 16) as u8);
    } else {
        out.push(0x0F);
        out.extend_from_slice(&val.to_le_bytes());
    }
}

fn enc_signed(out: &mut Vec<u8>, val: i32) {
    if (-64..=63).contains(&val) {
        out.push(((val << 1) as u8) & 0xFE);
    } else if (-8192..=8191).contains(&val) {
        let v = ((val << 2) | 1) as u32;
        out.push(v as u8);
        out.push((v >> 8) as u8);
    } else {
        out.push(0x0F);
        out.extend_from_slice(&val.to_le_bytes());
    }
}

fn enc_handle(out: &mut Vec<u8>, handle_type: u8, offset: u32) {
    enc_unsigned(out, (offset << 7) | (handle_type as u32 & 0x7F));
}

fn enc_token(handle_type: u8, offset: u32) -> u32 {
    ((handle_type as u32) << 25) | (offset & 0x01FF_FFFF)
}

fn enc_string(blob: &mut Vec<u8>, s: &str) -> u32 {
    let off = blob.len() as u32;
    enc_unsigned(blob, s.len() as u32);
    blob.extend_from_slice(s.as_bytes());
    off
}

fn enc_dehy_cmd(out: &mut Vec<u8>, cmd: u8, payload: usize) {
    let max_short = 28usize;
    if payload <= max_short {
        out.push((cmd & 0x07) | ((payload as u8) << 3));
    } else {
        let rem = payload - max_short;
        let bytes = rem.to_le_bytes();
        let extra = if rem <= 0xFF {
            1
        } else if rem <= 0xFFFF {
            2
        } else {
            3
        };
        out.push((cmd & 0x07) | (((max_short + extra) as u8) << 3));
        out.extend_from_slice(&bytes[..extra]);
    }
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_pe64(text: &[u8], rdata: &[u8], hydrated_vsize: usize) -> Vec<u8> {
    let mut pe = vec![0u8; 0x400 + SEC_SIZE + SEC_SIZE];
    pe[0..2].copy_from_slice(b"MZ");
    put_u32(&mut pe, 0x3C, 0x80);

    let pe_off = 0x80usize;
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    put_u16(&mut pe, pe_off + 4, 0x8664);
    put_u16(&mut pe, pe_off + 6, 3);
    put_u16(&mut pe, pe_off + 20, 0xF0);
    put_u16(&mut pe, pe_off + 22, 0x0022);

    let opt = pe_off + 24;
    put_u16(&mut pe, opt, 0x020B);
    put_u32(&mut pe, opt + 16, TEXT_RVA);
    put_u64(&mut pe, opt + 24, IMAGE_BASE);
    put_u32(&mut pe, opt + 32, 0x1000);
    put_u32(&mut pe, opt + 36, 0x200);
    put_u32(&mut pe, opt + 56, 0x5000);
    put_u32(&mut pe, opt + 60, 0x400);
    put_u32(&mut pe, opt + 108, 16);

    let sh = opt + 0xF0;
    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsize: u32,
                     rva: u32,
                     rsize: u32,
                     rptr: u32,
                     chars: u32| {
        let o = sh + idx * 40;
        buf[o..o + 8].copy_from_slice(name);
        put_u32(buf, o + 8, vsize);
        put_u32(buf, o + 12, rva);
        put_u32(buf, o + 16, rsize);
        put_u32(buf, o + 20, rptr);
        put_u32(buf, o + 36, chars);
    };
    write_sec(
        &mut pe,
        0,
        b".managed",
        SEC_SIZE as u32,
        TEXT_RVA,
        SEC_SIZE as u32,
        0x400,
        0x6000_0020,
    );
    write_sec(
        &mut pe,
        1,
        b".rdata\0\0",
        SEC_SIZE as u32,
        RDATA_RVA,
        SEC_SIZE as u32,
        0x400 + SEC_SIZE as u32,
        0x4000_0040,
    );
    write_sec(
        &mut pe,
        2,
        b"hydrated",
        hydrated_vsize as u32,
        HYDRATED_RVA,
        0,
        0,
        0xC000_0080,
    );

    let t_len = text.len().min(SEC_SIZE);
    pe[0x400..0x400 + t_len].copy_from_slice(&text[..t_len]);
    let r_off = 0x400 + SEC_SIZE;
    let r_len = rdata.len().min(SEC_SIZE);
    pe[r_off..r_off + r_len].copy_from_slice(&rdata[..r_len]);
    pe
}

fn build_single_bucket_hashtable(entry_payloads: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x00);
    let table_len = 2usize;
    let mut body = Vec::new();
    for payload in entry_payloads {
        body.push(0x01);
        let rel_pos = body.len();
        let data_off = (table_len + rel_pos + 2) as i32;
        let _ = data_off;
        enc_signed(&mut body, 2);
        let _ = payload;
    }
    out.clear();
    out.push(0x01);
    let index_table_size = 4usize;
    let mut entries_bytes = Vec::new();
    let mut targets_bytes = Vec::new();
    let mut entry_offsets = Vec::new();
    for _p in entry_payloads {
        entry_offsets.push(entries_bytes.len());
        entries_bytes.push(0x01);
        entries_bytes.push(0x00);
        entries_bytes.push(0x00);
    }
    let start_of_entries = index_table_size;
    let end_of_entries = start_of_entries + entries_bytes.len();
    let mut target_offsets = Vec::new();
    for p in entry_payloads {
        target_offsets.push(end_of_entries + targets_bytes.len());
        targets_bytes.extend_from_slice(p);
    }
    entries_bytes.clear();
    let mut rewritten = Vec::new();
    for t_off in &target_offsets {
        rewritten.push(0x01);
        let cur_pos = start_of_entries + rewritten.len();
        let delta = (*t_off as i32) - (cur_pos as i32);
        let mut tmp = Vec::new();
        enc_signed(&mut tmp, delta);
        if tmp.len() == 1 {
            rewritten.push(tmp[0]);
            rewritten.push(0);
        } else {
            rewritten.extend_from_slice(&tmp);
        }
    }
    let _ = rewritten;

    out.clear();
    out.push(0x02);
    let idx_bytes = 8usize;
    let entry_slot_size = 6usize;
    let entries_start = idx_bytes;
    let targets_start = entries_start + entry_payloads.len() * entry_slot_size;
    let mut payload_buf = Vec::new();
    let mut entry_buf = Vec::new();
    for p in entry_payloads {
        let target_rel = targets_start + payload_buf.len();
        payload_buf.extend_from_slice(p);
        let cur_rel = entries_start + entry_buf.len() + 1;
        let delta = (target_rel as i32) - (cur_rel as i32);
        entry_buf.push(0x01);
        entry_buf.push(0x0F);
        entry_buf.extend_from_slice(&delta.to_le_bytes());
    }
    let end_entries = entries_start + entry_buf.len();
    out.extend_from_slice(&(entries_start as u32).to_le_bytes());
    out.extend_from_slice(&(end_entries as u32).to_le_bytes());
    out.extend_from_slice(&entry_buf);
    out.extend_from_slice(&payload_buf);
    out
}

fn build_metadata_blob() -> (Vec<u8>, u32, u32, u32, u32, u32) {
    let mut md = Vec::new();
    md.extend_from_slice(&3_735_937_021u32.to_le_bytes());
    enc_unsigned(&mut md, 0);

    let ns_sys = md.len() as u32;
    let s_sys = enc_string_after(&mut md, "System");
    let _ = (ns_sys, s_sys);

    let mut md = Vec::new();
    md.extend_from_slice(&3_735_937_021u32.to_le_bytes());
    enc_unsigned(&mut md, 0);

    let str_system = enc_string(&mut md, "System");
    let str_mygame = enc_string(&mut md, "MyGame");
    let str_object = enc_string(&mut md, "Object");
    let str_string = enc_string(&mut md, "String");
    let str_player = enc_string(&mut md, "Player");
    let str_health = enc_string(&mut md, "Health");
    let str_tick = enc_string(&mut md, "Tick");

    let ns_system_off = md.len() as u32;
    enc_handle(&mut md, 56, 0);
    enc_unsigned(&mut md, str_system);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);

    let ns_mygame_off = md.len() as u32;
    enc_handle(&mut md, 56, 0);
    enc_unsigned(&mut md, str_mygame);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);

    let field_health_off = md.len() as u32;
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, str_health);
    enc_unsigned(&mut md, 0);
    enc_handle(&mut md, 0, 0);
    enc_unsigned(&mut md, 0x10);
    enc_unsigned(&mut md, 0);

    let method_tick_off = md.len() as u32;
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, str_tick);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);
    enc_unsigned(&mut md, 0);

    let emit_td =
        |buf: &mut Vec<u8>, ns_off: u32, name_off: u32, methods: &[u32], fields: &[u32]| -> u32 {
            let off = buf.len() as u32;
            enc_unsigned(buf, 0);
            enc_handle(buf, 0, 0);
            enc_unsigned(buf, ns_off);
            enc_unsigned(buf, name_off);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, methods.len() as u32);
            for &m in methods {
                enc_unsigned(buf, m);
            }
            enc_unsigned(buf, fields.len() as u32);
            for &f in fields {
                enc_unsigned(buf, f);
            }
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            enc_unsigned(buf, 0);
            off
        };

    let td_object = emit_td(&mut md, ns_system_off, str_object, &[], &[]);
    let td_string = emit_td(&mut md, ns_system_off, str_string, &[], &[]);
    let td_player = emit_td(
        &mut md,
        ns_mygame_off,
        str_player,
        &[method_tick_off],
        &[field_health_off],
    );

    (
        md,
        td_object,
        td_string,
        td_player,
        str_tick,
        field_health_off,
    )
}

fn enc_string_after(md: &mut Vec<u8>, s: &str) -> u32 {
    enc_string(md, s)
}

fn build_synthetic_dehydrated_pe(net11: bool) -> Vec<u8> {
    let mut text = vec![0u8; 0x300];
    let fn_obj_ts = TEXT_VA;
    let fn_obj_eq = TEXT_VA + 0x10;
    let fn_obj_gh = TEXT_VA + 0x20;
    let fn_player_tick = TEXT_VA + 0x40;
    text[0x00] = 0xC3;
    text[0x10] = 0xC3;
    text[0x20] = 0xC3;
    let target_str_va = HYDRATED_VA + 0x200;
    let rip_next = fn_player_tick + 7;
    let disp = (target_str_va as i64 - rip_next as i64) as i32;
    text[0x40..0x43].copy_from_slice(&[0x48, 0x8D, 0x05]);
    put_i32(&mut text, 0x43, disp);
    text[0x47] = 0xC3;

    let obj_mt_va = HYDRATED_VA;
    let str_mt_va = HYDRATED_VA + 0x040;
    let iface_mt_va = HYDRATED_VA + 0x080;
    let player_mt_va = HYDRATED_VA + 0x0A0;
    let arr_mt_va = HYDRATED_VA + 0x100;
    let frozen_start = HYDRATED_VA + 0x200;
    let frozen_arr_va = HYDRATED_VA + 0x240;
    let frozen_obj_va = HYDRATED_VA + 0x260;

    let mut hydrated = vec![0u8; 0x280];
    let mut ptr_sites: Vec<(usize, u64)> = Vec::new();
    let mut rel32_sites: Vec<(usize, u64)> = Vec::new();

    put_u32(&mut hydrated, 0x000, 0x5000_0000);
    put_u32(&mut hydrated, 0x004, 0x18);
    put_u16(&mut hydrated, 0x010, 3);
    put_u16(&mut hydrated, 0x012, 0);
    ptr_sites.push((0x018, fn_obj_ts));
    ptr_sites.push((0x020, fn_obj_eq));
    ptr_sites.push((0x028, fn_obj_gh));

    put_u32(&mut hydrated, 0x040, 0x5000_0000);
    put_u32(&mut hydrated, 0x044, 0x16);
    ptr_sites.push((0x048, obj_mt_va));
    put_u16(&mut hydrated, 0x050, 3);
    put_u16(&mut hydrated, 0x052, 0);
    ptr_sites.push((0x058, fn_obj_ts));
    ptr_sites.push((0x060, fn_obj_eq));
    ptr_sites.push((0x068, fn_obj_gh));

    put_u32(&mut hydrated, 0x080, 0x5400_0000);
    put_u32(&mut hydrated, 0x084, 0x00);
    put_u16(&mut hydrated, 0x090, 0);
    put_u16(&mut hydrated, 0x092, 0);

    put_u32(&mut hydrated, 0x0A0, 0x5100_0000);
    put_u32(&mut hydrated, 0x0A4, 0x20);
    ptr_sites.push((0x0A8, obj_mt_va));
    put_u16(&mut hydrated, 0x0B0, 4);
    put_u16(&mut hydrated, 0x0B2, 1);
    ptr_sites.push((0x0B8, fn_obj_ts));
    ptr_sites.push((0x0C0, fn_obj_eq));
    ptr_sites.push((0x0C8, fn_obj_gh));
    ptr_sites.push((0x0D0, fn_player_tick));
    ptr_sites.push((0x0D8, iface_mt_va));
    rel32_sites.push((0x0E0, fn_player_tick));

    put_u32(&mut hydrated, 0x100, 0x6000_0000);
    put_u32(&mut hydrated, 0x104, 0x18);
    ptr_sites.push((0x108, str_mt_va));
    put_u16(&mut hydrated, 0x110, 0);
    put_u16(&mut hydrated, 0x112, 0);

    ptr_sites.push((0x200, str_mt_va));
    let hello: Vec<u16> = "HelloNativeAOT".encode_utf16().collect();
    put_u32(&mut hydrated, 0x208, hello.len() as u32);
    for (i, ch) in hello.iter().enumerate() {
        put_u16(&mut hydrated, 0x20C + i * 2, *ch);
    }

    ptr_sites.push((0x240, arr_mt_va));
    put_u32(&mut hydrated, 0x248, 3);

    ptr_sites.push((0x260, player_mt_va));
    put_u32(&mut hydrated, 0x268, 42);

    let frozen_end = HYDRATED_VA + 0x280;

    let mut rdata = vec![0u8; 0xF00];
    let ver = b"10.0.16+70751fcf860123456789abcdef0123456789abcd\0";
    rdata[0x800..0x800 + ver.len()].copy_from_slice(ver);

    let (md_bytes, td_obj, td_str, td_player, str_tick_off, _) = build_metadata_blob();
    let md_off = 0x200usize;
    let md_va = RDATA_VA + md_off as u64;
    rdata[md_off..md_off + md_bytes.len()].copy_from_slice(&md_bytes);

    let fixups_off = 0x400usize;
    let fixups_va = RDATA_VA + fixups_off as u64;
    let mut put_fixup = |idx: usize, target: u64| {
        let slot = fixups_off + idx * 4;
        let slot_va = RDATA_VA + slot as u64;
        let d = (target as i64 - slot_va as i64) as i32;
        put_i32(&mut rdata, slot, d);
    };
    put_fixup(0, obj_mt_va);
    put_fixup(1, str_mt_va);
    put_fixup(2, player_mt_va);
    let fixups_end_va = fixups_va + 12;

    let mut e0 = Vec::new();
    enc_unsigned(&mut e0, 0);
    enc_unsigned(&mut e0, enc_token(58, td_obj));
    let mut e1 = Vec::new();
    enc_unsigned(&mut e1, 1);
    enc_unsigned(&mut e1, enc_token(58, td_str));
    let mut e2 = Vec::new();
    enc_unsigned(&mut e2, 2);
    enc_unsigned(&mut e2, enc_token(58, td_player));
    let tm_bytes = build_single_bucket_hashtable(&[e0, e1, e2]);
    let tm_off = 0x440usize;
    let tm_va = RDATA_VA + tm_off as u64;
    rdata[tm_off..tm_off + tm_bytes.len()].copy_from_slice(&tm_bytes);

    let st_off = 0x520usize;
    let st_va = RDATA_VA + st_off as u64;
    let mut st_bytes = Vec::new();
    st_bytes.extend_from_slice(&1u32.to_le_bytes());
    st_bytes.push(0x01 | 0x02);
    st_bytes.extend_from_slice(&enc_token(58, td_player).to_le_bytes());
    enc_unsigned(&mut st_bytes, str_tick_off);
    let rel_va = st_va + st_bytes.len() as u64;
    let st_rel = (fn_player_tick as i64 - rel_va as i64) as i32;
    st_bytes.extend_from_slice(&st_rel.to_le_bytes());
    rdata[st_off..st_off + st_bytes.len()].copy_from_slice(&st_bytes);

    let dehy_off = 0x600usize;
    let dehy_va = RDATA_VA + dehy_off as u64;
    let mut fixup_targets: Vec<u64> = Vec::new();
    let mut cmd_stream = Vec::new();
    let mut events: Vec<(usize, u8, u64)> = Vec::new();
    for &(o, t) in &ptr_sites {
        events.push((o, 8, t));
    }
    for &(o, t) in &rel32_sites {
        events.push((o, 4, t));
    }
    events.sort_by_key(|e| e.0);

    let mut pos = 0usize;
    let mut first_ptr_used_inline = false;
    let mut first_rel_used_inline = false;
    let mut inline_patches: Vec<(usize, u64)> = Vec::new();
    for (o, sz, t) in events {
        if o > pos {
            let chunk = &hydrated[pos..o];
            if chunk.iter().all(|&b| b == 0) {
                enc_dehy_cmd(&mut cmd_stream, 0x01, chunk.len());
            } else {
                enc_dehy_cmd(&mut cmd_stream, 0x00, chunk.len());
                cmd_stream.extend_from_slice(chunk);
            }
        }
        if sz == 8 {
            if !first_ptr_used_inline {
                first_ptr_used_inline = true;
                enc_dehy_cmd(&mut cmd_stream, 0x05, 1);
                inline_patches.push((cmd_stream.len(), t));
                cmd_stream.extend_from_slice(&0i32.to_le_bytes());
            } else {
                let fidx = fixup_targets.len();
                fixup_targets.push(t);
                enc_dehy_cmd(&mut cmd_stream, 0x03, fidx);
            }
        } else if !first_rel_used_inline {
            first_rel_used_inline = true;
            enc_dehy_cmd(&mut cmd_stream, 0x04, 1);
            inline_patches.push((cmd_stream.len(), t));
            cmd_stream.extend_from_slice(&0i32.to_le_bytes());
        } else {
            let fidx = fixup_targets.len();
            fixup_targets.push(t);
            enc_dehy_cmd(&mut cmd_stream, 0x02, fidx);
        }
        pos = o + sz as usize;
    }
    if pos < hydrated.len() {
        let chunk = &hydrated[pos..];
        enc_dehy_cmd(&mut cmd_stream, 0x01, chunk.len());
    }

    let hdr_len = if net11 { 8usize } else { 4usize };
    let cmd_start_in_rdata = dehy_off + hdr_len;
    for (patch_off, target) in inline_patches {
        let patch_va = RDATA_VA + (cmd_start_in_rdata + patch_off) as u64;
        let rel = (target as i64 - patch_va as i64) as i32;
        cmd_stream[patch_off..patch_off + 4].copy_from_slice(&rel.to_le_bytes());
    }

    let total_cmd_bytes = hdr_len + cmd_stream.len();
    let dehy_end_va = dehy_va + total_cmd_bytes as u64;
    let base_rel = (HYDRATED_VA as i64 - dehy_va as i64) as i32;
    put_i32(&mut rdata, dehy_off, base_rel);
    if net11 {
        put_i32(&mut rdata, dehy_off + 4, total_cmd_bytes as i32);
    }
    rdata[cmd_start_in_rdata..cmd_start_in_rdata + cmd_stream.len()].copy_from_slice(&cmd_stream);

    let dehy_fix_off = dehy_off + total_cmd_bytes;
    for (i, t) in fixup_targets.iter().enumerate() {
        let f_off = dehy_fix_off + i * 4;
        let f_va = RDATA_VA + f_off as u64;
        let rel = (*t as i64 - f_va as i64) as i32;
        put_i32(&mut rdata, f_off, rel);
    }
    let dehy_total_end_va = if net11 {
        dehy_end_va + (fixup_targets.len() * 4) as u64
    } else {
        dehy_end_va
    };

    let sections: Vec<(u32, u64, u64)> = vec![
        (SECTION_FROZEN_OBJECT_REGION, frozen_start, frozen_end),
        (SECTION_DEHYDRATED_DATA, dehy_va, dehy_total_end_va),
        (BLOB_TYPE_MAP, tm_va, tm_va + tm_bytes.len() as u64),
        (BLOB_COMMON_FIXUPS_TABLE, fixups_va, fixups_end_va),
        (BLOB_EMBEDDED_METADATA, md_va, md_va + md_bytes.len() as u64),
        (
            BLOB_STACKTRACE_EMBEDDED_METADATA,
            md_va,
            md_va + md_bytes.len() as u64,
        ),
        (
            BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN,
            st_va,
            st_va + st_bytes.len() as u64,
        ),
    ];

    let rtr_off = 0x20usize;
    put_u32(&mut rdata, rtr_off, RTR_MAGIC);
    put_u16(&mut rdata, rtr_off + 4, if net11 { 34 } else { 16 });
    put_u16(&mut rdata, rtr_off + 6, if net11 { 2 } else { 0 });
    put_u32(&mut rdata, rtr_off + 8, 0);
    put_u16(&mut rdata, rtr_off + 12, sections.len() as u16);
    let entry_size = if net11 { 0x10u8 } else { 0x18u8 };
    rdata[rtr_off + 14] = entry_size;
    rdata[rtr_off + 15] = 1;
    let mut cur = rtr_off + 16;
    for (id, s, e) in sections {
        put_u32(&mut rdata, cur, id);
        if net11 {
            put_u32(&mut rdata, cur + 4, (e - s) as u32);
            put_u64(&mut rdata, cur + 8, s);
        } else {
            put_u32(&mut rdata, cur + 4, 1);
            put_u64(&mut rdata, cur + 8, s);
            put_u64(&mut rdata, cur + 16, e);
        }
        cur += entry_size as usize;
    }

    let _ = (frozen_arr_va, frozen_obj_va);
    build_pe64(&text, &rdata, 0x400)
}

fn build_synthetic_net7_stripped_pe() -> Vec<u8> {
    let mut text = vec![0u8; 0x100];
    text[0x00] = 0xC3;
    text[0x10] = 0xC3;
    text[0x20] = 0xC3;
    let fn_ts = TEXT_VA;
    let fn_eq = TEXT_VA + 0x10;
    let fn_gh = TEXT_VA + 0x20;

    let mut rdata = vec![0u8; 0x800];
    let obj_mt = RDATA_VA + 0x100;
    let str_mt = RDATA_VA + 0x140;
    let child_mt = RDATA_VA + 0x180;
    let frozen_start = RDATA_VA + 0x200;
    let frozen_end = RDATA_VA + 0x260;

    put_u16(&mut rdata, 0x100, 0);
    put_u16(&mut rdata, 0x102, 0x14 << 11);
    put_u32(&mut rdata, 0x104, 0x18);
    put_u64(&mut rdata, 0x108, 0);
    put_u16(&mut rdata, 0x110, 3);
    put_u16(&mut rdata, 0x112, 0);
    put_u64(&mut rdata, 0x118, fn_ts);
    put_u64(&mut rdata, 0x120, fn_eq);
    put_u64(&mut rdata, 0x128, fn_gh);

    put_u16(&mut rdata, 0x140, 2);
    put_u16(&mut rdata, 0x142, 0x14 << 11);
    put_u32(&mut rdata, 0x144, 0x16);
    put_u64(&mut rdata, 0x148, obj_mt);
    put_u16(&mut rdata, 0x150, 3);
    put_u16(&mut rdata, 0x152, 0);
    put_u64(&mut rdata, 0x158, fn_ts);
    put_u64(&mut rdata, 0x160, fn_eq);
    put_u64(&mut rdata, 0x168, fn_gh);

    put_u16(&mut rdata, 0x180, 0);
    put_u16(&mut rdata, 0x182, 0x14 << 11);
    put_u32(&mut rdata, 0x184, 0x20);
    put_u64(&mut rdata, 0x188, obj_mt);
    put_u16(&mut rdata, 0x190, 3);
    put_u16(&mut rdata, 0x192, 0);
    put_u64(&mut rdata, 0x198, fn_ts);
    put_u64(&mut rdata, 0x1A0, fn_eq);
    put_u64(&mut rdata, 0x1A8, fn_gh);

    put_u64(&mut rdata, 0x200, str_mt);
    let msg: Vec<u16> = "StrippedNet7".encode_utf16().collect();
    put_u32(&mut rdata, 0x208, msg.len() as u32);
    for (i, ch) in msg.iter().enumerate() {
        put_u16(&mut rdata, 0x20C + i * 2, *ch);
    }

    let rtr_off = 0x20usize;
    put_u32(&mut rdata, rtr_off, RTR_MAGIC);
    put_u16(&mut rdata, rtr_off + 4, 8);
    put_u16(&mut rdata, rtr_off + 6, 0);
    put_u32(&mut rdata, rtr_off + 8, 0);
    put_u16(&mut rdata, rtr_off + 12, 2);
    rdata[rtr_off + 14] = 0x18;
    rdata[rtr_off + 15] = 1;
    put_u32(&mut rdata, rtr_off + 16, SECTION_FROZEN_OBJECT_REGION);
    put_u32(&mut rdata, rtr_off + 20, 1);
    put_u64(&mut rdata, rtr_off + 24, frozen_start);
    put_u64(&mut rdata, rtr_off + 32, frozen_end);
    put_u32(&mut rdata, rtr_off + 40, 204);
    put_u32(&mut rdata, rtr_off + 44, 0);
    put_u64(&mut rdata, rtr_off + 48, obj_mt);
    put_u64(&mut rdata, rtr_off + 56, child_mt);

    let _ = child_mt;
    build_pe64(&text, &rdata, 0x100)
}

#[test]
fn catalogue_entries_are_unique_and_partitioned() {
    let entries = nativeaot_entries();
    let mut seen = BTreeSet::new();
    let (mut r, mut c) = (0, 0);
    for e in entries {
        assert!(seen.insert(e.operation));
        assert!(!e.session_required);
        assert!(e.schema.is_object());
        match e.dispatcher {
            Dispatcher::Read => {
                assert!(!e.mutates_state);
                r += 1;
            }
            Dispatcher::Call => {
                assert!(e.mutates_state);
                c += 1;
            }
        }
    }
    assert_eq!((r, c), (10, 4));
}

#[test]
fn native_array_and_name_hash_and_ctypes() {
    use crate::ctypes::CTypeBuilder;
    use crate::method_table::{name_hash, RecoveredMethodTable};
    use crate::native_format::{FieldStorage, NativeArray, ReflectionField};

    let h_canon = name_hash("System.__Canon");
    assert_ne!(h_canon, 0);
    let h11 = name_hash("System") ^ name_hash("Func`1");
    assert_ne!(h11, 0);

    let mut arr = vec![0u8; 0];
    let header_val = 16u32 << 2;
    arr.push((header_val << 1) as u8);
    arr.push(1);
    let payload_off = 1usize;
    arr.push(((0u32 << 2) << 1) as u8);
    arr.push(0x2A);
    let _ = payload_off;
    let na = NativeArray::parse(&arr).unwrap();
    assert_eq!(na.count(), 16);
    let elem0 = na.try_get_at(0);
    let _ = elem0;

    let mt = RecoveredMethodTable {
        va: 0x1000,
        rva: 0x1000,
        assembly: "Test".to_string(),
        name: "Test.Player".to_string(),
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
        fields: vec![
            ReflectionField {
                name: "Health".to_string(),
                field_type: "System.Int32".to_string(),
                flags: 6,
                storage: FieldStorage::Instance,
                offset: 0x0C,
                static_base_va: 0,
                token: 0,
            },
            ReflectionField {
                name: "Speed".to_string(),
                field_type: "System.Single".to_string(),
                flags: 6,
                storage: FieldStorage::Instance,
                offset: 0x18,
                static_base_va: 0,
                token: 0,
            },
        ],
        reflection_methods: Vec::new(),
        properties: Vec::new(),
    };
    let mts = vec![mt];
    let mut cb = CTypeBuilder::new(&mts, 8, false);
    let hdr = cb.build_header(&[&mts[0]]);
    assert!(hdr.contains("_pad_8[4]"), "missing pad 0x8..0xC: {hdr}");
    assert!(hdr.contains("int Health;"), "missing Health: {hdr}");
    assert!(hdr.contains("_pad_10[8]"), "missing pad 0x10..0x18: {hdr}");
    assert!(hdr.contains("float Speed;"), "missing Speed: {hdr}");
    let proto = cb.prototype_for(
        "Test.Player",
        "TakeDamage",
        "System.Void",
        &["System.Int32".to_string()],
        true,
        true,
    );
    assert_eq!(
        proto,
        "void __fastcall f(Test_Player* self, void* genericContext, int a1)"
    );
}

#[test]
fn simd_scanners_match_scalar_across_edge_lengths() {
    let backend = SimdBackend::detect();
    for len in [0usize, 7, 31, 32, 33, 64, 129] {
        let mut buf = vec![0xAAu8; len];
        let mut off = 0usize;
        while off + 4 <= len {
            if (off / 4).is_multiple_of(3) {
                buf[off..off + 4].copy_from_slice(&RTR_MAGIC.to_le_bytes());
            }
            off += 4;
        }
        assert_eq!(
            scan_rtr_magic_with(backend, &buf, 4),
            scan_rtr_magic_scalar(&buf, 4),
            "rtr align=4 len={len}"
        );
        assert_eq!(
            scan_rtr_magic_with(backend, &buf, 8),
            scan_rtr_magic_scalar(&buf, 8),
            "rtr align=8 len={len}"
        );

        let mut pbuf = vec![0u8; len];
        let mut poff = 0usize;
        while poff + 8 <= len {
            let v = match (poff / 8) % 4 {
                0 => 0x1_4000_0000u64,
                1 => 0x1_4000_1234u64,
                2 => 0x1_4000_5000u64,
                _ => 0xFFFF_8000_0000_0000u64,
            };
            pbuf[poff..poff + 8].copy_from_slice(&v.to_le_bytes());
            poff += 8;
        }
        assert_eq!(
            scan_aligned_u64_in_range_with(backend, &pbuf, 0x1_4000_0000, 0x1_4000_5000),
            scan_aligned_u64_in_range_scalar(&pbuf, 0x1_4000_0000, 0x1_4000_5000),
            "u64_range len={len}"
        );
    }
}

#[tokio::test]
async fn synthetic_net10_dehydrated_pipeline_end_to_end() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("umbra_naot_net10_{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let exe_path = dir.join("sample_net10.exe");
    std::fs::write(&exe_path, build_synthetic_dehydrated_pe(false)).unwrap();

    let mgr = NativeAotManager::default();
    let open = mgr
        .dispatch("open", json!({ "path": exe_path }))
        .await
        .unwrap();
    let sid = open["session_id"].as_str().unwrap().to_string();
    assert_eq!(open["rtr"]["layout"], json!(RtrEntryLayout::StartEnd));
    assert_eq!(
        open["hydration"]["mode"],
        json!(HydrationMode::DehydratedNet8To10)
    );
    assert_eq!(open["counts"]["method_tables"], 5);
    assert_eq!(open["counts"]["frozen_strings"], 1);
    assert_eq!(open["counts"]["frozen_objects"], 2);
    assert_eq!(
        open["fingerprint"]["dotnet_version"],
        "10.0.16+70751fcf860123456789abcdef0123456789abcd"
    );

    let layout = mgr
        .dispatch(
            "type_layout",
            json!({ "session_id": sid, "name": "MyGame.Player" }),
        )
        .await
        .unwrap();
    assert_eq!(layout["name"], "MyGame.Player");
    assert_eq!(layout["base_type"], "System.Object");
    assert_eq!(layout["fields"][0]["name"], "Health");
    assert_eq!(layout["fields"][0]["offset"], 0x10);
    assert_eq!(layout["vtable"][3]["name"], "Tick");
    assert_eq!(layout["vtable"][3]["status"], "introduced");
    assert!(layout["c_structs"].as_str().unwrap().contains("Health"));

    let strings = mgr
        .dispatch("strings", json!({ "session_id": sid, "query": "Hello" }))
        .await
        .unwrap();
    assert_eq!(strings["strings"][0]["value"], "HelloNativeAOT");

    let objects = mgr
        .dispatch("frozen_objects", json!({ "session_id": sid }))
        .await
        .unwrap();
    assert_eq!(objects["total_matches"], 2);

    let dis = mgr
        .dispatch(
            "disassemble_method",
            json!({ "session_id": sid, "name": "MyGame.Player::Tick" }),
        )
        .await
        .unwrap();
    assert_eq!(dis["decoder"], "iced-x86");
    let ann = dis["instructions"][0]["annotation"].as_str().unwrap();
    assert!(
        ann.contains("HelloNativeAOT"),
        "unexpected annotation: {ann}"
    );

    let mat = mgr
        .dispatch(
            "method_at",
            json!({ "session_id": sid, "address": "0x140001043", "from": "va" }),
        )
        .await
        .unwrap();
    assert_eq!(mat["found"], true);
    assert_eq!(mat["full_name"], "MyGame.Player::Tick");
    assert_eq!(mat["offset"], 3);

    let export_dir = dir.join("out");
    let exp = mgr
        .dispatch(
            "export",
            json!({ "session_id": sid, "output_dir": export_dir }),
        )
        .await
        .unwrap();
    assert_eq!(exp["hydrated_bin_written"], true);
    assert!(export_dir.join("types.h").is_file());
    assert!(export_dir.join("methods.json").is_file());
    assert!(export_dir.join("strings.json").is_file());
    assert!(export_dir.join("hydrated.bin").is_file());
    assert!(export_dir.join("ida_apply.py").is_file());
    assert!(export_dir.join("ghidra_apply.py").is_file());
    assert!(export_dir.join("binja_apply.py").is_file());
    assert!(export_dir.join("dump.json").is_file());
    assert!(export_dir.join("dispatch_cells.json").is_file());

    let filtered_dir = dir.join("out_filtered");
    let exp_filtered = mgr
        .dispatch(
            "export",
            json!({ "session_id": sid, "output_dir": filtered_dir, "filter_prefix": "MyGame" }),
        )
        .await
        .unwrap();
    assert_eq!(exp_filtered["types_exported"], 1);
    assert!(exp_filtered["methods_exported"].as_u64().unwrap() >= 1);
    let filtered_types = std::fs::read_to_string(filtered_dir.join("types.h")).unwrap();
    assert!(filtered_types.contains("MyGame_Player"));
    let filtered_methods = std::fs::read_to_string(filtered_dir.join("methods.json")).unwrap();
    assert!(filtered_methods.contains("MyGame.Player::Tick"));

    let closed = mgr
        .dispatch("close", json!({ "session_id": sid }))
        .await
        .unwrap();
    assert_eq!(closed["closed"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn synthetic_net11_dehydrated_size_start_layout() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("umbra_naot_net11_{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let exe_path = dir.join("sample_net11.exe");
    std::fs::write(&exe_path, build_synthetic_dehydrated_pe(true)).unwrap();

    let mgr = NativeAotManager::default();
    let open = mgr
        .dispatch("open", json!({ "path": exe_path }))
        .await
        .unwrap();
    assert_eq!(open["rtr"]["layout"], json!(RtrEntryLayout::SizeStart));
    assert_eq!(
        open["hydration"]["mode"],
        json!(HydrationMode::DehydratedNet11Plus)
    );
    assert_eq!(open["counts"]["method_tables"], 5);
    assert_eq!(open["counts"]["frozen_strings"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn synthetic_net7_stripped_pointer_scan_fallback() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("umbra_naot_net7_{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let exe_path = dir.join("sample_net7.exe");
    std::fs::write(&exe_path, build_synthetic_net7_stripped_pe()).unwrap();

    let mgr = NativeAotManager::default();
    let open = mgr
        .dispatch("open", json!({ "path": exe_path }))
        .await
        .unwrap();
    let sid = open["session_id"].as_str().unwrap().to_string();
    assert_eq!(
        open["hydration"]["mode"],
        json!(HydrationMode::SimdPointerScanFallback)
    );
    assert_eq!(open["counts"]["method_tables"], 3);
    assert_eq!(open["counts"]["frozen_strings"], 1);

    let strings = mgr
        .dispatch("strings", json!({ "session_id": sid }))
        .await
        .unwrap();
    assert_eq!(strings["strings"][0]["value"], "StrippedNet7");
    let _ = std::fs::remove_dir_all(&dir);
}
