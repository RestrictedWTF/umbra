use crate::binary::VirtualImage;
use crate::native_format::{MetadataBlob, NativeHandle, NativeReader};
use crate::rtr::{
    find_section, RtrSection, BLOB_EMBEDDED_METADATA, BLOB_STACKTRACE_EMBEDDED_METADATA,
    BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN,
};
use serde::Serialize;

const CMD_UPDATE_OWNING_TYPE: u8 = 0x01;
const CMD_UPDATE_NAME: u8 = 0x02;
const CMD_UPDATE_SIGNATURE: u8 = 0x04;
const CMD_UPDATE_GENERIC_SIGNATURE: u8 = 0x08;
const CMD_IS_STACKTRACE_HIDDEN: u8 = 0x10;
const CMD_HAS_FUNCTION_POINTER: u8 = 0x20;

const MAX_STACKTRACE_ENTRIES: usize = 2_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct StackTraceMethod {
    pub va: u64,
    pub body_va: u64,
    pub rva: u64,
    pub owning_type: String,
    pub owner_typedef_offset: Option<usize>,
    pub name: String,
    pub full_name: String,
    pub sig_offset: usize,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub is_instance: bool,
    pub is_hidden: bool,
}

pub fn parse_stacktrace_methods(
    image: &VirtualImage,
    sections: &[RtrSection],
) -> Vec<StackTraceMethod> {
    let Some(map_sec) = find_section(sections, BLOB_STACKTRACE_METHOD_RVA_TO_TOKEN) else {
        return Vec::new();
    };
    let md_sec = find_section(sections, BLOB_STACKTRACE_EMBEDDED_METADATA)
        .or_else(|| find_section(sections, BLOB_EMBEDDED_METADATA));
    let Some(md_sec) = md_sec else {
        return Vec::new();
    };
    let (Some(map_bytes), Some(md_bytes)) = (
        image.read_slice_clamped(map_sec.start, map_sec.end),
        image.read_slice_clamped(md_sec.start, md_sec.end),
    ) else {
        return Vec::new();
    };
    let Some(md) = MetadataBlob::parse(md_bytes) else {
        return Vec::new();
    };

    let reader = NativeReader::new(map_bytes);
    let Some(count) = reader.read_u32(0) else {
        return Vec::new();
    };
    if count as usize > MAX_STACKTRACE_ENTRIES {
        return Vec::new();
    }

    let mut cur = 4usize;
    let mut cur_owner = String::new();
    let mut cur_owner_td: Option<usize> = None;
    let mut cur_name = String::new();
    let mut cur_inst = String::new();
    let mut cur_sig_off = 0usize;
    let mut cur_ret = "System.Void".to_string();
    let mut cur_params: Vec<String> = Vec::new();
    let mut cur_is_instance = true;
    let mut out = Vec::with_capacity((count as usize).min(16_384));

    while cur < reader.len() && out.len() < count as usize {
        let Some(cmd) = reader.read_u8(cur) else {
            break;
        };
        cur += 1;

        if (cmd & CMD_UPDATE_OWNING_TYPE) != 0 {
            let Some(token) = reader.read_u32(cur) else {
                break;
            };
            cur += 4;
            let handle = NativeHandle::from_token(token);
            cur_owner_td = if handle.handle_type == crate::native_format::HANDLE_TYPE_DEFINITION {
                Some(handle.offset)
            } else {
                None
            };
            cur_owner = md
                .resolve_type_name(handle, 0)
                .unwrap_or_else(|| format!("Token_0x{token:08x}"));
        }

        if (cmd & CMD_UPDATE_NAME) != 0 {
            let Some((name_off, next)) = reader.decode_unsigned(cur) else {
                break;
            };
            cur = next;
            cur_name = md
                .read_constant_string(name_off as usize)
                .unwrap_or_default();
        }

        if (cmd & (CMD_UPDATE_SIGNATURE | CMD_UPDATE_GENERIC_SIGNATURE)) != 0 {
            let Some((sig_off, next)) = reader.decode_unsigned(cur) else {
                break;
            };
            cur = next;
            cur_sig_off = sig_off as usize;
            cur_inst.clear();
            if let Some(sig) = md.read_method_signature(cur_sig_off) {
                cur_ret = sig.return_type_name;
                cur_params = sig.parameter_names;
                cur_is_instance = sig.is_instance;
            }
        }

        if (cmd & CMD_UPDATE_GENERIC_SIGNATURE) != 0 {
            let Some((arr_off, next)) = reader.decode_unsigned(cur) else {
                break;
            };
            cur = next;
            let args = md.read_constant_string_array(arr_off as usize);
            if !args.is_empty() {
                cur_inst = format!("<{}>", args.join(","));
            }
        }

        let Some(rel) = reader.read_u32(cur).map(|v| v as i32) else {
            break;
        };
        let rel_va = map_sec.start.saturating_add(cur as u64);
        cur += 4;

        if (cmd & CMD_HAS_FUNCTION_POINTER) != 0 {
            if cur + 4 > reader.len() {
                break;
            }
            cur += 4;
        }

        let method_va = (rel_va as i64).wrapping_add(rel as i64) as u64;
        if method_va == 0 || !image.is_valid_va(method_va) {
            continue;
        }
        let body_va = image.follow_stubs(method_va);
        let disp_name = format!("{cur_name}{cur_inst}");

        let full_name = if cur_owner.is_empty() {
            disp_name.clone()
        } else if disp_name.is_empty() {
            cur_owner.clone()
        } else {
            format!("{cur_owner}::{disp_name}")
        };

        out.push(StackTraceMethod {
            va: method_va,
            body_va,
            rva: image.va_to_rva(body_va),
            owning_type: cur_owner.clone(),
            owner_typedef_offset: cur_owner_td,
            name: disp_name,
            full_name,
            sig_offset: cur_sig_off,
            return_type: cur_ret.clone(),
            parameters: cur_params.clone(),
            is_instance: cur_is_instance,
            is_hidden: (cmd & CMD_IS_STACKTRACE_HIDDEN) != 0,
        });
    }

    out
}
