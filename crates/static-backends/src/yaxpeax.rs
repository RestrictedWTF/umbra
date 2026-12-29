use crate::binary::{extract_executable_slice, AddressBasis};
use crate::catalogue::{Dispatcher, OperationEntry};
use common::{DebugError, Result};
use disassembler::yaxpeax_engine::{disassemble_bytes, parse_bitness};
use disassembler::Arch;
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

const DEFAULT_BYTE_LEN: usize = 256;
const MAX_BYTE_LEN: usize = 16_384;
const MAX_RAW_BYTES: usize = 65_536;
const DEFAULT_MAX_INSTRUCTIONS: usize = 100;
const MAX_INSTRUCTIONS: usize = 1_000;

fn default_byte_len() -> usize {
    DEFAULT_BYTE_LEN
}

fn default_max_instructions() -> usize {
    DEFAULT_MAX_INSTRUCTIONS
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Text(String),
    Array(Vec<u8>),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct YaxpeaxDisassembleArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default = "default_max_instructions")]
    max_instructions: usize,
    #[serde(default)]
    stop_at_ret: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct YaxpeaxDisassembleFileArgs {
    path: String,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default)]
    from: Option<AddressBasis>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default = "default_byte_len")]
    byte_len: usize,
    #[serde(default = "default_max_instructions")]
    max_instructions: usize,
    #[serde(default)]
    stop_at_ret: bool,
}

fn validate_max_insns(max_instructions: usize) -> Result<usize> {
    if max_instructions == 0 || max_instructions > MAX_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!("max_instructions must be between 1 and {MAX_INSTRUCTIONS}"),
        });
    }
    Ok(max_instructions)
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "disassemble",
            description: "Decode x16/x86/x64 machine code using the pure-Rust 0BSD yaxpeax-x86 decoder (opcode, operand count, control-flow/trap flags).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Pure offline x86 instruction decoding.",
            prerequisites: "None (embedded yaxpeax-x86 engine).",
            limitations: Some("bytes capped at 65536; max_instructions capped at 1000; x16/x86/x64 only."),
            schema: schemars::schema_for!(YaxpeaxDisassembleArgs).to_value(),
        },
        OperationEntry {
            operation: "disassemble_file",
            description: "Decode x86/x64 instructions directly from a PE, ELF, or Mach-O binary on disk using yaxpeax-x86 (defaults to entry point when address is omitted).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only binary slice extraction and yaxpeax-x86 decoding.",
            prerequisites: "Readable x86 or x64 PE, ELF, or Mach-O binary.",
            limitations: Some("byte_len capped at 16384; max_instructions capped at 1000."),
            schema: schemars::schema_for!(YaxpeaxDisassembleFileArgs).to_value(),
        },
    ]
}

pub fn dispatch(operation: &str, args: Value) -> Result<Value> {
    match operation {
        "disassemble" => {
            let parsed: YaxpeaxDisassembleArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.yaxpeax.disassemble args: {e}"),
                })?;
            if parsed.bytes.is_empty() || parsed.bytes.len() > MAX_RAW_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("bytes must contain between 1 and {MAX_RAW_BYTES} bytes"),
                });
            }
            let max_instructions = validate_max_insns(parsed.max_instructions)?;
            let bitness = parse_bitness(parsed.arch.as_deref(), Some(64))?;
            let base = parsed.address.map(|a| a.0).unwrap_or(0);
            let res = disassemble_bytes(
                &parsed.bytes,
                base,
                bitness,
                max_instructions,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "bitness": res.bitness,
                "address": format!("0x{base:x}"),
                "bytes_read": parsed.bytes.len(),
                "bytes_decoded": res.bytes_decoded,
                "invalid_bytes_skipped": res.invalid_bytes_skipped,
                "instruction_count": res.instructions.len(),
                "stopped_at_ret": res.stopped_at_ret,
                "instructions": res.instructions,
            }))
        }
        "disassemble_file" => {
            let parsed: YaxpeaxDisassembleFileArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.yaxpeax.disassemble_file args: {e}"),
                })?;
            if parsed.byte_len == 0 || parsed.byte_len > MAX_BYTE_LEN {
                return Err(DebugError::InvalidParameter {
                    message: format!("byte_len must be between 1 and {MAX_BYTE_LEN}"),
                });
            }
            let max_instructions = validate_max_insns(parsed.max_instructions)?;
            if parsed.address.is_none() && parsed.from.is_some() {
                return Err(DebugError::InvalidParameter {
                    message: "from requires an explicit address".into(),
                });
            }
            let slice = extract_executable_slice(
                &parsed.path,
                parsed.address,
                parsed.from,
                parsed.byte_len,
            )?;
            let detected_bits = slice.default_x86_arch.map(|a| match a {
                Arch::X64 => 64,
                Arch::X86 => 32,
            });
            let bitness = parse_bitness(parsed.arch.as_deref(), detected_bits)?;
            let res = disassemble_bytes(
                &slice.bytes,
                slice.image_va,
                bitness,
                max_instructions,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "path": slice.path,
                "sha256": slice.sha256,
                "format": slice.format,
                "bitness": res.bitness,
                "image_base": format!("0x{:x}", slice.image_base),
                "entry_point_rva": format!("0x{:x}", slice.entry_point_rva),
                "rva": format!("0x{:x}", slice.rva),
                "address": format!("0x{:x}", slice.image_va),
                "file_offset": format!("0x{:x}", slice.file_offset),
                "section": slice.section,
                "bytes_read": slice.bytes.len(),
                "bytes_decoded": res.bytes_decoded,
                "invalid_bytes_skipped": res.invalid_bytes_skipped,
                "instruction_count": res.instructions.len(),
                "stopped_at_ret": res.stopped_at_ret,
                "instructions": res.instructions,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.yaxpeax operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaxpeax_disassembles_bytes_and_self_executable() {
        let raw = dispatch(
            "disassemble",
            json!({
                "bytes": "4889e5c3",
                "arch": "x64",
                "address": "0x1000",
                "stop_at_ret": true
            }),
        )
        .expect("disassemble");
        assert_eq!(raw["instruction_count"], 2);
        assert_eq!(raw["stopped_at_ret"], true);

        let self_path = std::env::current_exe().expect("current_exe");
        let self_res = dispatch(
            "disassemble_file",
            json!({
                "path": self_path,
                "max_instructions": 4
            }),
        )
        .expect("disassemble_file");
        assert_eq!(self_res["instruction_count"], 4);

        let bad_arch =
            dispatch("disassemble", json!({ "bytes": "90", "arch": "mips" })).unwrap_err();
        assert!(matches!(bad_arch, DebugError::InvalidParameter { .. }));
    }
}
