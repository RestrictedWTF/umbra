use crate::binary::{extract_executable_slice, AddressBasis};
use crate::catalogue::{Dispatcher, OperationEntry};
use common::{DebugError, Result};
use disassembler::capstone_engine::{auto_detect_arch, disassemble_bytes};
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

const DEFAULT_BYTE_LEN: usize = 256;
const MAX_BYTE_LEN: usize = 16_384;
const MAX_RAW_BYTES: usize = 65_536;
const DEFAULT_MAX_INSTRUCTIONS: usize = 100;
const MAX_INSTRUCTIONS: usize = 1_000;

fn default_true() -> bool {
    true
}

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
struct CapstoneDisassembleArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    arch: String,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default)]
    syntax: Option<String>,
    #[serde(default = "default_true")]
    detail: bool,
    #[serde(default = "default_max_instructions")]
    max_instructions: usize,
    #[serde(default)]
    stop_at_ret: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CapstoneDisassembleFileArgs {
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
    syntax: Option<String>,
    #[serde(default = "default_true")]
    detail: bool,
    #[serde(default)]
    stop_at_ret: bool,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "disassemble",
            description: "Disassemble raw machine code bytes across architectures (ARM64, ARM, Thumb, x16/x86/x64, MIPS, RISC-V, PowerPC, SPARC, SystemZ, M68K, EVM, BPF/eBPF) using Capstone.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Pure offline multi-architecture decoding; does not touch files or processes.",
            prerequisites: "None (embedded Capstone engine).",
            limitations: Some("Input bytes capped at 65536; max_instructions capped at 1000."),
            schema: schemars::schema_for!(CapstoneDisassembleArgs).to_value(),
        },
        OperationEntry {
            operation: "disassemble_file",
            description: "Auto-detect architecture and disassemble executable bytes directly from a PE, ELF, or Mach-O file on disk using Capstone (defaults to entry point when address is omitted).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only file parsing and offline Capstone multi-architecture disassembly.",
            prerequisites: "Readable PE, ELF, or Mach-O binary on disk.",
            limitations: Some("byte_len capped at 16384; max_instructions capped at 1000."),
            schema: schemars::schema_for!(CapstoneDisassembleFileArgs).to_value(),
        },
    ]
}

fn validate_max_insns(max_instructions: usize) -> Result<usize> {
    if max_instructions == 0 || max_instructions > MAX_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!("max_instructions must be between 1 and {MAX_INSTRUCTIONS}"),
        });
    }
    Ok(max_instructions)
}

pub fn dispatch(operation: &str, args: Value) -> Result<Value> {
    match operation {
        "disassemble" => {
            let parsed: CapstoneDisassembleArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.capstone.disassemble args: {e}"),
                })?;
            if parsed.bytes.is_empty() || parsed.bytes.len() > MAX_RAW_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("bytes must contain between 1 and {MAX_RAW_BYTES} bytes"),
                });
            }
            let max_instructions = validate_max_insns(parsed.max_instructions)?;
            let addr = parsed.address.map(|a| a.0).unwrap_or(0);
            let decoded = disassemble_bytes(
                &parsed.bytes,
                addr,
                &parsed.arch,
                parsed.syntax.as_deref(),
                max_instructions,
                parsed.detail,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "arch": decoded.arch,
                "syntax": decoded.syntax,
                "address": format!("0x{addr:x}"),
                "detail_enabled": decoded.detail_enabled,
                "bytes_read": parsed.bytes.len(),
                "bytes_decoded": decoded.bytes_decoded,
                "instruction_count": decoded.instructions.len(),
                "stopped_at_ret": decoded.stopped_at_ret,
                "instructions": decoded.instructions,
            }))
        }
        "disassemble_file" => {
            let parsed: CapstoneDisassembleFileArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.capstone.disassemble_file args: {e}"),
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
            let arch_name = match parsed.arch {
                Some(explicit) => explicit,
                None => auto_detect_arch(&slice.detected_arch, slice.format)
                    .ok_or_else(|| DebugError::InvalidParameter {
                        message: format!(
                            "Could not map detected architecture `{}` to a Capstone mode; specify `arch` explicitly",
                            slice.detected_arch
                        ),
                    })?
                    .to_string(),
            };
            let decoded = disassemble_bytes(
                &slice.bytes,
                slice.image_va,
                &arch_name,
                parsed.syntax.as_deref(),
                max_instructions,
                parsed.detail,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "path": slice.path,
                "sha256": slice.sha256,
                "format": slice.format,
                "arch": decoded.arch,
                "syntax": decoded.syntax,
                "image_base": format!("0x{:x}", slice.image_base),
                "entry_point_rva": format!("0x{:x}", slice.entry_point_rva),
                "rva": format!("0x{:x}", slice.rva),
                "address": format!("0x{:x}", slice.image_va),
                "file_offset": format!("0x{:x}", slice.file_offset),
                "section": slice.section,
                "detail_enabled": decoded.detail_enabled,
                "bytes_read": slice.bytes.len(),
                "bytes_decoded": decoded.bytes_decoded,
                "instruction_count": decoded.instructions.len(),
                "stopped_at_ret": decoded.stopped_at_ret,
                "instructions": decoded.instructions,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.capstone operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capstone_disassembles_arm64_and_self_exe_and_validates_bounds() {
        let arm64 = dispatch(
            "disassemble",
            json!({
                "bytes": "400580d2c0035fd6",
                "arch": "arm64",
                "address": "0x1000",
                "detail": true,
            }),
        )
        .expect("arm64 dispatch");
        assert_eq!(arm64["arch"], "arm64");
        assert_eq!(arm64["instruction_count"], 2);
        assert_eq!(arm64["instructions"][1]["mnemonic"], "ret");

        let self_path = std::env::current_exe().expect("current_exe");
        let self_dis = dispatch(
            "disassemble_file",
            json!({
                "path": self_path,
                "max_instructions": 5,
            }),
        )
        .expect("disassemble_file on self");
        assert_eq!(self_dis["instruction_count"], 5);

        let err = dispatch(
            "disassemble",
            json!({
                "bytes": "90",
                "arch": "unknown_cpu",
            }),
        )
        .expect_err("invalid arch must fail");
        assert!(matches!(err, DebugError::InvalidParameter { .. }));
    }
}
