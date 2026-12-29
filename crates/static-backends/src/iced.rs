use crate::binary::{extract_executable_slice, AddressBasis};
use crate::catalogue::{Dispatcher, OperationEntry};
use common::{DebugError, Result};
use disassembler::iced_engine::{analyze_bytes, parse_bitness, relocate_bytes, IcedSyntax};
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
struct IcedAnalyzeArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default)]
    syntax: Option<String>,
    #[serde(default = "default_true")]
    include_semantics: bool,
    #[serde(default = "default_max_instructions")]
    max_instructions: usize,
    #[serde(default)]
    stop_at_ret: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct IcedAnalyzeFileArgs {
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
    include_semantics: bool,
    #[serde(default)]
    stop_at_ret: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct IcedRelocateArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    source_address: Address,
    target_address: Address,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    syntax: Option<String>,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "analyze",
            description: "Decode and semantically analyze x16/x86/x64 machine code using iced-x86, reporting bit-level RFLAGS read/written/cleared/set/modified, register read/write accesses, memory operands, CPUID features, and branch/RIP targets across Intel, NASM, MASM, or GAS syntaxes.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Pure offline x86 instruction decoding and semantic analysis.",
            prerequisites: "None (embedded iced-x86 engine).",
            limitations: Some("bytes capped at 65536; max_instructions capped at 1000; x16/x86/x64 only."),
            schema: schemars::schema_for!(IcedAnalyzeArgs).to_value(),
        },
        OperationEntry {
            operation: "analyze_file",
            description: "Decode and semantically analyze x86/x64 instructions directly from a PE, ELF, or Mach-O binary on disk using iced-x86 (defaults to entry point when address is omitted).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only binary slice extraction and iced-x86 semantic decoding.",
            prerequisites: "Readable x86 or x64 PE, ELF, or Mach-O binary.",
            limitations: Some("byte_len capped at 16384; max_instructions capped at 1000."),
            schema: schemars::schema_for!(IcedAnalyzeFileArgs).to_value(),
        },
        OperationEntry {
            operation: "relocate",
            description: "Re-encode and relocate a block of x16/x86/x64 instructions from `source_address` to `target_address` using iced-x86 `BlockEncoder`, fixing up RIP-relative operands and expanding short branches automatically.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Pure offline code relocation encoding; returns relocated machine code bytes without modifying any file or process.",
            prerequisites: "None (embedded iced-x86 BlockEncoder).",
            limitations: Some("bytes capped at 16384; rejects invalid instruction encodings."),
            schema: schemars::schema_for!(IcedRelocateArgs).to_value(),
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
        "analyze" => {
            let parsed: IcedAnalyzeArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.iced.analyze args: {e}"),
                })?;
            if parsed.bytes.is_empty() || parsed.bytes.len() > MAX_RAW_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("bytes must contain between 1 and {MAX_RAW_BYTES} bytes"),
                });
            }
            let max_instructions = validate_max_insns(parsed.max_instructions)?;
            let bitness = parse_bitness(parsed.arch.as_deref(), Some(64))?;
            let syntax = IcedSyntax::parse(parsed.syntax.as_deref())?;
            let addr = parsed.address.map(|a| a.0).unwrap_or(0);
            let res = analyze_bytes(
                &parsed.bytes,
                addr,
                bitness,
                syntax,
                max_instructions,
                parsed.include_semantics,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "bitness": res.bitness,
                "syntax": res.syntax,
                "address": format!("0x{addr:x}"),
                "include_semantics": res.include_semantics,
                "bytes_read": parsed.bytes.len(),
                "bytes_decoded": res.bytes_decoded,
                "invalid_bytes_skipped": res.invalid_bytes_skipped,
                "instruction_count": res.instructions.len(),
                "stopped_at_ret": res.stopped_at_ret,
                "call_targets": res.call_targets,
                "branch_targets": res.branch_targets,
                "rip_targets": res.rip_targets,
                "instructions": res.instructions,
            }))
        }
        "analyze_file" => {
            let parsed: IcedAnalyzeFileArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.iced.analyze_file args: {e}"),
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
            let syntax = IcedSyntax::parse(parsed.syntax.as_deref())?;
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
            let res = analyze_bytes(
                &slice.bytes,
                slice.image_va,
                bitness,
                syntax,
                max_instructions,
                parsed.include_semantics,
                parsed.stop_at_ret,
            )?;
            Ok(json!({
                "path": slice.path,
                "sha256": slice.sha256,
                "format": slice.format,
                "bitness": res.bitness,
                "syntax": res.syntax,
                "image_base": format!("0x{:x}", slice.image_base),
                "entry_point_rva": format!("0x{:x}", slice.entry_point_rva),
                "rva": format!("0x{:x}", slice.rva),
                "address": format!("0x{:x}", slice.image_va),
                "file_offset": format!("0x{:x}", slice.file_offset),
                "section": slice.section,
                "include_semantics": res.include_semantics,
                "bytes_read": slice.bytes.len(),
                "bytes_decoded": res.bytes_decoded,
                "invalid_bytes_skipped": res.invalid_bytes_skipped,
                "instruction_count": res.instructions.len(),
                "stopped_at_ret": res.stopped_at_ret,
                "call_targets": res.call_targets,
                "branch_targets": res.branch_targets,
                "rip_targets": res.rip_targets,
                "instructions": res.instructions,
            }))
        }
        "relocate" => {
            let parsed: IcedRelocateArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.iced.relocate args: {e}"),
                })?;
            if parsed.bytes.is_empty() || parsed.bytes.len() > MAX_BYTE_LEN {
                return Err(DebugError::InvalidParameter {
                    message: format!("bytes must contain between 1 and {MAX_BYTE_LEN} bytes"),
                });
            }
            let bitness = parse_bitness(parsed.arch.as_deref(), Some(64))?;
            let syntax = IcedSyntax::parse(parsed.syntax.as_deref())?;
            let reloc = relocate_bytes(
                &parsed.bytes,
                parsed.source_address.0,
                parsed.target_address.0,
                bitness,
                syntax,
            )?;
            Ok(serde_json::to_value(reloc)?)
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.iced operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iced_analyzes_self_and_relocates_block() {
        let self_path = std::env::current_exe().expect("current_exe");
        let self_res = dispatch(
            "analyze_file",
            json!({
                "path": self_path,
                "max_instructions": 4,
                "syntax": "nasm",
            }),
        )
        .expect("analyze_file on self");
        assert_eq!(self_res["instruction_count"], 4);
        assert_eq!(self_res["syntax"], "nasm");

        let reloc = dispatch(
            "relocate",
            json!({
                "bytes": "488d0500010000c3",
                "source_address": "0x140001000",
                "target_address": "0x140020000",
            }),
        )
        .expect("relocate");
        let re_analyzed = dispatch(
            "analyze",
            json!({
                "bytes": reloc["relocated_hex"],
                "address": "0x140020000",
            }),
        )
        .expect("re-analyze relocated");
        assert_eq!(re_analyzed["rip_targets"][0], "0x140001107");
    }
}
