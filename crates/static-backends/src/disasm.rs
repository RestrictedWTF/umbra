use crate::binary::{extract_executable_slice, AddressBasis};
use crate::catalogue::{Dispatcher, OperationEntry};
use common::{DebugError, Result};
use disassembler::{decode_annotated_instructions, Arch};
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

const DEFAULT_BYTE_LEN: usize = 256;
const MAX_BYTE_LEN: usize = 16_384;
const DEFAULT_MAX_INSTRUCTIONS: usize = 100;
const MAX_INSTRUCTIONS: usize = 1_000;

fn default_byte_len() -> usize {
    DEFAULT_BYTE_LEN
}

fn default_max_instructions() -> usize {
    DEFAULT_MAX_INSTRUCTIONS
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisassembleFileArgs {
    pub path: String,
    #[serde(default)]
    pub address: Option<Address>,
    #[serde(default)]
    pub from: Option<AddressBasis>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default = "default_byte_len")]
    pub byte_len: usize,
    #[serde(default = "default_max_instructions")]
    pub max_instructions: usize,
    #[serde(default)]
    pub stop_at_ret: bool,
}

fn parse_arch_override(raw: Option<&str>, detected: Option<Arch>, label: &str) -> Result<Arch> {
    match raw.map(|s| s.trim().to_ascii_lowercase()) {
        None => detected.ok_or_else(|| DebugError::InvalidParameter {
            message: format!(
                "Binary architecture '{label}' is not x86/x64; static.zydis supports x86 and x64"
            ),
        }),
        Some(ref s) if matches!(s.as_str(), "x86" | "i386" | "32") => Ok(Arch::X86),
        Some(ref s) if matches!(s.as_str(), "x64" | "amd64" | "x86_64" | "64") => Ok(Arch::X64),
        Some(_) => Err(DebugError::InvalidParameter {
            message: "arch must be 'x86' or 'x64'".into(),
        }),
    }
}

pub fn disassemble_file(args: DisassembleFileArgs) -> Result<Value> {
    if args.byte_len == 0 || args.byte_len > MAX_BYTE_LEN {
        return Err(DebugError::InvalidParameter {
            message: format!("byte_len must be between 1 and {MAX_BYTE_LEN}"),
        });
    }
    if args.max_instructions == 0 || args.max_instructions > MAX_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!("max_instructions must be between 1 and {MAX_INSTRUCTIONS}"),
        });
    }
    if args.address.is_none() && args.from.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "from requires an explicit address".into(),
        });
    }

    let slice = extract_executable_slice(&args.path, args.address, args.from, args.byte_len)?;
    let arch = parse_arch_override(
        args.arch.as_deref(),
        slice.default_x86_arch,
        &slice.detected_arch,
    )?;
    let decoded = decode_annotated_instructions(
        &slice.bytes,
        slice.image_va,
        arch,
        args.max_instructions,
        args.stop_at_ret,
    );

    Ok(json!({
        "path": slice.path,
        "sha256": slice.sha256,
        "format": slice.format,
        "arch": match arch {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
        },
        "image_base": format!("0x{:x}", slice.image_base),
        "entry_point_rva": format!("0x{:x}", slice.entry_point_rva),
        "rva": format!("0x{:x}", slice.rva),
        "address": format!("0x{:x}", slice.image_va),
        "file_offset": format!("0x{:x}", slice.file_offset),
        "section": slice.section,
        "bytes_read": slice.bytes.len(),
        "bytes_decoded": decoded.bytes_decoded,
        "invalid_bytes_skipped": decoded.invalid_bytes_skipped,
        "instruction_count": decoded.instructions.len(),
        "stopped_at_ret": decoded.stopped_at_ret,
        "call_targets": decoded.call_targets,
        "branch_targets": decoded.branch_targets,
        "instructions": decoded.instructions
    }))
}

pub fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "disassemble_file" => disassemble_file(serde_json::from_value(arguments)?),
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.zydis operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![OperationEntry {
        operation: "disassemble_file",
        description: "Disassemble x86/x64 instructions directly from a PE, ELF, or Mach-O binary on disk (defaults to entry point when address is omitted) with control-flow and branch-target resolution.",
        session_required: false,
        mutates_state: false,
        dispatcher: Dispatcher::Read,
        effects: "Read-only file parsing and offline Zydis instruction decoding.",
        prerequisites: "Readable PE, ELF, or Mach-O x86/x64 binary path.",
        limitations: Some("byte_len capped at 16384; max_instructions capped at 1000; x86 and x64 targets only."),
        schema: schemars::schema_for!(DisassembleFileArgs).to_value(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_self_entry_point() {
        let exe = std::env::current_exe().unwrap();
        let res = disassemble_file(DisassembleFileArgs {
            path: exe.to_string_lossy().into_owned(),
            address: None,
            from: None,
            arch: None,
            byte_len: 128,
            max_instructions: 16,
            stop_at_ret: false,
        })
        .unwrap();
        assert!(res["instruction_count"].as_u64().unwrap() >= 1);
        assert_eq!(res["rva"], res["entry_point_rva"]);
    }

    #[test]
    fn rejects_invalid_bounds_and_orphan_from() {
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_string_lossy().into_owned();
        assert!(disassemble_file(DisassembleFileArgs {
            path: path.clone(),
            address: None,
            from: Some(AddressBasis::Rva),
            arch: None,
            byte_len: 64,
            max_instructions: 10,
            stop_at_ret: false,
        })
        .is_err());
        assert!(disassemble_file(DisassembleFileArgs {
            path,
            address: None,
            from: None,
            arch: None,
            byte_len: 0,
            max_instructions: 10,
            stop_at_ret: false,
        })
        .is_err());
    }

    #[test]
    fn disassembles_universal_macho_and_sectionless_elf_entry_points() {
        let code = [0x90u8, 0xc3];
        let dir = std::env::temp_dir().join(format!("umbra_disasm_fix_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let thin_path = dir.join("thin.macho");
        let fat_path = dir.join("fat.macho");
        std::fs::write(&thin_path, crate::binary::synthetic_thin_macho_x64(&code)).unwrap();
        std::fs::write(&fat_path, crate::binary::synthetic_fat_macho_x64(&code)).unwrap();

        let thin_res = disassemble_file(DisassembleFileArgs {
            path: thin_path.to_string_lossy().into_owned(),
            address: None,
            from: None,
            arch: None,
            byte_len: 16,
            max_instructions: 8,
            stop_at_ret: true,
        })
        .unwrap();
        let fat_res = disassemble_file(DisassembleFileArgs {
            path: fat_path.to_string_lossy().into_owned(),
            address: None,
            from: None,
            arch: None,
            byte_len: 16,
            max_instructions: 8,
            stop_at_ret: true,
        })
        .unwrap();
        assert_eq!(thin_res["file_offset"], "0x200");
        assert_eq!(fat_res["file_offset"], "0x1200");
        assert_eq!(thin_res["instructions"][0]["mnemonic"], "nop");
        assert_eq!(thin_res["instructions"][1]["mnemonic"], "ret");
        assert_eq!(fat_res["instructions"][0]["mnemonic"], "nop");
        assert_eq!(fat_res["instructions"][1]["mnemonic"], "ret");

        let elf_path = dir.join("nosect.elf");
        std::fs::write(
            &elf_path,
            crate::binary::synthetic_sectionless_elf64_x64(2, &code),
        )
        .unwrap();
        let elf_res = disassemble_file(DisassembleFileArgs {
            path: elf_path.to_string_lossy().into_owned(),
            address: None,
            from: None,
            arch: None,
            byte_len: 16,
            max_instructions: 8,
            stop_at_ret: true,
        })
        .unwrap();
        assert_eq!(elf_res["file_offset"], "0x1000");
        assert_eq!(elf_res["address"], "0x401000");
        assert_eq!(elf_res["instructions"][0]["mnemonic"], "nop");
        assert_eq!(elf_res["instructions"][1]["mnemonic"], "ret");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
