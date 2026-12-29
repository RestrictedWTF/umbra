pub mod capstone_engine;
pub mod iced_engine;
pub mod yaxpeax_engine;

use models::{Address, Instruction};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlFlow {
    pub length: u8,
    pub is_control_transfer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecodedStep {
    pub address: Address,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub length: u8,
    pub control_flow: &'static str,
    pub target: Option<Address>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AnnotatedDisassembly {
    pub instructions: Vec<DecodedStep>,
    pub bytes_decoded: usize,
    pub invalid_bytes_skipped: usize,
    pub stopped_at_ret: bool,
    pub call_targets: Vec<String>,
    pub branch_targets: Vec<String>,
}

fn make_decoder(arch: Arch) -> zydis::Decoder {
    match arch {
        Arch::X64 => zydis::Decoder::new64(),
        Arch::X86 => zydis::Decoder::new32(),
    }
}

fn control_flow_label(category: zydis::InstructionCategory) -> &'static str {
    use zydis::InstructionCategory;
    match category {
        InstructionCategory::CALL => "call",
        InstructionCategory::COND_BR => "cond_branch",
        InstructionCategory::UNCOND_BR => "uncond_branch",
        InstructionCategory::RET => "ret",
        InstructionCategory::SYSCALL => "syscall",
        InstructionCategory::SYSRET => "sysret",
        InstructionCategory::INTERRUPT => "interrupt",
        _ => "sequential",
    }
}

fn is_control_transfer_category(category: zydis::InstructionCategory) -> bool {
    use zydis::InstructionCategory;
    matches!(
        category,
        InstructionCategory::CALL
            | InstructionCategory::COND_BR
            | InstructionCategory::UNCOND_BR
            | InstructionCategory::RET
            | InstructionCategory::SYSCALL
            | InstructionCategory::SYSRET
            | InstructionCategory::INTERRUPT
    )
}

pub fn decode_control_flow(bytes: &[u8], arch: Arch) -> common::Result<ControlFlow> {
    let decoder = make_decoder(arch);
    let instruction = decoder
        .decode_first::<zydis::VisibleOperands>(bytes)
        .map_err(|error| common::DebugError::InvalidParameter {
            message: format!("Cannot decode the instruction at the requested address: {error:?}"),
        })?
        .ok_or_else(|| common::DebugError::InvalidParameter {
            message: "No complete instruction at the requested address".into(),
        })?;
    Ok(ControlFlow {
        length: instruction.length,
        is_control_transfer: is_control_transfer_category(instruction.meta.category),
    })
}

fn resolve_target_address(
    ip: u64,
    insn: &zydis::Instruction<zydis::VisibleOperands>,
) -> Option<u64> {
    for op in insn.visible_operands() {
        let candidate = match &op.kind {
            zydis::ffi::DecodedOperandKind::Imm(imm) => imm.is_relative,
            zydis::ffi::DecodedOperandKind::Mem(mem) => {
                matches!(mem.base, zydis::Register::RIP | zydis::Register::EIP)
            }
            _ => false,
        };
        if candidate {
            if let Ok(addr) = insn.calc_absolute_address(ip, op) {
                return Some(addr);
            }
        }
    }
    None
}

fn format_instruction_parts(
    formatter: &zydis::Formatter,
    ip: u64,
    insn: &zydis::Instruction<zydis::VisibleOperands>,
) -> (String, String) {
    let mnem = insn.mnemonic.static_string().unwrap_or("???");
    match formatter.format(Some(ip), insn) {
        Ok(formatted) => split_mnemonic_operands(&formatted, mnem),
        Err(_) => (mnem.to_string(), String::new()),
    }
}

pub fn decode_instructions(bytes: &[u8], start_address: u64, arch: Arch) -> Vec<Instruction> {
    let decoder = make_decoder(arch);
    let formatter = zydis::Formatter::intel();
    let mut result = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        let slice = &bytes[offset..];
        let ip = start_address + offset as u64;

        match decoder.decode_first::<zydis::VisibleOperands>(slice) {
            Ok(Some(insn)) => {
                let len = insn.length as usize;
                let raw = &slice[..len];
                let (mnemonic, operands) = format_instruction_parts(&formatter, ip, &insn);

                result.push(Instruction {
                    address: ip,
                    bytes: raw.to_vec(),
                    mnemonic,
                    operands,
                    length: len as u8,
                });
                offset += len;
            }
            _ => {
                offset += 1;
            }
        }
    }

    result
}

pub fn decode_annotated_instructions(
    bytes: &[u8],
    start_address: u64,
    arch: Arch,
    max_instructions: usize,
    stop_at_ret: bool,
) -> AnnotatedDisassembly {
    let decoder = make_decoder(arch);
    let formatter = zydis::Formatter::intel();
    let mut instructions = Vec::new();
    let mut call_targets = BTreeSet::new();
    let mut branch_targets = BTreeSet::new();
    let mut offset = 0usize;
    let mut invalid_bytes_skipped = 0usize;
    let mut stopped_at_ret = false;

    while offset < bytes.len() && instructions.len() < max_instructions {
        let slice = &bytes[offset..];
        let ip = start_address.saturating_add(offset as u64);

        match decoder.decode_first::<zydis::VisibleOperands>(slice) {
            Ok(Some(insn)) => {
                let len = insn.length as usize;
                let raw = &slice[..len];
                let (mnemonic, operands) = format_instruction_parts(&formatter, ip, &insn);
                let control_flow = control_flow_label(insn.meta.category);
                let target_u64 = resolve_target_address(ip, &insn);
                if let Some(target) = target_u64 {
                    let hex = format!("0x{target:x}");
                    if control_flow == "call" {
                        call_targets.insert(hex);
                    } else if matches!(control_flow, "cond_branch" | "uncond_branch") {
                        branch_targets.insert(hex);
                    }
                }
                instructions.push(DecodedStep {
                    address: Address(ip),
                    bytes: raw.to_vec(),
                    mnemonic,
                    operands,
                    length: len as u8,
                    control_flow,
                    target: target_u64.map(Address),
                });
                offset += len;
                if stop_at_ret && insn.meta.category == zydis::InstructionCategory::RET {
                    stopped_at_ret = true;
                    break;
                }
            }
            _ => {
                invalid_bytes_skipped += 1;
                offset += 1;
            }
        }
    }

    AnnotatedDisassembly {
        instructions,
        bytes_decoded: offset,
        invalid_bytes_skipped,
        stopped_at_ret,
        call_targets: call_targets.into_iter().collect(),
        branch_targets: branch_targets.into_iter().collect(),
    }
}

fn split_mnemonic_operands(formatted: &str, mnem: &str) -> (String, String) {
    match formatted.find(mnem) {
        Some(pos) => {
            let prefix = formatted[..pos].trim();
            let after = formatted[pos + mnem.len()..].trim_start();
            let mnemonic = if prefix.is_empty() {
                mnem.to_string()
            } else {
                format!("{} {}", prefix, mnem)
            };
            (mnemonic, after.to_string())
        }
        None => {
            let mut parts = formatted.splitn(2, ' ');
            (
                parts.next().unwrap_or(mnem).to_string(),
                parts.next().unwrap_or("").to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_the_instruction_at_the_requested_address() {
        assert_eq!(
            decode_control_flow(&[0x90, 0xc3], Arch::X64).unwrap(),
            ControlFlow {
                length: 1,
                is_control_transfer: false,
            }
        );
        for bytes in [
            &[0xe8, 0, 0, 0, 0][..],
            &[0x74, 0][..],
            &[0xc3][..],
            &[0x0f, 0x05][..],
        ] {
            assert!(
                decode_control_flow(bytes, Arch::X64)
                    .unwrap()
                    .is_control_transfer
            );
        }
        assert_eq!(
            decode_control_flow(&[0xf2, 0xe8, 0, 0, 0, 0], Arch::X64)
                .unwrap()
                .length,
            6
        );
        assert!(decode_control_flow(&[], Arch::X64).is_err());
        assert!(decode_control_flow(&[0x0f], Arch::X64).is_err());
        assert!(decode_control_flow(&[0xf0, 0xc3, 0xeb, 0], Arch::X64).is_err());
    }

    #[test]
    fn control_flow_decoding_uses_the_selected_execution_mode() {
        assert_eq!(
            decode_control_flow(&[0x40, 0x90], Arch::X86)
                .unwrap()
                .length,
            1
        );
        assert_eq!(
            decode_control_flow(&[0x40, 0x90], Arch::X64)
                .unwrap()
                .length,
            2
        );
    }

    #[test]
    fn splits_plain_instruction() {
        assert_eq!(
            split_mnemonic_operands("mov rax, rbx", "mov"),
            ("mov".to_string(), "rax, rbx".to_string())
        );
    }

    #[test]
    fn keeps_prefix_with_mnemonic() {
        assert_eq!(
            split_mnemonic_operands("rep movsb", "movsb"),
            ("rep movsb".to_string(), "".to_string())
        );
        assert_eq!(
            split_mnemonic_operands("lock inc dword ptr [rax]", "inc"),
            ("lock inc".to_string(), "dword ptr [rax]".to_string())
        );
    }

    #[test]
    fn decodes_real_instructions() {
        let insns = decode_instructions(&[0x48, 0x01, 0xd8, 0x90], 0x1000, Arch::X64);
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "add");
        assert!(insns[0].operands.contains("rax"));
        assert_eq!(insns[0].address, 0x1000);
        assert_eq!(insns[1].mnemonic, "nop");
        assert_eq!(insns[1].address, 0x1003);
    }

    #[test]
    fn prefixed_instruction_mnemonic_is_not_the_prefix() {
        let insns = decode_instructions(&[0xf3, 0xa4], 0x2000, Arch::X64);
        assert_eq!(insns.len(), 1);
        assert!(insns[0].mnemonic.contains("movs"));
        assert_ne!(insns[0].mnemonic, "rep");
    }

    #[test]
    fn annotated_disassembly_resolves_targets_and_stops_at_ret() {
        let code = [
            0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00, 0xe8, 0x05, 0x00, 0x00, 0x00, 0x74, 0x02,
            0xc3, 0x90,
        ];
        let out = decode_annotated_instructions(&code, 0x140001000, Arch::X64, 16, true);
        assert!(out.stopped_at_ret);
        assert_eq!(out.instructions.len(), 4);
        assert_eq!(out.instructions[0].control_flow, "sequential");
        assert_eq!(out.instructions[0].target, Some(Address(0x140001017)));
        assert_eq!(out.instructions[1].control_flow, "call");
        assert_eq!(out.instructions[1].target, Some(Address(0x140001011)));
        assert_eq!(out.instructions[2].control_flow, "cond_branch");
        assert_eq!(out.instructions[2].target, Some(Address(0x140001010)));
        assert_eq!(out.instructions[3].control_flow, "ret");
        assert_eq!(out.call_targets, vec!["0x140001011"]);
        assert_eq!(out.branch_targets, vec!["0x140001010"]);
    }
}
