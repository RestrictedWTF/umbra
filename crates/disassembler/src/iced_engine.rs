use common::{DebugError, Result};
use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, FlowControl, Formatter,
    GasFormatter, Instruction, InstructionBlock, InstructionInfoFactory, IntelFormatter,
    MasmFormatter, NasmFormatter, OpAccess, Register, RflagsBits,
};
use models::Address;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcedSyntax {
    Intel,
    Nasm,
    Masm,
    Gas,
}

impl IcedSyntax {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("intel") => Ok(Self::Intel),
            Some("nasm") => Ok(Self::Nasm),
            Some("masm") => Ok(Self::Masm),
            Some("gas") | Some("att") => Ok(Self::Gas),
            Some(other) => Err(DebugError::InvalidParameter {
                message: format!(
                    "Unsupported iced syntax `{other}`; expected `intel`, `nasm`, `masm`, or `gas`"
                ),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intel => "intel",
            Self::Nasm => "nasm",
            Self::Masm => "masm",
            Self::Gas => "gas",
        }
    }
}

pub fn parse_bitness(raw: Option<&str>, fallback: Option<u32>) -> Result<u32> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => fallback.ok_or_else(|| DebugError::InvalidParameter {
            message: "Target binary architecture is not x16/x86/x64; static.iced supports 16-, 32-, and 64-bit x86".to_string(),
        }),
        Some("x64" | "amd64" | "x86_64" | "64") => Ok(64),
        Some("x86" | "i386" | "x86_32" | "32") => Ok(32),
        Some("x16" | "x86_16" | "16") => Ok(16),
        Some(other) => Err(DebugError::InvalidParameter {
            message: format!("Unsupported x86 architecture `{other}`; expected `x64`, `x86`, or `x16`"),
        }),
    }
}

fn format_insn(insn: &Instruction, syntax: IcedSyntax) -> String {
    let mut output = String::new();
    match syntax {
        IcedSyntax::Intel => IntelFormatter::new().format(insn, &mut output),
        IcedSyntax::Nasm => NasmFormatter::new().format(insn, &mut output),
        IcedSyntax::Masm => MasmFormatter::new().format(insn, &mut output),
        IcedSyntax::Gas => GasFormatter::new().format(insn, &mut output),
    }
    output
}

fn flow_label(fc: FlowControl) -> &'static str {
    match fc {
        FlowControl::Next => "sequential",
        FlowControl::UnconditionalBranch => "uncond_branch",
        FlowControl::IndirectBranch => "indirect_branch",
        FlowControl::ConditionalBranch => "cond_branch",
        FlowControl::Return => "ret",
        FlowControl::Call => "call",
        FlowControl::IndirectCall => "indirect_call",
        FlowControl::Interrupt => "interrupt",
        FlowControl::XbeginXabortXend => "tsx",
        FlowControl::Exception => "exception",
    }
}

fn access_label(access: OpAccess) -> &'static str {
    match access {
        OpAccess::None => "none",
        OpAccess::Read => "read",
        OpAccess::CondRead => "cond_read",
        OpAccess::Write => "write",
        OpAccess::CondWrite => "cond_write",
        OpAccess::ReadWrite => "read_write",
        OpAccess::ReadCondWrite => "read_cond_write",
        OpAccess::NoMemAccess => "no_mem_access",
    }
}

fn rflags_list(mask: u32) -> Vec<&'static str> {
    let mut flags = Vec::new();
    for (bit, name) in [
        (RflagsBits::OF, "OF"),
        (RflagsBits::SF, "SF"),
        (RflagsBits::ZF, "ZF"),
        (RflagsBits::AF, "AF"),
        (RflagsBits::PF, "PF"),
        (RflagsBits::CF, "CF"),
        (RflagsBits::DF, "DF"),
        (RflagsBits::IF, "IF"),
        (RflagsBits::AC, "AC"),
        (RflagsBits::UIF, "UIF"),
        (RflagsBits::C0, "C0"),
        (RflagsBits::C1, "C1"),
        (RflagsBits::C2, "C2"),
        (RflagsBits::C3, "C3"),
    ] {
        if (mask & bit) != 0 {
            flags.push(name);
        }
    }
    flags
}

fn opt_reg(reg: Register) -> Option<String> {
    if reg == Register::None {
        None
    } else {
        Some(format!("{reg:?}").to_ascii_lowercase())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedRegisterAccess {
    pub register: String,
    pub access: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedMemoryAccess {
    pub segment: Option<String>,
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u32,
    pub displacement: String,
    pub size: String,
    pub access: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedRflagsSemantics {
    pub read: Vec<&'static str>,
    pub written: Vec<&'static str>,
    pub cleared: Vec<&'static str>,
    pub set: Vec<&'static str>,
    pub undefined: Vec<&'static str>,
    pub modified: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedInstructionAnalysis {
    pub address: Address,
    pub bytes: Vec<u8>,
    pub hex: String,
    pub text: String,
    pub mnemonic: String,
    pub length: usize,
    pub flow_control: &'static str,
    pub branch_target: Option<Address>,
    pub ip_rel_target: Option<Address>,
    pub cpuid_features: Vec<String>,
    pub used_registers: Vec<IcedRegisterAccess>,
    pub used_memory: Vec<IcedMemoryAccess>,
    pub rflags: Option<IcedRflagsSemantics>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedAnalysis {
    pub bitness: u32,
    pub syntax: &'static str,
    pub include_semantics: bool,
    pub bytes_decoded: usize,
    pub invalid_bytes_skipped: usize,
    pub stopped_at_ret: bool,
    pub call_targets: Vec<String>,
    pub branch_targets: Vec<String>,
    pub rip_targets: Vec<String>,
    pub instructions: Vec<IcedInstructionAnalysis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedRelocatedInstruction {
    pub original_address: Address,
    pub relocated_address: Option<Address>,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IcedRelocation {
    pub bitness: u32,
    pub syntax: &'static str,
    pub source_address: Address,
    pub target_address: Address,
    pub original_size: usize,
    pub relocated_size: usize,
    pub relocated_hex: String,
    pub relocated_bytes: Vec<u8>,
    pub instructions: Vec<IcedRelocatedInstruction>,
}

pub fn analyze_bytes(
    bytes: &[u8],
    address: u64,
    bitness: u32,
    syntax: IcedSyntax,
    max_instructions: usize,
    include_semantics: bool,
    stop_at_ret: bool,
) -> Result<IcedAnalysis> {
    let mut decoder = Decoder::with_ip(bitness, bytes, address, DecoderOptions::NONE);
    let mut info_factory = InstructionInfoFactory::new();
    let mut insn = Instruction::default();

    let mut out = Vec::new();
    let mut bytes_decoded = 0usize;
    let mut invalid_bytes_skipped = 0usize;
    let mut stopped_at_ret = false;
    let mut call_targets = BTreeSet::new();
    let mut branch_targets = BTreeSet::new();
    let mut rip_targets = BTreeSet::new();

    while decoder.can_decode() && out.len() < max_instructions {
        let pos_before = decoder.position();
        decoder.decode_out(&mut insn);
        let pos_after = decoder.position();
        let len = pos_after.saturating_sub(pos_before);
        if len == 0 {
            break;
        }
        if insn.is_invalid() {
            invalid_bytes_skipped += len;
            continue;
        }

        bytes_decoded += len;
        let raw = bytes[pos_before..pos_after].to_vec();
        let text = format_insn(&insn, syntax);
        let fc = insn.flow_control();
        let branch_target = match fc {
            FlowControl::Call
            | FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch => {
                let target = insn.near_branch_target();
                if matches!(fc, FlowControl::Call) {
                    call_targets.insert(format!("0x{target:x}"));
                } else {
                    branch_targets.insert(format!("0x{target:x}"));
                }
                Some(Address(target))
            }
            _ => None,
        };
        let ip_rel_target = if insn.is_ip_rel_memory_operand() {
            let target = insn.ip_rel_memory_address();
            rip_targets.insert(format!("0x{target:x}"));
            Some(Address(target))
        } else {
            None
        };

        let (used_registers, used_memory, rflags, cpuid_features) = if include_semantics {
            let info = info_factory.info(&insn);
            let regs = info
                .used_registers()
                .iter()
                .map(|r| IcedRegisterAccess {
                    register: format!("{:?}", r.register()).to_ascii_lowercase(),
                    access: access_label(r.access()),
                })
                .collect();
            let mems = info
                .used_memory()
                .iter()
                .map(|m| IcedMemoryAccess {
                    segment: opt_reg(m.segment()),
                    base: opt_reg(m.base()),
                    index: opt_reg(m.index()),
                    scale: m.scale(),
                    displacement: format!("0x{:x}", m.displacement()),
                    size: format!("{:?}", m.memory_size()),
                    access: access_label(m.access()),
                })
                .collect();
            let rf = Some(IcedRflagsSemantics {
                read: rflags_list(insn.rflags_read()),
                written: rflags_list(insn.rflags_written()),
                cleared: rflags_list(insn.rflags_cleared()),
                set: rflags_list(insn.rflags_set()),
                undefined: rflags_list(insn.rflags_undefined()),
                modified: rflags_list(insn.rflags_modified()),
            });
            let cpuids = insn
                .cpuid_features()
                .iter()
                .map(|f| format!("{f:?}"))
                .collect();
            (regs, mems, rf, cpuids)
        } else {
            (Vec::new(), Vec::new(), None, Vec::new())
        };

        out.push(IcedInstructionAnalysis {
            address: Address(insn.ip()),
            hex: common::to_hex(&raw),
            bytes: raw,
            text,
            mnemonic: format!("{:?}", insn.mnemonic()).to_ascii_lowercase(),
            length: len,
            flow_control: flow_label(fc),
            branch_target,
            ip_rel_target,
            cpuid_features,
            used_registers,
            used_memory,
            rflags,
        });

        if stop_at_ret && fc == FlowControl::Return {
            stopped_at_ret = true;
            break;
        }
    }

    Ok(IcedAnalysis {
        bitness,
        syntax: syntax.as_str(),
        include_semantics,
        bytes_decoded,
        invalid_bytes_skipped,
        stopped_at_ret,
        call_targets: call_targets.into_iter().collect(),
        branch_targets: branch_targets.into_iter().collect(),
        rip_targets: rip_targets.into_iter().collect(),
        instructions: out,
    })
}

pub fn relocate_bytes(
    bytes: &[u8],
    source_address: u64,
    target_address: u64,
    bitness: u32,
    syntax: IcedSyntax,
) -> Result<IcedRelocation> {
    if bytes.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "bytes must not be empty".to_string(),
        });
    }
    let mut decoder = Decoder::with_ip(bitness, bytes, source_address, DecoderOptions::NONE);
    let mut insns = Vec::new();
    let mut decoded_len = 0usize;
    let mut insn = Instruction::default();
    while decoder.can_decode() {
        let before = decoder.position();
        decoder.decode_out(&mut insn);
        let after = decoder.position();
        if insn.is_invalid() {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "Cannot relocate invalid instruction encoding at offset 0x{before:x} (0x{:x})",
                    source_address.saturating_add(before as u64)
                ),
            });
        }
        decoded_len += after.saturating_sub(before);
        insns.push(insn);
    }

    let options = BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS
        | BlockEncoderOptions::RETURN_RELOC_INFOS;
    let encoded = BlockEncoder::encode(
        bitness,
        InstructionBlock::new(&insns, target_address),
        options,
    )
    .map_err(|e| DebugError::InvalidParameter {
        message: format!("BlockEncoder failed to relocate block: {e}"),
    })?;

    let mut per_insn = Vec::with_capacity(insns.len());
    for (idx, orig) in insns.iter().enumerate() {
        let relocated_address = encoded
            .new_instruction_offsets
            .get(idx)
            .copied()
            .filter(|&off| off != u32::MAX)
            .map(|off| Address(target_address.saturating_add(u64::from(off))));
        per_insn.push(IcedRelocatedInstruction {
            original_address: Address(orig.ip()),
            relocated_address,
            text: format_insn(orig, syntax),
        });
    }

    let relocated_hex = common::to_hex(&encoded.code_buffer);
    Ok(IcedRelocation {
        bitness,
        syntax: syntax.as_str(),
        source_address: Address(source_address),
        target_address: Address(target_address),
        original_size: decoded_len,
        relocated_size: encoded.code_buffer.len(),
        relocated_hex,
        relocated_bytes: encoded.code_buffer,
        instructions: per_insn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_semantics_rflags_and_syntaxes() {
        let code = [0x48, 0x01, 0xd8, 0x8b, 0x05, 0x20, 0x00, 0x00, 0x00, 0xc3];
        let intel =
            analyze_bytes(&code, 0x140001000, 64, IcedSyntax::Intel, 10, true, true).unwrap();
        assert!(intel.stopped_at_ret);
        assert_eq!(intel.instructions.len(), 3);
        let add_rf = intel.instructions[0].rflags.as_ref().unwrap();
        assert!(add_rf.modified.contains(&"ZF"));
        assert!(add_rf.modified.contains(&"CF"));
        assert_eq!(
            intel.instructions[1].ip_rel_target,
            Some(Address(0x140001029))
        );
        assert!(!intel.instructions[1].used_memory.is_empty());

        let gas = analyze_bytes(&code, 0x140001000, 64, IcedSyntax::Gas, 10, false, false).unwrap();
        assert_eq!(gas.syntax, "gas");
        assert!(gas.instructions[0].text.contains("%rbx"));
    }

    #[test]
    fn relocates_rip_relative_and_short_branch_across_distance() {
        let code = [0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00, 0x74, 0x01, 0xc3];
        let reloc = relocate_bytes(&code, 0x140001000, 0x140050000, 64, IcedSyntax::Intel).unwrap();
        assert_eq!(reloc.relocated_size, 14);
        let check = analyze_bytes(
            &reloc.relocated_bytes,
            0x140050000,
            64,
            IcedSyntax::Intel,
            10,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            check.instructions[0].ip_rel_target,
            Some(Address(0x140001107))
        );
        assert_eq!(
            check.instructions[1].branch_target,
            Some(Address(0x14000100a))
        );
    }
}
