use models::Instruction;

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

pub fn decode_control_flow(bytes: &[u8], arch: Arch) -> common::Result<ControlFlow> {
    let decoder = match arch {
        Arch::X64 => zydis::Decoder::new64(),
        Arch::X86 => zydis::Decoder::new32(),
    };
    let instruction = decoder
        .decode_first::<zydis::VisibleOperands>(bytes)
        .map_err(|error| common::DebugError::InvalidParameter {
            message: format!("Cannot decode the instruction at the requested address: {error:?}"),
        })?
        .ok_or_else(|| common::DebugError::InvalidParameter {
            message: "No complete instruction at the requested address".into(),
        })?;
    use zydis::InstructionCategory;
    Ok(ControlFlow {
        length: instruction.length,
        is_control_transfer: matches!(
            instruction.meta.category,
            InstructionCategory::CALL
                | InstructionCategory::COND_BR
                | InstructionCategory::UNCOND_BR
                | InstructionCategory::RET
                | InstructionCategory::SYSCALL
                | InstructionCategory::SYSRET
                | InstructionCategory::INTERRUPT
        ),
    })
}

pub fn decode_instructions(bytes: &[u8], start_address: u64, arch: Arch) -> Vec<Instruction> {
    let decoder = match arch {
        Arch::X64 => zydis::Decoder::new64(),
        Arch::X86 => zydis::Decoder::new32(),
    };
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

                let mnem = insn.mnemonic.static_string().unwrap_or("???");

                let (mnemonic, operands) = match formatter.format(Some(ip), &insn) {
                    Ok(formatted) => split_mnemonic_operands(&formatted, mnem),
                    Err(_) => (mnem.to_string(), String::new()),
                };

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
}
