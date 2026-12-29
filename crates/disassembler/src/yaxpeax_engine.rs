use common::{DebugError, Result};
use serde::Serialize;
use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct YaxpeaxInstruction {
    pub address: String,
    pub bytes: Vec<u8>,
    pub hex: String,
    pub length: usize,
    pub text: String,
    pub opcode: String,
    pub operand_count: u8,
    pub is_call: bool,
    pub is_jump: bool,
    pub is_cond_jump: bool,
    pub is_ret: bool,
    pub is_trap: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct YaxpeaxResult {
    pub bitness: u32,
    pub instructions: Vec<YaxpeaxInstruction>,
    pub bytes_decoded: usize,
    pub invalid_bytes_skipped: usize,
    pub stopped_at_ret: bool,
}

pub fn parse_bitness(raw: Option<&str>, default_bits: Option<u32>) -> Result<u32> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_bits.unwrap_or(64));
    };
    match text.to_ascii_lowercase().as_str() {
        "x64" | "amd64" | "x86_64" | "x86-64" | "64" => Ok(64),
        "x86" | "i386" | "ia32" | "32" => Ok(32),
        "x16" | "real" | "16" => Ok(16),
        other => Err(DebugError::InvalidParameter {
            message: format!("Unsupported yaxpeax arch '{other}'; expected x64, x86, or x16"),
        }),
    }
}

fn classify_opcode(opcode_name: &str) -> (bool, bool, bool, bool, bool) {
    let op = opcode_name.to_ascii_lowercase();
    let is_call = matches!(op.as_str(), "call" | "callf");
    let is_uncond_jump = matches!(op.as_str(), "jmp" | "jmpf");
    let is_cond_jump = matches!(
        op.as_str(),
        "jo" | "jno"
            | "jb"
            | "jae"
            | "jz"
            | "jnz"
            | "jbe"
            | "ja"
            | "js"
            | "jns"
            | "jp"
            | "jnp"
            | "jl"
            | "jge"
            | "jle"
            | "jg"
            | "jcxz"
            | "jecxz"
            | "jrcxz"
            | "loop"
            | "loope"
            | "loopne"
            | "loopz"
            | "loopnz"
    );
    let is_jump = is_uncond_jump || is_cond_jump;
    let is_ret = matches!(op.as_str(), "ret" | "retf" | "iret" | "iretd" | "iretq");
    let is_trap = matches!(
        op.as_str(),
        "int" | "int3" | "int1" | "into" | "ud0" | "ud1" | "ud2" | "hlt"
    );
    (is_call, is_jump, is_cond_jump, is_ret, is_trap)
}

macro_rules! decode_mode {
    ($decoder_expr:expr, $bytes:expr, $base:expr, $max_insns:expr, $stop_at_ret:expr, $bits:expr) => {{
        let decoder = $decoder_expr;
        let mut offset = 0usize;
        let mut instructions = Vec::new();
        let mut invalid_bytes_skipped = 0usize;
        let mut stopped_at_ret = false;

        while offset < $bytes.len() && instructions.len() < $max_insns {
            let mut reader = U8Reader::new(&$bytes[offset..]);
            match decoder.decode(&mut reader) {
                Ok(insn) => {
                    let len = insn.len().to_const() as usize;
                    if len == 0 || offset + len > $bytes.len() {
                        invalid_bytes_skipped += 1;
                        offset += 1;
                        continue;
                    }
                    let slice = &$bytes[offset..offset + len];
                    let opcode_name = insn.opcode().to_string();
                    let (is_call, is_jump, is_cond_jump, is_ret, is_trap) =
                        classify_opcode(&opcode_name);
                    let addr = $base.wrapping_add(offset as u64);
                    instructions.push(YaxpeaxInstruction {
                        address: format!("0x{addr:x}"),
                        bytes: slice.to_vec(),
                        hex: common::to_hex(slice),
                        length: len,
                        text: insn.to_string(),
                        opcode: opcode_name,
                        operand_count: insn.operand_count(),
                        is_call,
                        is_jump,
                        is_cond_jump,
                        is_ret,
                        is_trap,
                    });
                    offset += len;
                    if $stop_at_ret && is_ret {
                        stopped_at_ret = true;
                        break;
                    }
                }
                Err(_) => {
                    invalid_bytes_skipped += 1;
                    offset += 1;
                }
            }
        }

        Ok(YaxpeaxResult {
            bitness: $bits,
            instructions,
            bytes_decoded: offset,
            invalid_bytes_skipped,
            stopped_at_ret,
        })
    }};
}

pub fn disassemble_bytes(
    bytes: &[u8],
    base_address: u64,
    bitness: u32,
    max_instructions: usize,
    stop_at_ret: bool,
) -> Result<YaxpeaxResult> {
    match bitness {
        64 => decode_mode!(
            yaxpeax_x86::amd64::InstDecoder::default(),
            bytes,
            base_address,
            max_instructions,
            stop_at_ret,
            64
        ),
        32 => decode_mode!(
            yaxpeax_x86::protected_mode::InstDecoder::default(),
            bytes,
            base_address,
            max_instructions,
            stop_at_ret,
            32
        ),
        16 => decode_mode!(
            yaxpeax_x86::real_mode::InstDecoder::default(),
            bytes,
            base_address,
            max_instructions,
            stop_at_ret,
            16
        ),
        other => Err(DebugError::InvalidParameter {
            message: format!("Unsupported yaxpeax bitness {other}; expected 16, 32, or 64"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_x64_x86_x16_and_stops_at_ret() {
        let x64 = disassemble_bytes(&[0x48, 0x31, 0xc0, 0xc3, 0x90], 0x140001000, 64, 16, true)
            .expect("x64 decode");
        assert!(x64.stopped_at_ret);
        assert_eq!(x64.instructions.len(), 2);
        assert_eq!(x64.instructions[0].address, "0x140001000");
        assert!(x64.instructions[1].is_ret);

        let x86 = disassemble_bytes(&[0x55, 0x89, 0xe5, 0xc3], 0x401000, 32, 16, false)
            .expect("x86 decode");
        assert_eq!(x86.instructions.len(), 3);
        assert_eq!(x86.bitness, 32);

        let x16 = disassemble_bytes(&[0xb8, 0x34, 0x12, 0xc3], 0x7c00, 16, 16, false)
            .expect("x16 decode");
        assert_eq!(x16.instructions.len(), 2);
        assert_eq!(x16.bitness, 16);
    }

    #[test]
    fn skips_invalid_or_truncated_bytes() {
        let res = disassemble_bytes(&[0x0f, 0x0b, 0xc3], 0x1000, 64, 16, false).expect("decode");
        assert!(res.instructions.iter().any(|i| i.is_trap));
        assert!(res.instructions.iter().any(|i| i.is_ret));

        let trunc = disassemble_bytes(&[0x48, 0xb8, 0x01], 0x1000, 64, 16, false).expect("trunc");
        assert!(trunc.invalid_bytes_skipped >= 1);
    }
}
