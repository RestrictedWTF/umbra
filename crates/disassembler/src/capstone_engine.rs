use common::{DebugError, Result};
use models::Address;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapstoneInstruction {
    pub address: Address,
    pub bytes: Vec<u8>,
    pub hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub length: usize,
    pub groups: Vec<String>,
    pub regs_read: Vec<String>,
    pub regs_write: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapstoneDisassembly {
    pub arch: String,
    pub syntax: Option<String>,
    pub detail_enabled: bool,
    pub bytes_decoded: usize,
    pub stopped_at_ret: bool,
    pub instructions: Vec<CapstoneInstruction>,
}

pub fn auto_detect_arch(detected_arch: &str, format: &str) -> Option<&'static str> {
    let lower = detected_arch.trim().to_ascii_lowercase();
    let is_64 = format.contains("64") || format.contains("32+");
    if lower == "x64"
        || lower.contains("x86_64")
        || lower.contains("x86-64")
        || lower.contains("amd64")
    {
        Some("x64")
    } else if lower.contains("aarch64") || lower.contains("arm64") {
        Some("arm64")
    } else if lower.contains("thumb") {
        Some("thumb")
    } else if lower.contains("arm") {
        if is_64 {
            Some("arm64")
        } else {
            Some("arm")
        }
    } else if lower.contains("riscv") {
        if is_64 {
            Some("riscv64")
        } else {
            Some("riscv32")
        }
    } else if lower.contains("mips") {
        if is_64 {
            Some("mips64")
        } else {
            Some("mips32")
        }
    } else if lower.contains("ppc") || lower.contains("powerpc") {
        if lower.contains("le") {
            Some("ppc64le")
        } else if is_64 {
            Some("ppc64")
        } else {
            Some("ppc32")
        }
    } else if lower.contains("sparc") {
        if is_64 {
            Some("sparc64")
        } else {
            Some("sparc")
        }
    } else if lower.contains("x86") || lower.contains("386") || lower.contains("i386") {
        Some("x86")
    } else {
        None
    }
}

fn parse_x86_syntax(
    syntax: Option<&str>,
) -> Result<Option<(capstone::arch::x86::ArchSyntax, &'static str)>> {
    match syntax.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("intel") => {
            Ok(Some((capstone::arch::x86::ArchSyntax::Intel, "intel")))
        }
        Some("att") | Some("gas") => Ok(Some((capstone::arch::x86::ArchSyntax::Att, "att"))),
        Some("masm") => Ok(Some((capstone::arch::x86::ArchSyntax::Masm, "masm"))),
        Some(other) => Err(DebugError::InvalidParameter {
            message: format!(
                "Unsupported Capstone x86 syntax `{other}`; expected `intel`, `att`, or `masm`"
            ),
        }),
    }
}

fn build_capstone(
    arch: &str,
    syntax: Option<&str>,
    detail: bool,
) -> Result<(capstone::Capstone, &'static str, Option<&'static str>)> {
    use capstone::prelude::*;

    let norm = arch.trim().to_ascii_lowercase();
    let cs_err = |e: capstone::Error| DebugError::Target {
        message: format!("Failed to initialize Capstone for `{norm}`: {e}"),
    };

    match norm.as_str() {
        "x64" | "amd64" | "x86_64" => {
            let (syn, syn_name) = parse_x86_syntax(syntax)?.unwrap();
            let cs = Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode64)
                .syntax(syn)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "x64", Some(syn_name)))
        }
        "x86" | "i386" | "x86_32" => {
            let (syn, syn_name) = parse_x86_syntax(syntax)?.unwrap();
            let cs = Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode32)
                .syntax(syn)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "x86", Some(syn_name)))
        }
        "x16" | "x86_16" => {
            let (syn, syn_name) = parse_x86_syntax(syntax)?.unwrap();
            let cs = Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode16)
                .syntax(syn)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "x16", Some(syn_name)))
        }
        "arm" => {
            let cs = Capstone::new()
                .arm()
                .mode(arch::arm::ArchMode::Arm)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "arm", None))
        }
        "thumb" => {
            let cs = Capstone::new()
                .arm()
                .mode(arch::arm::ArchMode::Thumb)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "thumb", None))
        }
        "arm64" | "aarch64" => {
            let cs = Capstone::new()
                .arm64()
                .mode(arch::arm64::ArchMode::Arm)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "arm64", None))
        }
        "mips" | "mips32" => {
            let cs = Capstone::new()
                .mips()
                .mode(arch::mips::ArchMode::Mips32)
                .endian(capstone::Endian::Big)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "mips32", None))
        }
        "mips32el" | "mipsel" => {
            let cs = Capstone::new()
                .mips()
                .mode(arch::mips::ArchMode::Mips32)
                .endian(capstone::Endian::Little)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "mips32el", None))
        }
        "mips64" => {
            let cs = Capstone::new()
                .mips()
                .mode(arch::mips::ArchMode::Mips64)
                .endian(capstone::Endian::Big)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "mips64", None))
        }
        "mips64el" => {
            let cs = Capstone::new()
                .mips()
                .mode(arch::mips::ArchMode::Mips64)
                .endian(capstone::Endian::Little)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "mips64el", None))
        }
        "riscv32" => {
            let cs = Capstone::new()
                .riscv()
                .mode(arch::riscv::ArchMode::RiscV32)
                .extra_mode([arch::riscv::ArchExtraMode::RiscVC].iter().copied())
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "riscv32", None))
        }
        "riscv64" => {
            let cs = Capstone::new()
                .riscv()
                .mode(arch::riscv::ArchMode::RiscV64)
                .extra_mode([arch::riscv::ArchExtraMode::RiscVC].iter().copied())
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "riscv64", None))
        }
        "ppc" | "ppc32" => {
            let cs = Capstone::new()
                .ppc()
                .mode(arch::ppc::ArchMode::Mode32)
                .endian(capstone::Endian::Big)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "ppc32", None))
        }
        "ppc64" => {
            let cs = Capstone::new()
                .ppc()
                .mode(arch::ppc::ArchMode::Mode64)
                .endian(capstone::Endian::Big)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "ppc64", None))
        }
        "ppc64le" => {
            let cs = Capstone::new()
                .ppc()
                .mode(arch::ppc::ArchMode::Mode64)
                .endian(capstone::Endian::Little)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "ppc64le", None))
        }
        "sparc" => {
            let cs = Capstone::new()
                .sparc()
                .mode(arch::sparc::ArchMode::Default)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "sparc", None))
        }
        "sparc64" => {
            let cs = Capstone::new()
                .sparc()
                .mode(arch::sparc::ArchMode::V9)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "sparc64", None))
        }
        "m68k" => {
            let cs = Capstone::new()
                .m68k()
                .mode(arch::m68k::ArchMode::M68k040)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "m68k", None))
        }
        "sysz" | "s390x" => {
            let cs = Capstone::new()
                .sysz()
                .mode(arch::sysz::ArchMode::Default)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "sysz", None))
        }
        "evm" => {
            let cs = Capstone::new()
                .evm()
                .mode(arch::evm::ArchMode::Default)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "evm", None))
        }
        "bpf" | "cbpf" => {
            let cs = Capstone::new()
                .bpf()
                .mode(arch::bpf::ArchMode::Cbpf)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "bpf", None))
        }
        "ebpf" => {
            let cs = Capstone::new()
                .bpf()
                .mode(arch::bpf::ArchMode::Ebpf)
                .detail(detail)
                .build()
                .map_err(cs_err)?;
            Ok((cs, "ebpf", None))
        }
        _ => Err(DebugError::InvalidParameter {
            message: format!(
                "Unsupported Capstone architecture `{arch}`; supported: x86, x64, x16, arm, thumb, arm64, mips32, mips32el, mips64, mips64el, riscv32, riscv64, ppc32, ppc64, ppc64le, sparc, sparc64, m68k, sysz, evm, bpf, ebpf"
            ),
        }),
    }
}

pub fn disassemble_bytes(
    bytes: &[u8],
    address: u64,
    arch: &str,
    syntax: Option<&str>,
    max_instructions: usize,
    detail: bool,
    stop_at_ret: bool,
) -> Result<CapstoneDisassembly> {
    let (cs, canonical_arch, canonical_syntax) = build_capstone(arch, syntax, detail)?;
    let insns = cs
        .disasm_count(bytes, address, max_instructions)
        .map_err(|e| DebugError::Target {
            message: format!("Capstone disassembly failed: {e}"),
        })?;

    let mut out = Vec::with_capacity(insns.len());
    let mut bytes_decoded = 0usize;
    let mut stopped_at_ret = false;

    for insn in insns.as_ref() {
        let raw = insn.bytes().to_vec();
        let length = raw.len();
        bytes_decoded += length;
        let mnemonic = insn.mnemonic().unwrap_or("???").to_string();
        let operands = insn.op_str().unwrap_or("").to_string();

        let mut groups = Vec::new();
        let mut regs_read = Vec::new();
        let mut regs_write = Vec::new();
        let mut is_ret = false;

        if detail {
            if let Ok(det) = cs.insn_detail(insn) {
                for g in det.groups() {
                    if let Some(name) = cs.group_name(*g) {
                        if name.eq_ignore_ascii_case("ret") {
                            is_ret = true;
                        }
                        groups.push(name);
                    }
                }
                for r in det.regs_read() {
                    if let Some(name) = cs.reg_name(*r) {
                        regs_read.push(name);
                    }
                }
                for r in det.regs_write() {
                    if let Some(name) = cs.reg_name(*r) {
                        regs_write.push(name);
                    }
                }
            }
        }
        if !is_ret {
            let lower = mnemonic.to_ascii_lowercase();
            is_ret = matches!(lower.as_str(), "ret" | "retq" | "retf" | "iret" | "jr")
                || (lower == "bx" && operands.eq_ignore_ascii_case("lr"));
        }

        out.push(CapstoneInstruction {
            address: Address(insn.address()),
            hex: common::to_hex(&raw),
            bytes: raw,
            mnemonic,
            operands,
            length,
            groups,
            regs_read,
            regs_write,
        });

        if stop_at_ret && is_ret {
            stopped_at_ret = true;
            break;
        }
    }

    Ok(CapstoneDisassembly {
        arch: canonical_arch.to_string(),
        syntax: canonical_syntax.map(str::to_string),
        detail_enabled: detail,
        bytes_decoded,
        stopped_at_ret,
        instructions: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_arm64_thumb_riscv64_and_x64_with_details() {
        let arm64 = disassemble_bytes(
            &[0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
            0x1000,
            "arm64",
            None,
            10,
            true,
            true,
        )
        .expect("arm64 decode");
        assert!(arm64.stopped_at_ret);
        assert_eq!(arm64.instructions.len(), 2);
        assert_eq!(arm64.instructions[0].mnemonic, "mov");
        assert_eq!(arm64.instructions[1].mnemonic, "ret");
        assert!(arm64.instructions[0].regs_write.iter().any(|r| r == "x0"));

        let thumb = disassemble_bytes(
            &[0x07, 0x20, 0x70, 0x47],
            0x2000,
            "thumb",
            None,
            10,
            true,
            false,
        )
        .expect("thumb decode");
        assert_eq!(thumb.instructions.len(), 2);
        assert_eq!(thumb.instructions[1].mnemonic, "bx");

        let riscv = disassemble_bytes(
            &[0x13, 0x05, 0xa0, 0x02, 0x67, 0x80, 0x00, 0x00],
            0x3000,
            "riscv64",
            None,
            10,
            false,
            false,
        )
        .expect("riscv64 decode");
        assert_eq!(riscv.instructions.len(), 2);
        assert_eq!(riscv.instructions[0].mnemonic, "addi");

        let x64_att = disassemble_bytes(
            &[0x48, 0x01, 0xd8, 0xc3],
            0x4000,
            "x64",
            Some("att"),
            10,
            true,
            true,
        )
        .expect("x64 att decode");
        assert!(x64_att.stopped_at_ret);
        assert_eq!(x64_att.syntax.as_deref(), Some("att"));
        assert_eq!(x64_att.instructions[0].mnemonic, "addq");
    }
}
