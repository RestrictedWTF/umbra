import json
import os
import sys
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

try:
    import unicorn
    from unicorn import (
        UC_ARCH_ARM,
        UC_ARCH_ARM64,
        UC_ARCH_MIPS,
        UC_ARCH_RISCV,
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_HOOK_MEM_INVALID,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MEM_READ,
        UC_MEM_WRITE,
        UC_MODE_32,
        UC_MODE_64,
        UC_MODE_ARM,
        UC_MODE_BIG_ENDIAN,
        UC_MODE_LITTLE_ENDIAN,
        UC_MODE_MIPS32,
        UC_MODE_MIPS64,
        UC_MODE_RISCV32,
        UC_MODE_RISCV64,
        UC_MODE_THUMB,
        UC_PROT_ALL,
        UC_PROT_EXEC,
        UC_PROT_NONE,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
    )
    import unicorn.arm64_const as a64
    import unicorn.arm_const as arm
    import unicorn.mips_const as mips
    import unicorn.riscv_const as rv
    import unicorn.x86_const as x86
except Exception as exc:
    proto_out.write(json.dumps({"ready": False, "error": f"Failed to import unicorn: {exc}"}) + "\n")
    proto_out.flush()
    sys.exit(0)

PAGE_SIZE = 4096
MAX_REGION_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_SNAPSHOTS = 8
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024


def build_reg_tables():
    x86_regs = {
        "eax": x86.UC_X86_REG_EAX,
        "ebx": x86.UC_X86_REG_EBX,
        "ecx": x86.UC_X86_REG_ECX,
        "edx": x86.UC_X86_REG_EDX,
        "esi": x86.UC_X86_REG_ESI,
        "edi": x86.UC_X86_REG_EDI,
        "ebp": x86.UC_X86_REG_EBP,
        "esp": x86.UC_X86_REG_ESP,
        "eip": x86.UC_X86_REG_EIP,
        "eflags": x86.UC_X86_REG_EFLAGS,
    }
    x64_regs = {
        "rax": x86.UC_X86_REG_RAX,
        "rbx": x86.UC_X86_REG_RBX,
        "rcx": x86.UC_X86_REG_RCX,
        "rdx": x86.UC_X86_REG_RDX,
        "rsi": x86.UC_X86_REG_RSI,
        "rdi": x86.UC_X86_REG_RDI,
        "rbp": x86.UC_X86_REG_RBP,
        "rsp": x86.UC_X86_REG_RSP,
        "r8": x86.UC_X86_REG_R8,
        "r9": x86.UC_X86_REG_R9,
        "r10": x86.UC_X86_REG_R10,
        "r11": x86.UC_X86_REG_R11,
        "r12": x86.UC_X86_REG_R12,
        "r13": x86.UC_X86_REG_R13,
        "r14": x86.UC_X86_REG_R14,
        "r15": x86.UC_X86_REG_R15,
        "rip": x86.UC_X86_REG_RIP,
        "eflags": x86.UC_X86_REG_EFLAGS,
    }
    arm_regs = {
        "r0": arm.UC_ARM_REG_R0,
        "r1": arm.UC_ARM_REG_R1,
        "r2": arm.UC_ARM_REG_R2,
        "r3": arm.UC_ARM_REG_R3,
        "r4": arm.UC_ARM_REG_R4,
        "r5": arm.UC_ARM_REG_R5,
        "r6": arm.UC_ARM_REG_R6,
        "r7": arm.UC_ARM_REG_R7,
        "r8": arm.UC_ARM_REG_R8,
        "r9": arm.UC_ARM_REG_R9,
        "r10": arm.UC_ARM_REG_R10,
        "r11": arm.UC_ARM_REG_R11,
        "r12": arm.UC_ARM_REG_R12,
        "sp": arm.UC_ARM_REG_SP,
        "lr": arm.UC_ARM_REG_LR,
        "pc": arm.UC_ARM_REG_PC,
        "cpsr": arm.UC_ARM_REG_CPSR,
    }
    arm64_regs = {f"x{i}": getattr(a64, f"UC_ARM64_REG_X{i}") for i in range(31)}
    arm64_regs.update({
        "sp": a64.UC_ARM64_REG_SP,
        "pc": a64.UC_ARM64_REG_PC,
        "nzcv": a64.UC_ARM64_REG_NZCV,
    })
    mips_names = [
        ("zero", mips.UC_MIPS_REG_ZERO),
        ("at", mips.UC_MIPS_REG_AT),
        ("v0", mips.UC_MIPS_REG_V0),
        ("v1", mips.UC_MIPS_REG_V1),
        ("a0", mips.UC_MIPS_REG_A0),
        ("a1", mips.UC_MIPS_REG_A1),
        ("a2", mips.UC_MIPS_REG_A2),
        ("a3", mips.UC_MIPS_REG_A3),
        ("t0", mips.UC_MIPS_REG_T0),
        ("t1", mips.UC_MIPS_REG_T1),
        ("t2", mips.UC_MIPS_REG_T2),
        ("t3", mips.UC_MIPS_REG_T3),
        ("t4", mips.UC_MIPS_REG_T4),
        ("t5", mips.UC_MIPS_REG_T5),
        ("t6", mips.UC_MIPS_REG_T6),
        ("t7", mips.UC_MIPS_REG_T7),
        ("s0", mips.UC_MIPS_REG_S0),
        ("s1", mips.UC_MIPS_REG_S1),
        ("s2", mips.UC_MIPS_REG_S2),
        ("s3", mips.UC_MIPS_REG_S3),
        ("s4", mips.UC_MIPS_REG_S4),
        ("s5", mips.UC_MIPS_REG_S5),
        ("s6", mips.UC_MIPS_REG_S6),
        ("s7", mips.UC_MIPS_REG_S7),
        ("t8", mips.UC_MIPS_REG_T8),
        ("t9", mips.UC_MIPS_REG_T9),
        ("k0", mips.UC_MIPS_REG_K0),
        ("k1", mips.UC_MIPS_REG_K1),
        ("gp", mips.UC_MIPS_REG_GP),
        ("sp", mips.UC_MIPS_REG_SP),
        ("fp", mips.UC_MIPS_REG_FP),
        ("ra", mips.UC_MIPS_REG_RA),
        ("pc", mips.UC_MIPS_REG_PC),
    ]
    mips_regs = dict(mips_names)
    riscv_regs = {f"x{i}": getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)}
    riscv_regs.update({
        "ra": rv.UC_RISCV_REG_RA,
        "sp": rv.UC_RISCV_REG_SP,
        "gp": rv.UC_RISCV_REG_GP,
        "tp": rv.UC_RISCV_REG_TP,
        "a0": rv.UC_RISCV_REG_A0,
        "a1": rv.UC_RISCV_REG_A1,
        "pc": rv.UC_RISCV_REG_PC,
    })
    return {
        "x86": (UC_ARCH_X86, UC_MODE_32, "eip", "esp", 0x0010_0000, x86_regs, False),
        "x64": (UC_ARCH_X86, UC_MODE_64, "rip", "rsp", 0x0000_7FFF_F000_0000, x64_regs, False),
        "arm": (UC_ARCH_ARM, UC_MODE_ARM, "pc", "sp", 0x7000_0000, arm_regs, False),
        "arm_thumb": (UC_ARCH_ARM, UC_MODE_THUMB, "pc", "sp", 0x7000_0000, arm_regs, True),
        "arm64": (UC_ARCH_ARM64, UC_MODE_ARM, "pc", "sp", 0x0000_7FFF_F000_0000, arm64_regs, False),
        "mips32": (UC_ARCH_MIPS, UC_MODE_MIPS32, "pc", "sp", 0x7000_0000, mips_regs, False),
        "mips64": (UC_ARCH_MIPS, UC_MODE_MIPS64, "pc", "sp", 0x0000_7FFF_F000_0000, mips_regs, False),
        "riscv32": (UC_ARCH_RISCV, UC_MODE_RISCV32, "pc", "sp", 0x7000_0000, riscv_regs, False),
        "riscv64": (UC_ARCH_RISCV, UC_MODE_RISCV64, "pc", "sp", 0x0000_7FFF_F000_0000, riscv_regs, False),
    }


ARCH_SPECS = build_reg_tables()

state = {
    "uc": None,
    "arch": None,
    "pc_reg": None,
    "sp_reg": None,
    "regs": {},
    "thumb": False,
    "snapshots": {},
}


def parse_addr(val):
    if isinstance(val, int):
        if val < 0:
            raise ValueError("Address cannot be negative")
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)
    raise ValueError(f"Invalid address: {val!r}")


def parse_perms(perms_str):
    s = perms_str.lower()
    if len(s) != 3 or any(c not in "rwx-" for c in s):
        raise ValueError("permissions must be 3 chars from [r, w, x, -] (e.g. 'rwx' or 'r-x')")
    flags = UC_PROT_NONE
    if "r" in s:
        flags |= UC_PROT_READ
    if "w" in s:
        flags |= UC_PROT_WRITE
    if "x" in s:
        flags |= UC_PROT_EXEC
    return flags


def fmt_perms(prot):
    return (
        ("r" if (prot & UC_PROT_READ) else "-")
        + ("w" if (prot & UC_PROT_WRITE) else "-")
        + ("x" if (prot & UC_PROT_EXEC) else "-")
    )


def total_mapped_bytes(uc):
    total = 0
    for begin, end, _ in uc.mem_regions():
        total += end - begin + 1
    return total


def read_all_regs(names=None):
    uc = state["uc"]
    regs = state["regs"]
    if names is None:
        selected = regs.keys()
    else:
        selected = []
        for name in names:
            key = name.lower().strip()
            if key not in regs:
                raise ValueError(f"Unknown register '{name}' for arch '{state['arch']}'")
            selected.append(key)
    out = {}
    for key in selected:
        out[key] = hex(uc.reg_read(regs[key]))
    return out


def current_pc():
    uc = state["uc"]
    return uc.reg_read(state["regs"][state["pc_reg"]])


def op_init(args):
    arch_name = args["arch"]
    if arch_name not in ARCH_SPECS:
        raise ValueError(f"Unsupported architecture '{arch_name}'")
    uc_arch, uc_mode, pc_reg, sp_reg, default_stack_base, regs, is_thumb = ARCH_SPECS[arch_name]
    endian = args.get("endianness", "little")
    if endian == "big":
        uc_mode |= UC_MODE_BIG_ENDIAN
    else:
        uc_mode |= UC_MODE_LITTLE_ENDIAN
    uc = Uc(uc_arch, uc_mode)
    state["uc"] = uc
    state["arch"] = arch_name
    state["pc_reg"] = pc_reg
    state["sp_reg"] = sp_reg
    state["regs"] = regs
    state["thumb"] = is_thumb
    state["snapshots"] = {}

    stack_mapped = None
    if args.get("map_stack", True):
        stack_size = args.get("stack_size") or (256 * 1024)
        if stack_size == 0 or stack_size % PAGE_SIZE != 0 or stack_size > MAX_REGION_BYTES:
            raise ValueError("stack_size must be a non-zero multiple of 4096 up to 64 MiB")
        stack_base = parse_addr(args["stack_address"]) if args.get("stack_address") is not None else default_stack_base
        if stack_base % PAGE_SIZE != 0:
            raise ValueError("stack_address must be 4096-byte aligned")
        uc.mem_map(stack_base, stack_size, UC_PROT_ALL)
        sp_init = stack_base + stack_size - 0x1000
        uc.reg_write(regs[sp_reg], sp_init)
        stack_mapped = {
            "base": hex(stack_base),
            "size": stack_size,
            "sp": hex(sp_init),
        }

    return {
        "unicorn_version": unicorn.__version__,
        "arch": arch_name,
        "endianness": endian,
        "stack": stack_mapped,
        "registers": sorted(regs.keys()),
    }


def op_map_memory(args):
    uc = state["uc"]
    addr = parse_addr(args["address"])
    size = int(args["size"])
    if size <= 0 or size > MAX_REGION_BYTES or size % PAGE_SIZE != 0:
        raise ValueError("size must be a non-zero multiple of 4096 up to 64 MiB")
    if addr % PAGE_SIZE != 0:
        raise ValueError("address must be 4096-byte aligned")
    if total_mapped_bytes(uc) + size > MAX_TOTAL_BYTES:
        raise ValueError("Total mapped memory limit (256 MiB) exceeded")
    prot = parse_perms(args.get("permissions", "rwx"))
    uc.mem_map(addr, size, prot)
    return {"address": hex(addr), "size": size, "permissions": fmt_perms(prot)}


def op_unmap_memory(args):
    uc = state["uc"]
    addr = parse_addr(args["address"])
    size = int(args["size"])
    if size <= 0 or size % PAGE_SIZE != 0 or addr % PAGE_SIZE != 0:
        raise ValueError("address and size must be non-zero multiples of 4096")
    uc.mem_unmap(addr, size)
    return {"address": hex(addr), "size": size, "unmapped": True}


def op_load_binary(args):
    uc = state["uc"]
    path = args["path"]
    base = parse_addr(args["module_base"])
    if base % PAGE_SIZE != 0:
        raise ValueError("Resolved module_base must be 4096-byte aligned")
    segments = args["segments"]
    raw_ranges = []
    for seg in segments:
        rva = int(seg["rva"])
        span = max(int(seg["virtual_size"]), int(seg["raw_size"]))
        if span == 0:
            continue
        start = ((base + rva) // PAGE_SIZE) * PAGE_SIZE
        end = ((base + rva + span + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
        prot = parse_perms(seg["permissions"])
        raw_ranges.append((start, end, prot))

    if not raw_ranges:
        raise ValueError("No non-empty segments to map")

    raw_ranges.sort(key=lambda r: r[0])
    merged = []
    for start, end, prot in raw_ranges:
        if merged and start <= merged[-1][1]:
            prev_s, prev_e, prev_p = merged[-1]
            merged[-1] = (prev_s, max(prev_e, end), prev_p | prot)
        else:
            merged.append((start, end, prot))

    existing = [(b, e + 1) for b, e, _ in uc.mem_regions()]
    added_bytes = sum(e - s for s, e, _ in merged)
    if total_mapped_bytes(uc) + added_bytes > MAX_TOTAL_BYTES:
        raise ValueError("Total mapped memory limit (256 MiB) exceeded by binary image")

    for s, e, _ in merged:
        for eb, ee in existing:
            if not (e <= eb or s >= ee):
                raise ValueError(
                    f"Binary range {hex(s)}..{hex(e)} overlaps existing mapping {hex(eb)}..{hex(ee)}"
                )

    mapped_out = []
    for s, e, prot in merged:
        uc.mem_map(s, e - s, prot)
        mapped_out.append({"base": hex(s), "size": e - s, "permissions": fmt_perms(prot)})

    bytes_written = 0
    with open(path, "rb") as handle:
        for seg in segments:
            raw_size = int(seg["raw_size"])
            if raw_size <= 0:
                continue
            handle.seek(int(seg["file_offset"]))
            chunk = handle.read(raw_size)
            if chunk:
                uc.mem_write(base + int(seg["rva"]), chunk)
                bytes_written += len(chunk)

    entry_va = base + int(args["entry_rva"])
    if args.get("set_pc", True):
        pc_val = (entry_va & ~1) if state["thumb"] else entry_va
        uc.reg_write(state["regs"][state["pc_reg"]], pc_val)

    return {
        "path": path,
        "module_base": hex(base),
        "entry_va": hex(entry_va),
        "pc_set": bool(args.get("set_pc", True)),
        "bytes_written": bytes_written,
        "mapped_regions": mapped_out,
    }


def op_write_memory(args):
    uc = state["uc"]
    addr = parse_addr(args["address"])
    data = bytes(args["data"])
    uc.mem_write(addr, data)
    return {"address": hex(addr), "bytes_written": len(data)}


def op_read_memory(args):
    uc = state["uc"]
    addr = parse_addr(args["address"])
    size = int(args["size"])
    if size <= 0 or size > 65536:
        raise ValueError("size must be between 1 and 65536")
    raw = bytes(uc.mem_read(addr, size))
    return {"address": hex(addr), "size": len(raw), "data": list(raw), "hex": raw.hex()}


def op_regions(_args):
    uc = state["uc"]
    items = []
    for begin, end, prot in sorted(uc.mem_regions(), key=lambda r: r[0]):
        size = end - begin + 1
        items.append({
            "base": hex(begin),
            "end": hex(end + 1),
            "size": size,
            "permissions": fmt_perms(prot),
        })
    return {"total": len(items), "regions": items}


def op_get_registers(args):
    names = args.get("names")
    return {"arch": state["arch"], "registers": read_all_regs(names)}


def op_set_registers(args):
    uc = state["uc"]
    regs = state["regs"]
    updates = args.get("registers", {})
    if not updates:
        raise ValueError("registers must not be empty")
    parsed = {}
    for k, v in updates.items():
        key = k.lower().strip()
        if key not in regs:
            raise ValueError(f"Unknown register '{k}' for arch '{state['arch']}'")
        parsed[key] = parse_addr(v)
    for key, val in parsed.items():
        uc.reg_write(regs[key], val)
    return {"updated": {k: hex(v) for k, v in parsed.items()}}


def execute_run(
    start_pc,
    until_addr,
    stop_addrs,
    max_instructions,
    timeout_ms,
    trace_instructions,
    trace_mem,
    max_trace,
):
    uc = state["uc"]
    stop_set = set(stop_addrs)
    ctx = {
        "executed": 0,
        "stopped_at": None,
        "fault": None,
        "trace": [],
        "trace_truncated": False,
        "first": True,
    }

    def push_trace(entry):
        if len(ctx["trace"]) >= max_trace:
            ctx["trace_truncated"] = True
            return
        ctx["trace"].append(entry)

    def hook_code(emu, address, size, _user):
        if address in stop_set and not ctx["first"]:
            ctx["stopped_at"] = address
            emu.emu_stop()
            return
        ctx["first"] = False
        ctx["executed"] += 1
        if trace_instructions:
            push_trace({"kind": "insn", "address": hex(address), "size": size})

    def hook_mem(emu, access, address, size, value, _user):
        kind = "mem_write" if access == UC_MEM_WRITE else "mem_read"
        entry = {"kind": kind, "address": hex(address), "size": size}
        if access == UC_MEM_WRITE:
            entry["value"] = hex(value)
        push_trace(entry)

    def hook_invalid(emu, access, address, size, value, _user):
        ctx["fault"] = {
            "event": "invalid_memory",
            "access_code": access,
            "address": hex(address),
            "size": size,
            "value": hex(value),
        }
        return False

    h_code = uc.hook_add(UC_HOOK_CODE, hook_code)
    h_mem = uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_mem) if trace_mem else None
    h_inv = uc.hook_add(UC_HOOK_MEM_INVALID, hook_invalid)

    begin_pc = (start_pc | 1) if state["thumb"] else start_pc
    until_val = until_addr if until_addr is not None else 0
    if until_val != 0 and state["thumb"]:
        until_val = until_val | 1

    emu_error = None
    try:
        uc.emu_start(
            begin_pc,
            until_val,
            timeout=int(timeout_ms) * 1000,
            count=int(max_instructions),
        )
    except UcError as exc:
        emu_error = {"errno": exc.errno, "message": str(exc)}
    finally:
        uc.hook_del(h_code)
        if h_mem is not None:
            uc.hook_del(h_mem)
        uc.hook_del(h_inv)

    pc_after = current_pc()
    if emu_error is not None:
        stop_reason = "fault"
    elif ctx["stopped_at"] is not None:
        stop_reason = "stop_address"
    elif until_addr is not None and (pc_after & (~1 if state["thumb"] else ~0)) == (until_addr & (~1 if state["thumb"] else ~0)):
        stop_reason = "until_address"
    elif ctx["executed"] >= max_instructions:
        stop_reason = "max_instructions"
    elif until_addr is None and timeout_ms > 0:
        stop_reason = "timeout"
    else:
        stop_reason = "completed"

    fault_out = ctx["fault"]
    if emu_error is not None:
        if fault_out is None:
            fault_out = emu_error
        else:
            fault_out = {**fault_out, **emu_error}

    return {
        "stop_reason": stop_reason,
        "instructions_executed": ctx["executed"],
        "pc": hex(pc_after),
        "registers": read_all_regs(),
        "fault": fault_out,
        "trace": ctx["trace"],
        "trace_truncated": ctx["trace_truncated"],
    }


def op_run(args):
    start_pc = parse_addr(args["start_address"]) if args.get("start_address") is not None else current_pc()
    until_addr = parse_addr(args["until_address"]) if args.get("until_address") is not None else None
    stop_addrs = [parse_addr(a) for a in args.get("stop_addresses", [])]
    return execute_run(
        start_pc=start_pc,
        until_addr=until_addr,
        stop_addrs=stop_addrs,
        max_instructions=int(args.get("max_instructions", 10000)),
        timeout_ms=int(args.get("timeout_ms", 5000)),
        trace_instructions=bool(args.get("trace_instructions", False)),
        trace_mem=bool(args.get("trace_memory", False)),
        max_trace=int(args.get("max_trace", 256)),
    )


def op_step(args):
    count = int(args.get("count", 1))
    return execute_run(
        start_pc=current_pc(),
        until_addr=None,
        stop_addrs=[],
        max_instructions=count,
        timeout_ms=5000,
        trace_instructions=True,
        trace_mem=bool(args.get("trace_memory", False)),
        max_trace=int(args.get("max_trace", 256)),
    )


def snapshot_total_bytes():
    total = 0
    for snap in state["snapshots"].values():
        total += sum(len(data) for _, _, _, data in snap["regions"])
    return total


def op_snapshot(args):
    uc = state["uc"]
    action = args["action"]
    name = args.get("name")
    snaps = state["snapshots"]
    if action == "list":
        items = []
        for k, snap in snaps.items():
            items.append({
                "name": k,
                "regions": len(snap["regions"]),
                "bytes": sum(len(d) for _, _, _, d in snap["regions"]),
            })
        return {"snapshots": items}
    if not name or not str(name).strip():
        raise ValueError("Snapshot name is required for save, restore, and delete")
    key = str(name).strip()
    if action == "save":
        if key not in snaps and len(snaps) >= MAX_SNAPSHOTS:
            raise ValueError(f"Snapshot limit ({MAX_SNAPSHOTS}) reached; delete an older snapshot first")
        regions = []
        for begin, end, prot in uc.mem_regions():
            size = end - begin + 1
            data = bytes(uc.mem_read(begin, size))
            regions.append((begin, size, prot, data))
        incoming_bytes = sum(len(d) for _, _, _, d in regions)
        existing_key_bytes = sum(len(d) for _, _, _, d in snaps[key]["regions"]) if key in snaps else 0
        if snapshot_total_bytes() - existing_key_bytes + incoming_bytes > MAX_SNAPSHOT_BYTES:
            raise ValueError("Snapshot memory limit (256 MiB) exceeded")
        snaps[key] = {"ctx": uc.context_save(), "regions": regions}
        return {"action": "save", "name": key, "regions": len(regions), "bytes": incoming_bytes}
    if action == "restore":
        if key not in snaps:
            raise ValueError(f"Snapshot '{key}' not found")
        snap = snaps[key]
        for begin, end, _ in list(uc.mem_regions()):
            uc.mem_unmap(begin, end - begin + 1)
        for begin, size, prot, data in snap["regions"]:
            uc.mem_map(begin, size, prot)
            uc.mem_write(begin, data)
        uc.context_restore(snap["ctx"])
        return {"action": "restore", "name": key, "pc": hex(current_pc())}
    if action == "delete":
        if key not in snaps:
            raise ValueError(f"Snapshot '{key}' not found")
        del snaps[key]
        return {"action": "delete", "name": key, "deleted": True}
    raise ValueError(f"Unknown snapshot action '{action}'")


HANDLERS = {
    "init": op_init,
    "map_memory": op_map_memory,
    "unmap_memory": op_unmap_memory,
    "load_binary": op_load_binary,
    "write_memory": op_write_memory,
    "read_memory": op_read_memory,
    "regions": op_regions,
    "get_registers": op_get_registers,
    "set_registers": op_set_registers,
    "run": op_run,
    "step": op_step,
    "snapshot": op_snapshot,
}


def emit(obj):
    proto_out.write(json.dumps(obj) + "\n")
    proto_out.flush()


emit({"ready": True, "unicorn_version": unicorn.__version__})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req_id = None
    try:
        req = json.loads(line)
        req_id = req.get("id")
        op = req.get("op")
        args = req.get("arguments") or {}
        if op == "shutdown":
            emit({"id": req_id, "result": {"closed": True}})
            break
        handler = HANDLERS.get(op)
        if handler is None:
            emit({"id": req_id, "error": {"code": "not_supported", "message": f"Unknown op '{op}'"}})
            continue
        if op != "init" and state["uc"] is None:
            emit({"id": req_id, "error": {"code": "invalid", "message": "Unicorn session not initialized"}})
            continue
        res = handler(args)
        emit({"id": req_id, "result": res})
    except Exception as exc:
        code = "invalid" if isinstance(exc, ValueError) else "target"
        emit({
            "id": req_id,
            "error": {"code": code, "message": str(exc), "trace": traceback.format_exc(limit=4)},
        })
