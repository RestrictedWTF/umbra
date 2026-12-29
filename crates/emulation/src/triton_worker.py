import importlib.metadata
import json
import os
import sys
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

try:
    import triton
except Exception as exc:
    proto_out.write(
        json.dumps({"ok": False, "error": {"code": "not_supported", "message": f"Failed to import triton: {exc}"}})
        + "\n"
    )
    proto_out.flush()
    sys.exit(0)


ARCH_MAP = {
    "x86": (triton.ARCH.X86, "eip"),
    "x64": (triton.ARCH.X86_64, "rip"),
    "arm32": (triton.ARCH.ARM32, "pc"),
    "arm64": (triton.ARCH.AARCH64, "pc"),
    "rv32": (triton.ARCH.RV32, "pc"),
    "rv64": (triton.ARCH.RV64, "pc"),
}


def triton_version():
    try:
        return importlib.metadata.version("triton-library")
    except Exception:
        return None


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


def resolve_reg(ctx, name):
    clean = name.strip().lower()
    try:
        return ctx.getRegister(clean)
    except Exception as exc:
        raise ValueError(f"Unknown Triton register '{name}': {exc}") from exc


def load_code_bytes(args):
    if args.get("bytes") is not None:
        return bytes(args["bytes"])
    with open(args["path"], "rb") as handle:
        return handle.read()


def setup_context(args):
    arch_key = args["arch"]
    if arch_key not in ARCH_MAP:
        raise ValueError(f"Unsupported Triton arch '{arch_key}'")
    tri_arch, pc_name = ARCH_MAP[arch_key]
    ctx = triton.TritonContext(tri_arch)
    ctx.setMode(triton.MODE.ALIGNED_MEMORY, True)

    base = parse_addr(args.get("base_address", "0x10000"))
    code = load_code_bytes(args)
    ctx.setConcreteMemoryAreaValue(base, code)

    for patch in args.get("initial_memory") or []:
        maddr = parse_addr(patch["address"])
        mdata = bytes(patch["data"])
        ctx.setConcreteMemoryAreaValue(maddr, mdata)

    for reg_name, val in (args.get("initial_registers") or {}).items():
        reg = resolve_reg(ctx, reg_name)
        ctx.setConcreteRegisterValue(reg, parse_addr(val))

    start = parse_addr(args["start_address"]) if args.get("start_address") is not None else base
    until = parse_addr(args["until_address"]) if args.get("until_address") is not None else None
    code_end = base + len(code)
    pc_reg = resolve_reg(ctx, pc_name)
    ctx.setConcreteRegisterValue(pc_reg, start)
    return ctx, pc_reg, base, code_end, until


def run_trace(ctx, pc_reg, base, code_end, until, max_instructions):
    trace = []
    executed = 0
    stop_reason = "max_instructions"
    pc = ctx.getConcreteRegisterValue(pc_reg)

    while executed < max_instructions:
        if until is not None and pc == until:
            stop_reason = "until_address"
            break
        if pc < base or pc >= code_end:
            stop_reason = "end_of_code"
            break
        opcode = bytes(ctx.getConcreteMemoryAreaValue(pc, min(16, code_end - pc)))
        if not opcode:
            stop_reason = "end_of_code"
            break
        inst = triton.Instruction(pc, opcode)
        status = ctx.processing(inst)
        executed += 1
        written = [r.getName() for r, _ in inst.getWrittenRegisters()]
        if len(trace) < 512:
            trace.append({
                "address": hex(inst.getAddress()),
                "disassembly": inst.getDisassembly(),
                "tainted": bool(inst.isTainted()),
                "written_registers": written,
                "status": str(status),
            })
        pc = ctx.getConcreteRegisterValue(pc_reg)
        if status != triton.EXCEPTION.NO_FAULT:
            stop_reason = f"fault:{status}"
            break

    return stop_reason, executed, pc, trace


def op_taint_trace(args):
    ctx, pc_reg, base, code_end, until = setup_context(args)
    for reg_name in args.get("tainted_registers") or []:
        ctx.taintRegister(resolve_reg(ctx, reg_name))
    for mem in args.get("tainted_memory") or []:
        maddr = parse_addr(mem["address"])
        msize = int(mem["size"])
        for off in range(msize):
            ctx.taintMemory(maddr + off)

    stop_reason, executed, pc, trace = run_trace(
        ctx, pc_reg, base, code_end, until, int(args.get("max_instructions", 256))
    )

    tainted_regs = []
    concrete_regs = {}
    for reg in ctx.getAllRegisters():
        if reg.getBitSize() >= 32:
            name = reg.getName()
            concrete_regs[name] = hex(ctx.getConcreteRegisterValue(reg))
            if ctx.isRegisterTainted(reg):
                tainted_regs.append(name)

    return {
        "triton_version": triton_version(),
        "arch": args["arch"],
        "stop_reason": stop_reason,
        "instructions_executed": executed,
        "pc": hex(pc),
        "tainted_registers": sorted(set(tainted_regs)),
        "registers": concrete_regs,
        "trace": trace,
    }


def op_solve_constraints(args):
    ctx, pc_reg, base, code_end, until = setup_context(args)
    sym_vars = []

    for reg_name in args.get("symbolic_registers") or []:
        reg = resolve_reg(ctx, reg_name)
        alias = f"reg:{reg.getName()}"
        sym = ctx.symbolizeRegister(reg, alias)
        sym_vars.append((alias, sym, reg.getBitSize()))

    for idx, mem in enumerate(args.get("symbolic_memory") or []):
        maddr = parse_addr(mem["address"])
        msize = int(mem["size"])
        label = (mem.get("name") or f"mem_{idx}_{hex(maddr)}").strip()
        for off in range(msize):
            alias = f"mem:{label}+{off}@{hex(maddr + off)}"
            sym = ctx.symbolizeMemory(triton.MemoryAccess(maddr + off, 1), alias)
            sym_vars.append((alias, sym, 8))

    stop_reason, executed, pc, trace = run_trace(
        ctx, pc_reg, base, code_end, until, int(args.get("max_instructions", 256))
    )

    ast = ctx.getAstContext()
    constraints = []
    target_ast_str = None

    if args.get("target_register"):
        tr = args["target_register"]
        reg = resolve_reg(ctx, tr["name"])
        val = parse_addr(tr["value"])
        sym_reg = ctx.getSymbolicRegister(reg)
        if sym_reg is None:
            raise ValueError(f"Register '{reg.getName()}' did not depend on any symbolic input")
        reg_ast = ast.unroll(sym_reg.getAst())
        target_ast_str = str(reg_ast)
        constraints.append(ast.equal(reg_ast, ast.bv(val, reg.getBitSize())))

    if args.get("target_memory"):
        tm = args["target_memory"]
        taddr = parse_addr(tm["address"])
        tdata = bytes(tm["data"])
        for off, byte in enumerate(tdata):
            mem_ast = ctx.getMemoryAst(triton.MemoryAccess(taddr + off, 1))
            constraints.append(ast.equal(ast.unroll(mem_ast), ast.bv(byte, 8)))

    if not constraints:
        raise ValueError("Provide target_register or target_memory to solve constraints")

    if bool(args.get("printable_ascii", False)):
        for _, sym, bits in sym_vars:
            sym_ast = ast.variable(sym)
            for b in range(bits // 8):
                lo = b * 8
                slice_ast = ast.extract(lo + 7, lo, sym_ast)
                constraints.append(ast.bvuge(slice_ast, ast.bv(0x20, 8)))
                constraints.append(ast.bvule(slice_ast, ast.bv(0x7E, 8)))

    combined = constraints[0] if len(constraints) == 1 else ast.land(constraints)
    model = ctx.getModel(combined)
    sat = len(model) > 0
    solved = {}
    if sat:
        by_id = {sym.getId(): (alias, bits) for alias, sym, bits in sym_vars}
        for sym_id, entry in model.items():
            alias, bits = by_id.get(sym_id, (entry.getVariable().getAlias() or entry.getVariable().getName(), 64))
            solved[alias] = {
                "value": hex(entry.getValue()),
                "bits": bits,
            }

    return {
        "triton_version": triton_version(),
        "arch": args["arch"],
        "stop_reason": stop_reason,
        "instructions_executed": executed,
        "pc": hex(pc),
        "sat": sat,
        "target_ast": target_ast_str,
        "model": solved,
        "trace": trace,
    }


HANDLERS = {
    "taint_trace": op_taint_trace,
    "solve_constraints": op_solve_constraints,
}


def main():
    raw_line = sys.stdin.readline()
    if not raw_line.strip():
        raise ValueError("Empty worker request")
    req = json.loads(raw_line)
    op = req.get("op")
    args = req.get("arguments") or {}
    handler = HANDLERS.get(op)
    if handler is None:
        raise ValueError(f"Unknown Triton operation '{op}'")
    result = handler(args)
    proto_out.write(json.dumps({"ok": True, "result": result}) + "\n")
    proto_out.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        code = "invalid" if isinstance(exc, ValueError) else "target"
        proto_out.write(
            json.dumps({
                "ok": False,
                "error": {
                    "code": code,
                    "message": str(exc),
                    "trace": traceback.format_exc(limit=4),
                },
            })
            + "\n"
        )
        proto_out.flush()
