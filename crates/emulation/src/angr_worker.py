import importlib.metadata
import io
import json
import logging
import os
import sys
import traceback
import warnings

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

warnings.filterwarnings("ignore")
logging.disable(logging.CRITICAL)

try:
    import angr
except Exception as exc:
    proto_out.write(
        json.dumps({"ok": False, "error": {"code": "not_supported", "message": f"Failed to import angr: {exc}"}})
        + "\n"
    )
    proto_out.flush()
    sys.exit(0)

logging.disable(logging.CRITICAL)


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


def map_blob_arch(arch_opt):
    mapping = {
        "x86": "x86",
        "x64": "amd64",
        "amd64": "amd64",
        "arm": "arm",
        "arm32": "arm",
        "arm64": "aarch64",
        "aarch64": "aarch64",
    }
    key = (arch_opt or "").strip().lower()
    if key not in mapping:
        raise ValueError("For raw byte blobs, arch must be one of: x86, x64, arm, arm64")
    return mapping[key]


def open_project(args, default_base=0x10000):
    base = parse_addr(args["base_address"]) if args.get("base_address") is not None else None
    if args.get("path"):
        load_opts = {"auto_load_libs": False}
        if base is not None:
            load_opts["main_opts"] = {"base_addr": base}
        return angr.Project(args["path"], **load_opts)
    raw = bytes(args["bytes"])
    arch_name = map_blob_arch(args.get("arch"))
    effective_base = base if base is not None else default_base
    return angr.Project(
        io.BytesIO(raw),
        main_opts={
            "backend": "blob",
            "arch": arch_name,
            "base_addr": effective_base,
            "entry_point": effective_base,
        },
        auto_load_libs=False,
    )


def angr_version():
    try:
        return importlib.metadata.version("angr")
    except Exception:
        return getattr(angr, "__version__", None)


def op_cfg(args):
    proj = open_project(args)
    cfg = proj.analyses.CFGFast(normalize=True)
    funcs = list(cfg.kb.functions.values())
    target_addr = parse_addr(args["function_address"]) if args.get("function_address") is not None else None
    filt = (args.get("filter") or "").strip().lower()
    offset = int(args.get("offset", 0))
    limit = int(args.get("limit", 100))
    include_edges = bool(args.get("include_edges", False))

    filtered = []
    for fn in sorted(funcs, key=lambda f: f.addr):
        if target_addr is not None and fn.addr != target_addr:
            continue
        if filt and filt not in (fn.name or "").lower():
            continue
        filtered.append(fn)

    total = len(filtered)
    sliced = filtered[offset : offset + limit]
    out_funcs = []
    for fn in sliced:
        item = {
            "address": hex(fn.addr),
            "name": fn.name,
            "size": fn.size,
            "block_count": len(list(fn.blocks)),
            "is_plt": bool(getattr(fn, "is_plt", False)),
            "is_syscall": bool(getattr(fn, "is_syscall", False)),
            "returning": fn.returning,
        }
        if include_edges:
            edges = []
            for src, dst in fn.transition_graph.edges():
                if len(edges) >= 500:
                    break
                src_addr = getattr(src, "addr", src)
                dst_addr = getattr(dst, "addr", dst)
                if isinstance(src_addr, int) and isinstance(dst_addr, int):
                    edges.append({"from": hex(src_addr), "to": hex(dst_addr)})
            item["edges"] = edges
        out_funcs.append(item)

    return {
        "angr_version": angr_version(),
        "arch": proj.arch.name,
        "entry": hex(proj.entry),
        "base_address": hex(proj.loader.main_object.min_addr),
        "function_count": len(funcs),
        "total_matched": total,
        "offset": offset,
        "limit": limit,
        "truncated": offset + len(out_funcs) < total,
        "functions": out_funcs,
    }


def apply_ascii_constraint(state, bv):
    for i in range(bv.size() // 8):
        byte = bv.get_byte(i)
        state.solver.add(byte >= 0x20, byte <= 0x7E)


def op_solve_path(args):
    proj = open_project(args)
    start_addr = parse_addr(args["start_address"]) if args.get("start_address") is not None else proj.entry
    find_addrs = [parse_addr(a) for a in args["find_addresses"]]
    avoid_addrs = [parse_addr(a) for a in args.get("avoid_addresses", [])]
    printable = bool(args.get("printable_ascii", False))
    max_steps = int(args.get("max_steps", 500))
    max_active = int(args.get("max_active", 64))

    sym_vars = []
    options = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}

    stdin_bv = None
    stdin_len = args.get("stdin_len")
    argv_bvs = []
    argv_lens = list(args.get("argv_lens") or [])
    if stdin_len is not None or argv_lens:
        argv_list = [proj.filename or "target"]
        state = proj.factory.entry_state(addr=start_addr, add_options=options)
        if stdin_len is not None:
            stdin_bv = state.solver.BVS("stdin", int(stdin_len) * 8)
            if printable:
                apply_ascii_constraint(state, stdin_bv)
            state.posix.stdin.content = [(stdin_bv, int(stdin_len))]
            sym_vars.append(("stdin", stdin_bv))
        if argv_lens:
            for idx, ln in enumerate(argv_lens):
                bv = state.solver.BVS(f"argv_{idx + 1}", int(ln) * 8)
                if printable:
                    apply_ascii_constraint(state, bv)
                argv_bvs.append((f"argv_{idx + 1}", bv))
                argv_list.append(bv)
                sym_vars.append((f"argv_{idx + 1}", bv))
            state = proj.factory.entry_state(args=argv_list, addr=start_addr, add_options=options)
            if stdin_bv is not None:
                if printable:
                    apply_ascii_constraint(state, stdin_bv)
                state.posix.stdin.content = [(stdin_bv, int(stdin_len))]
            for _, bv in argv_bvs:
                if printable:
                    apply_ascii_constraint(state, bv)
    else:
        state = proj.factory.blank_state(addr=start_addr, add_options=options)

    for reg_name, val in (args.get("initial_registers") or {}).items():
        setattr(state.regs, reg_name.strip().lower(), parse_addr(val))

    for reg_name in args.get("symbolic_registers") or []:
        clean = reg_name.strip().lower()
        cur = getattr(state.regs, clean)
        bits = cur.size()
        bv = state.solver.BVS(f"reg_{clean}", bits)
        if printable:
            apply_ascii_constraint(state, bv)
        setattr(state.regs, clean, bv)
        sym_vars.append((f"reg:{clean}", bv))

    for idx, mem in enumerate(args.get("symbolic_memory") or []):
        maddr = parse_addr(mem["address"])
        msize = int(mem["size"])
        label = (mem.get("name") or f"mem_{idx}_{hex(maddr)}").strip()
        bv = state.solver.BVS(label, msize * 8)
        if printable:
            apply_ascii_constraint(state, bv)
        state.memory.store(maddr, bv)
        sym_vars.append((f"mem:{label}@{hex(maddr)}", bv))

    simgr = proj.factory.simulation_manager(state)
    find_set = set(find_addrs)
    avoid_set = set(avoid_addrs)
    steps_taken = 0
    pruned = 0

    while steps_taken < max_steps and simgr.active and not simgr.stashes.get("found"):
        simgr.explore(find=list(find_set), avoid=list(avoid_set), n=1)
        steps_taken += 1
        if len(simgr.active) > max_active:
            pruned += len(simgr.active) - max_active
            simgr.active = simgr.active[:max_active]

    found_states = list(simgr.stashes.get("found") or [])
    solved = {}
    found_addr = None
    if found_states:
        winner = found_states[0]
        found_addr = hex(winner.addr)
        for key, bv in sym_vars:
            raw = winner.solver.eval(bv, cast_to=bytes)
            int_val = winner.solver.eval(bv)
            solved[key] = {
                "hex": raw.hex(),
                "int": hex(int_val),
                "ascii": raw.decode("latin1"),
            }

    return {
        "angr_version": angr_version(),
        "arch": proj.arch.name,
        "start_address": hex(start_addr),
        "found": bool(found_states),
        "found_address": found_addr,
        "steps_taken": steps_taken,
        "active_remaining": len(simgr.active),
        "deadended": len(simgr.stashes.get("deadended") or []),
        "avoided": len(simgr.stashes.get("avoided") or []),
        "errored": len(simgr.errored),
        "pruned_states": pruned,
        "solutions": solved,
    }


def op_disassemble_block(args):
    proj = open_project(args)
    addr = parse_addr(args["address"])
    num_inst = args.get("num_inst")
    blk = proj.factory.block(addr, num_inst=int(num_inst)) if num_inst is not None else proj.factory.block(addr)
    insns = [
        {
            "address": hex(insn.address),
            "size": insn.size,
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "bytes": insn.bytes.hex(),
        }
        for insn in blk.capstone.insns
    ]
    vex_stmts = [str(stmt) for stmt in blk.vex.statements[:256]]
    return {
        "angr_version": angr_version(),
        "arch": proj.arch.name,
        "address": hex(addr),
        "size": blk.size,
        "instruction_count": len(insns),
        "instructions": insns,
        "vex_statement_count": len(blk.vex.statements),
        "vex_statements": vex_stmts,
        "vex_truncated": len(blk.vex.statements) > 256,
        "vex_jumpkind": str(blk.vex.jumpkind),
    }


HANDLERS = {
    "cfg": op_cfg,
    "solve_path": op_solve_path,
    "disassemble_block": op_disassemble_block,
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
        raise ValueError(f"Unknown angr operation '{op}'")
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
