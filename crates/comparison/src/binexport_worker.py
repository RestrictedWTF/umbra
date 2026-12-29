import hashlib
import json
import os
import struct
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


def import_export_deps():
    try:
        from binexport import binexport2_pb2
        import capstone
        import lief
        return binexport2_pb2, capstone, lief
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"python-binexport/capstone/lief unavailable: {exc}")
        sys.exit(0)


def import_pb2():
    try:
        from binexport import binexport2_pb2
        return binexport2_pb2
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"python-binexport unavailable: {exc}")
        sys.exit(0)


def normalize_arch(binary, lief):
    if isinstance(binary, lief.PE.Binary):
        machine = int(binary.header.machine)
        name = str(getattr(binary.header.machine, "name", "")).upper()
        if "AMD64" in name or machine == 0x8664:
            return "x86-64", "x64"
        if "I386" in name or machine == 0x014C:
            return "x86-32", "x86"
        if "ARM64" in name or machine == 0xAA64:
            return "ARM-64", "arm64"
        if "ARM" in name:
            return "ARM-32", "arm"
    elif isinstance(binary, lief.ELF.Binary):
        arch = str(getattr(binary.header.machine_type, "name", "")).upper()
        if "X86_64" in arch:
            return "x86-64", "x64"
        if "386" in arch:
            return "x86-32", "x86"
        if "AARCH64" in arch:
            return "ARM-64", "arm64"
        if "ARM" in arch:
            return "ARM-32", "arm"
    elif isinstance(binary, lief.MachO.Binary):
        cpu = str(getattr(binary.header.cpu_type, "name", "")).upper()
        if "X86_64" in cpu:
            return "x86-64", "x64"
        if "X86" in cpu:
            return "x86-32", "x86"
        if "ARM64" in cpu:
            return "ARM-64", "arm64"
        if "ARM" in cpu:
            return "ARM-32", "arm"
    raise ValueError("unsupported binary architecture for built-in BinExport exporter")


def make_disassembler(capstone, mode_tag):
    if mode_tag == "x64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif mode_tag == "x86":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif mode_tag == "arm64":
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    elif mode_tag == "arm":
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    else:
        raise ValueError(f"unsupported architecture {mode_tag}")
    md.detail = True
    return md


def collect_exec_sections(binary, lief):
    base = int(getattr(binary, "imagebase", 0) or 0)
    is_pe = isinstance(binary, lief.PE.Binary)
    out = []
    for sec in getattr(binary, "sections", []):
        va = int(getattr(sec, "virtual_address", 0))
        if is_pe:
            va = base + va
        content = bytes(getattr(sec, "content", b""))
        vsize = int(getattr(sec, "virtual_size", getattr(sec, "size", len(content))) or len(content))
        size = max(vsize, len(content))
        is_exec = False
        if is_pe:
            is_exec = (int(getattr(sec, "characteristics", 0)) & 0x20000000) != 0
        elif isinstance(binary, lief.ELF.Binary):
            is_exec = (int(getattr(sec, "flags", 0)) & 0x4) != 0
        elif isinstance(binary, lief.MachO.Binary):
            seg = getattr(sec, "segment", None)
            prot = int(getattr(seg, "init_protection", 0) or 0) if seg is not None else 0
            is_exec = (prot & 0x4) != 0 or sec.name == "__text"
        out.append({
            "name": str(getattr(sec, "name", "")),
            "va": va,
            "size": size,
            "exec": is_exec,
            "data": content,
        })
    return base, out


def discover_functions(binary, lief, base, exec_sections, md, mode_tag, max_functions):
    named = {}
    bounds = {}

    def in_exec(addr):
        for s in exec_sections:
            if s["exec"] and s["va"] <= addr < s["va"] + len(s["data"]):
                return s
        return None

    ep = int(getattr(binary, "entrypoint", 0) or 0)
    if ep and in_exec(ep):
        named.setdefault(ep, "entry")

    if isinstance(binary, lief.PE.Binary):
        for exp in getattr(binary, "exported_functions", []):
            rva = int(getattr(exp, "address", 0) or 0)
            if rva:
                va = base + rva
                if in_exec(va):
                    name = getattr(exp, "name", "") or f"sub_{va:x}"
                    named[va] = name
        pdata = binary.get_section(".pdata")
        if pdata is not None and mode_tag == "x64":
            raw = bytes(pdata.content)
            for off in range(0, len(raw) - 11, 12):
                b_rva, e_rva, _ = struct.unpack_from("<III", raw, off)
                if b_rva and e_rva > b_rva:
                    va = base + b_rva
                    if in_exec(va):
                        named.setdefault(va, f"sub_{va:x}")
                        bounds[va] = base + e_rva
    else:
        for sym in getattr(binary, "symbols", []):
            val = int(getattr(sym, "value", 0) or 0)
            name = getattr(sym, "name", "") or ""
            if val and name and in_exec(val):
                named.setdefault(val, name)

    for sec in exec_sections:
        if not sec["exec"]:
            continue
        code = sec["data"]
        sec_va = sec["va"]
        for insn in md.disasm(code[:min(len(code), 512 * 1024)], sec_va):
            if insn.mnemonic in ("call", "bl", "blx") and len(insn.operands) == 1:
                op0 = insn.operands[0]
                if op0.type == 2:
                    target = int(op0.imm)
                    if in_exec(target):
                        named.setdefault(target, f"sub_{target:x}")
            if len(named) >= max_functions:
                break
        if len(named) >= max_functions:
            break

    sorted_addrs = sorted(named.keys())[:max_functions]
    result = []
    for i, addr in enumerate(sorted_addrs):
        sec = in_exec(addr)
        if sec is None:
            continue
        sec_end = sec["va"] + len(sec["data"])
        next_same_sec = sec_end
        if i + 1 < len(sorted_addrs):
            nxt = sorted_addrs[i + 1]
            if sec["va"] <= nxt < sec_end:
                next_same_sec = nxt
        end_addr = min(bounds.get(addr, next_same_sec), next_same_sec, addr + 16384)
        if end_addr <= addr:
            end_addr = min(sec_end, addr + 256)
        start_off = addr - sec["va"]
        raw = sec["data"][start_off:start_off + (end_addr - addr)]
        result.append((addr, named[addr], raw))
    return result


def handle_export_builtin(req):
    binexport2_pb2, capstone, lief = import_export_deps()
    binary_path = req["binary_path"]
    output_path = req["output_path"]
    max_functions = int(req["max_functions"])

    raw_file = open(binary_path, "rb").read()
    sha256_hex = hashlib.sha256(raw_file).hexdigest()

    binary = lief.parse(binary_path)
    if binary is None:
        raise ValueError(f"LIEF failed to parse '{binary_path}'")
    if isinstance(binary, lief.MachO.FatBinary):
        binary = binary.at(0)

    arch_name, mode_tag = normalize_arch(binary, lief)
    md = make_disassembler(capstone, mode_tag)
    base, sections = collect_exec_sections(binary, lief)
    functions = discover_functions(binary, lief, base, sections, md, mode_tag, max_functions)

    be = binexport2_pb2.BinExport2()
    be.meta_information.executable_name = os.path.basename(binary_path)
    be.meta_information.executable_id = sha256_hex
    be.meta_information.architecture_name = arch_name
    be.meta_information.timestamp = int(os.path.getmtime(binary_path))

    for sec in sections:
        s = be.section.add()
        s.address = sec["va"]
        s.size = sec["size"]
        s.flag_r = True
        s.flag_w = not sec["exec"]
        s.flag_x = sec["exec"]

    mnemonic_map = {}
    expr_map = {}
    op_map = {}

    def get_mnemonic_idx(m):
        if m not in mnemonic_map:
            mnemonic_map[m] = len(be.mnemonic)
            be.mnemonic.add().name = m
        return mnemonic_map[m]

    def get_reg_operand_idx(reg_name):
        key = ("reg", reg_name)
        if key not in expr_map:
            ex = be.expression.add()
            ex.type = binexport2_pb2.BinExport2.Expression.REGISTER
            ex.symbol = reg_name
            expr_map[key] = len(be.expression) - 1
            op = be.operand.add()
            op.expression_index.append(expr_map[key])
            op_map[key] = len(be.operand) - 1
        return op_map[key]

    def get_imm_operand_idx(imm_val):
        uval = imm_val & 0xFFFFFFFFFFFFFFFF
        key = ("imm", uval)
        if key not in expr_map:
            ex = be.expression.add()
            ex.type = binexport2_pb2.BinExport2.Expression.IMMEDIATE_INT
            ex.immediate = uval
            expr_map[key] = len(be.expression) - 1
            op = be.operand.add()
            op.expression_index.append(expr_map[key])
            op_map[key] = len(be.operand) - 1
        return op_map[key]

    def split_tokens(op_str):
        return [t.strip() for t in op_str.split(",") if t.strip()]

    term_mnemonics = {"ret", "retn", "retf", "jmp", "ud2", "int3"}
    cond_mnemonics = {
        "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
        "jg", "jge", "jl", "jle", "jo", "jno", "js", "jns", "jcxz", "jecxz", "jrcxz",
        "b", "cbz", "cbnz", "tbz", "tbnz",
    }

    total_blocks = 0
    total_instructions = 0
    call_edges = []
    fn_addr_set = {f[0] for f in functions}

    for fn_addr, fn_name, raw in functions:
        insns = list(md.disasm(raw, fn_addr))
        if not insns:
            continue
        leaders = {insns[0].address}
        fn_end = insns[-1].address + insns[-1].size
        for idx, insn in enumerate(insns):
            if insn.mnemonic == "int3" and idx > 0:
                break
            nxt_addr = insns[idx + 1].address if idx + 1 < len(insns) else None
            if insn.mnemonic in term_mnemonics or insn.mnemonic in cond_mnemonics or insn.mnemonic.startswith("j") or insn.mnemonic.startswith("b."):
                if nxt_addr is not None:
                    leaders.add(nxt_addr)
                if len(insn.operands) >= 1 and insn.operands[0].type == 2:
                    tgt = int(insn.operands[0].imm)
                    if fn_addr <= tgt < fn_end:
                        leaders.add(tgt)
            if insn.mnemonic in ("call", "bl", "blx") and len(insn.operands) == 1 and insn.operands[0].type == 2:
                tgt = int(insn.operands[0].imm)
                if tgt in fn_addr_set:
                    call_edges.append((fn_addr, tgt))

        sorted_leaders = sorted(leaders)
        blocks_insns = []
        cur = []
        leader_set = set(sorted_leaders)
        for insn in insns:
            if insn.mnemonic == "int3" and len(cur) > 0:
                break
            if insn.address in leader_set and cur:
                blocks_insns.append(cur)
                cur = []
            cur.append(insn)
            if insn.mnemonic in term_mnemonics or insn.mnemonic in cond_mnemonics or insn.mnemonic.startswith("j") or insn.mnemonic.startswith("b."):
                blocks_insns.append(cur)
                cur = []
                if insn.mnemonic in term_mnemonics:
                    nxt = None
                    break
        if cur:
            blocks_insns.append(cur)

        if not blocks_insns:
            continue

        fg = be.flow_graph.add()
        bb_indices_by_start = {}
        block_meta = []
        for b_insns in blocks_insns:
            begin_i = len(be.instruction)
            for insn in b_insns:
                pb_ins = be.instruction.add()
                pb_ins.address = insn.address
                pb_ins.raw_bytes = bytes(insn.bytes)
                pb_ins.mnemonic_index = get_mnemonic_idx(insn.mnemonic)
                for tok in split_tokens(insn.op_str):
                    if tok.startswith("0x") or tok.isdigit() or tok.startswith("-"):
                        try:
                            pb_ins.operand_index.append(get_imm_operand_idx(int(tok, 0)))
                        except Exception:
                            pb_ins.operand_index.append(get_reg_operand_idx(tok))
                    else:
                        pb_ins.operand_index.append(get_reg_operand_idx(tok))
                total_instructions += 1
            end_i = len(be.instruction)
            bb = be.basic_block.add()
            rng = bb.instruction_index.add()
            rng.begin_index = begin_i
            rng.end_index = end_i
            bb_idx = len(be.basic_block) - 1
            fg.basic_block_index.append(bb_idx)
            bb_indices_by_start[b_insns[0].address] = bb_idx
            block_meta.append((bb_idx, b_insns[-1], b_insns[0].address))
            total_blocks += 1

        fg.entry_basic_block_index = bb_indices_by_start[blocks_insns[0][0].address]
        for bi, (bb_idx, last_insn, _) in enumerate(block_meta):
            m = last_insn.mnemonic
            is_cond = m in cond_mnemonics or (m.startswith("j") and m != "jmp") or m.startswith("b.")
            if m == "jmp":
                if len(last_insn.operands) >= 1 and last_insn.operands[0].type == 2:
                    tgt = int(last_insn.operands[0].imm)
                    if tgt in bb_indices_by_start:
                        e = fg.edge.add()
                        e.source_basic_block_index = bb_idx
                        e.target_basic_block_index = bb_indices_by_start[tgt]
                        e.type = binexport2_pb2.BinExport2.FlowGraph.Edge.UNCONDITIONAL
            elif is_cond:
                if len(last_insn.operands) >= 1 and last_insn.operands[0].type == 2:
                    tgt = int(last_insn.operands[0].imm)
                    if tgt in bb_indices_by_start:
                        e = fg.edge.add()
                        e.source_basic_block_index = bb_idx
                        e.target_basic_block_index = bb_indices_by_start[tgt]
                        e.type = binexport2_pb2.BinExport2.FlowGraph.Edge.CONDITION_TRUE
                if bi + 1 < len(block_meta):
                    e = fg.edge.add()
                    e.source_basic_block_index = bb_idx
                    e.target_basic_block_index = block_meta[bi + 1][0]
                    e.type = binexport2_pb2.BinExport2.FlowGraph.Edge.CONDITION_FALSE
            elif m not in term_mnemonics and bi + 1 < len(block_meta):
                e = fg.edge.add()
                e.source_basic_block_index = bb_idx
                e.target_basic_block_index = block_meta[bi + 1][0]
                e.type = binexport2_pb2.BinExport2.FlowGraph.Edge.UNCONDITIONAL

        v = be.call_graph.vertex.add()
        v.address = fn_addr
        v.type = binexport2_pb2.BinExport2.CallGraph.Vertex.NORMAL
        v.mangled_name = fn_name

    vertex_by_addr = {v.address: idx for idx, v in enumerate(be.call_graph.vertex)}
    seen_edges = set()
    for src, dst in call_edges:
        if src in vertex_by_addr and dst in vertex_by_addr and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edge = be.call_graph.edge.add()
            edge.source_vertex_index = vertex_by_addr[src]
            edge.target_vertex_index = vertex_by_addr[dst]

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_path, "wb") as handle:
        handle.write(be.SerializeToString())

    respond_ok({
        "backend": "builtin",
        "binary_path": os.path.abspath(binary_path),
        "output_path": os.path.abspath(output_path),
        "architecture": arch_name,
        "sha256": sha256_hex,
        "sections": len(be.section),
        "functions": len(be.flow_graph),
        "basic_blocks": total_blocks,
        "instructions": total_instructions,
        "call_edges": len(be.call_graph.edge),
        "file_size": os.path.getsize(output_path),
    })


def format_operand(be, op_idx):
    if op_idx < 0 or op_idx >= len(be.operand):
        return ""
    op = be.operand[op_idx]
    parts = []
    for ei in op.expression_index:
        if 0 <= ei < len(be.expression):
            ex = be.expression[ei]
            if ex.symbol:
                parts.append(ex.symbol)
            elif ex.HasField("immediate"):
                parts.append(hex(int(ex.immediate)))
    return " ".join(parts)


def handle_inspect(req):
    binexport2_pb2 = import_pb2()
    path = req["binexport_path"]
    be = binexport2_pb2.BinExport2()
    with open(path, "rb") as handle:
        be.ParseFromString(handle.read())

    fg_by_entry = {}
    for fg in be.flow_graph:
        if fg.entry_basic_block_index < len(be.basic_block):
            bb = be.basic_block[fg.entry_basic_block_index]
            if bb.instruction_index:
                first_ins = be.instruction[bb.instruction_index[0].begin_index]
                fg_by_entry[int(first_ins.address)] = fg

    rows = []
    flt = (req.get("filter") or "").strip().lower()
    for v in be.call_graph.vertex:
        addr = int(v.address)
        name = v.mangled_name or v.demangled_name or f"sub_{addr:x}"
        if flt and flt not in name.lower() and flt not in f"0x{addr:x}":
            continue
        fg = fg_by_entry.get(addr)
        bb_cnt = len(fg.basic_block_index) if fg is not None else 0
        edge_cnt = len(fg.edge) if fg is not None else 0
        rows.append({
            "address": hex(addr),
            "name": name,
            "demangled_name": v.demangled_name or None,
            "type": str(v.type),
            "basic_blocks": bb_cnt,
            "edges": edge_cnt,
        })

    offset = int(req["offset"])
    limit = int(req["limit"])
    page = rows[offset:offset + limit]
    sections = [
        {
            "address": hex(int(s.address)),
            "size": int(s.size),
            "read": bool(s.flag_r),
            "write": bool(s.flag_w),
            "execute": bool(s.flag_x),
        }
        for s in be.section[:128]
    ]
    respond_ok({
        "binexport_path": os.path.abspath(path),
        "executable_name": be.meta_information.executable_name,
        "executable_id": be.meta_information.executable_id,
        "architecture": be.meta_information.architecture_name,
        "total_sections": len(be.section),
        "sections": sections,
        "total_vertices": len(be.call_graph.vertex),
        "total_flow_graphs": len(be.flow_graph),
        "total_basic_blocks": len(be.basic_block),
        "total_instructions": len(be.instruction),
        "total_call_edges": len(be.call_graph.edge),
        "matched_functions": len(rows),
        "functions": page,
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < len(rows),
        "next_offset": offset + limit if offset + limit < len(rows) else None,
    })


def handle_function_cfg(req):
    binexport2_pb2 = import_pb2()
    path = req["binexport_path"]
    target_addr = req.get("address")
    target_name = (req.get("name") or "").strip().lower() or None
    max_blocks = int(req["max_blocks"])
    max_instructions = int(req["max_instructions"])

    be = binexport2_pb2.BinExport2()
    with open(path, "rb") as handle:
        be.ParseFromString(handle.read())

    matched_vertex = None
    for v in be.call_graph.vertex:
        if target_addr is not None and int(v.address) == int(target_addr):
            matched_vertex = v
            break
        if target_name is not None:
            cand = (v.mangled_name or "").lower()
            dcand = (v.demangled_name or "").lower()
            if cand == target_name or dcand == target_name or target_name in cand:
                matched_vertex = v
                break

    if matched_vertex is None:
        raise LookupError("requested function not found in BinExport2 call graph")

    fn_addr = int(matched_vertex.address)
    fn_fg = None
    for fg in be.flow_graph:
        bb = be.basic_block[fg.entry_basic_block_index]
        if bb.instruction_index:
            ins0 = be.instruction[bb.instruction_index[0].begin_index]
            if int(ins0.address) == fn_addr:
                fn_fg = fg
                break

    if fn_fg is None:
        raise LookupError(f"flow graph not found for function at 0x{fn_addr:x}")

    blocks = []
    bb_addr_by_idx = {}
    ins_total = 0
    for bb_idx in fn_fg.basic_block_index[:max_blocks]:
        bb = be.basic_block[bb_idx]
        bb_ins = []
        for rng in bb.instruction_index:
            for ii in range(rng.begin_index, rng.end_index):
                if ins_total >= max_instructions:
                    break
                ins = be.instruction[ii]
                mnem = be.mnemonic[ins.mnemonic_index].name if ins.mnemonic_index < len(be.mnemonic) else ""
                ops = [format_operand(be, oi) for oi in ins.operand_index]
                bb_ins.append({
                    "address": hex(int(ins.address)),
                    "mnemonic": mnem,
                    "operands": [o for o in ops if o],
                    "bytes": bytes(ins.raw_bytes).hex(),
                })
                ins_total += 1
        start_addr = bb_ins[0]["address"] if bb_ins else None
        bb_addr_by_idx[bb_idx] = start_addr
        blocks.append({
            "index": int(bb_idx),
            "start_address": start_addr,
            "instruction_count": len(bb_ins),
            "instructions": bb_ins,
        })

    edge_type_names = {
        1: "condition_true",
        2: "condition_false",
        3: "unconditional",
        4: "switch",
    }
    edges = [
        {
            "source_block": int(e.source_basic_block_index),
            "target_block": int(e.target_basic_block_index),
            "source_address": bb_addr_by_idx.get(e.source_basic_block_index),
            "target_address": bb_addr_by_idx.get(e.target_basic_block_index),
            "type": edge_type_names.get(int(e.type), str(e.type)),
        }
        for e in fn_fg.edge[:max_blocks * 4]
    ]

    respond_ok({
        "address": hex(fn_addr),
        "name": matched_vertex.mangled_name or f"sub_{fn_addr:x}",
        "demangled_name": matched_vertex.demangled_name or None,
        "entry_basic_block_index": int(fn_fg.entry_basic_block_index),
        "total_basic_blocks": len(fn_fg.basic_block_index),
        "basic_blocks": blocks,
        "edges": edges,
        "truncated_blocks": len(fn_fg.basic_block_index) > max_blocks,
        "truncated_instructions": ins_total >= max_instructions,
    })


def main():
    raw = sys.stdin.readline()
    if not raw:
        respond_err("BACKEND_ERROR", "empty request")
        return
    try:
        req = json.loads(raw)
        op = req.get("op")
        if op == "export_builtin":
            handle_export_builtin(req)
        elif op == "inspect":
            handle_inspect(req)
        elif op == "function_cfg":
            handle_function_cfg(req)
        else:
            respond_err("INVALID_ARGUMENT", f"unknown binexport operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
