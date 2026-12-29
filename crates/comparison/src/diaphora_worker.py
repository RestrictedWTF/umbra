import hashlib
import json
import os
import sqlite3
import struct
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


DIAPHORA_TABLES = [
    """create table if not exists functions (
        id integer primary key,
        name varchar(255),
        address text unique,
        nodes integer,
        edges integer,
        indegree integer,
        outdegree integer,
        size integer,
        instructions integer,
        mnemonics text,
        names text,
        prototype text,
        cyclomatic_complexity integer,
        primes_value text,
        comment text,
        mangled_function text,
        bytes_hash text,
        pseudocode text,
        pseudocode_lines integer,
        pseudocode_hash1 text,
        pseudocode_primes text,
        function_flags integer,
        assembly text,
        prototype2 text,
        pseudocode_hash2 text,
        pseudocode_hash3 text,
        strongly_connected integer,
        loops integer,
        rva text unique,
        tarjan_topological_sort text,
        strongly_connected_spp text,
        clean_assembly text,
        clean_pseudo text,
        mnemonics_spp text,
        switches text,
        function_hash text,
        bytes_sum integer,
        md_index text,
        constants text,
        constants_count integer,
        segment_rva text,
        assembly_addrs text,
        kgh_hash text,
        source_file text,
        userdata text,
        microcode text,
        clean_microcode text,
        microcode_spp text,
        export_time real)""",
    """create table if not exists program (
        id integer primary key,
        callgraph_primes text,
        callgraph_all_primes text,
        processor text,
        md5sum text)""",
    """create table if not exists program_data (
        id integer primary key,
        name varchar(255),
        type varchar(255),
        value text)""",
    "create table if not exists version (value text)",
    """create table if not exists instructions (
        id integer primary key,
        func_id integer not null,
        address text,
        disasm text,
        mnemonic text,
        comment1 text,
        comment2 text,
        operand_names text,
        name text,
        type text,
        pseudocomment text,
        pseudoitp integer,
        asm_type text)""",
    """create table if not exists basic_blocks (
        id integer primary key,
        num integer,
        address text,
        asm_type text)""",
    """create table if not exists bb_relations (
        id integer primary key,
        parent_id integer not null references basic_blocks(id) ON DELETE CASCADE,
        child_id integer not null references basic_blocks(id) ON DELETE CASCADE)""",
    """create table if not exists bb_instructions (
        id integer primary key,
        basic_block_id integer references basic_blocks(id) on delete cascade,
        instruction_id integer references instructions(id) on delete cascade)""",
    """create table if not exists function_bblocks (
        id integer primary key,
        function_id integer not null references functions(id) on delete cascade,
        basic_block_id integer not null references basic_blocks(id) on delete cascade,
        asm_type text)""",
    """create table if not exists callgraph (
        id integer primary key,
        func_id integer not null references functions(id) on delete cascade,
        address text not null,
        type text not null)""",
    """create table if not exists constants (
        id integer primary key,
        func_id integer not null references functions(id) on delete cascade,
        constant text not null)""",
    """create table if not exists compilation_units (
        id integer primary key,
        name text,
        functions int,
        primes_value text,
        pseudocode_primes text,
        start_ea text unique,
        end_ea text)""",
    """create table if not exists compilation_unit_functions (
        id integer primary key,
        cu_id integer not null references compilation_units(id) on delete cascade,
        func_id integer not null references functions(id) on delete cascade)""",
]

PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def prime_for_mnemonic(mnem):
    h = sum(ord(c) * (i + 1) for i, c in enumerate(mnem)) % len(PRIMES)
    return PRIMES[h]


def handle_export_builtin(req):
    try:
        import capstone
        import lief
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"capstone/lief unavailable: {exc}")
        sys.exit(0)

    binary_path = req["binary_path"]
    output_path = req["output_path"]
    max_functions = int(req["max_functions"])

    raw_bytes = open(binary_path, "rb").read()
    md5_hex = hashlib.md5(raw_bytes).hexdigest()
    binary = lief.parse(binary_path)
    if binary is None:
        raise ValueError(f"LIEF failed to parse '{binary_path}'")
    if isinstance(binary, lief.MachO.FatBinary):
        binary = binary.at(0)

    is_pe = isinstance(binary, lief.PE.Binary)
    base = int(getattr(binary, "imagebase", 0) or 0)
    proc_name = "metapc"
    if is_pe:
        m = str(getattr(binary.header.machine, "name", "")).upper()
        if "AMD64" in m or int(binary.header.machine) == 0x8664:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif "ARM64" in m or int(binary.header.machine) == 0xAA64:
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            proc_name = "ARM"
        else:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif isinstance(binary, lief.ELF.Binary):
        m = str(getattr(binary.header.machine_type, "name", "")).upper()
        if "AARCH64" in m:
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            proc_name = "ARM"
        elif "386" in m:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        else:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    exec_secs = []
    for sec in getattr(binary, "sections", []):
        va = int(getattr(sec, "virtual_address", 0))
        if is_pe:
            va += base
        is_exec = False
        if is_pe:
            is_exec = (int(getattr(sec, "characteristics", 0)) & 0x20000000) != 0
        elif isinstance(binary, lief.ELF.Binary):
            is_exec = (int(getattr(sec, "flags", 0)) & 0x4) != 0
        if is_exec:
            exec_secs.append((va, bytes(sec.content)))

    def find_sec(addr):
        for va, data in exec_secs:
            if va <= addr < va + len(data):
                return va, data
        return None

    named = {}
    bounds = {}
    ep = int(getattr(binary, "entrypoint", 0) or 0)
    if ep and find_sec(ep):
        named[ep] = "entry"
    if is_pe:
        for exp in getattr(binary, "exported_functions", []):
            rva = int(getattr(exp, "address", 0) or 0)
            if rva and find_sec(base + rva):
                named[base + rva] = getattr(exp, "name", "") or f"sub_{base + rva:x}"
        pdata = binary.get_section(".pdata")
        if pdata is not None:
            raw_pd = bytes(pdata.content)
            for off in range(0, len(raw_pd) - 11, 12):
                b_rva, e_rva, _ = struct.unpack_from("<III", raw_pd, off)
                if b_rva and e_rva > b_rva and find_sec(base + b_rva):
                    named.setdefault(base + b_rva, f"sub_{base + b_rva:x}")
                    bounds[base + b_rva] = base + e_rva
    else:
        for sym in getattr(binary, "symbols", []):
            val = int(getattr(sym, "value", 0) or 0)
            sname = getattr(sym, "name", "") or ""
            if val and sname and find_sec(val):
                named.setdefault(val, sname)

    for sec_va, sec_data in exec_secs:
        for insn in md.disasm(sec_data[:min(len(sec_data), 512 * 1024)], sec_va):
            if insn.mnemonic in ("call", "bl", "blx") and len(insn.operands) == 1 and insn.operands[0].type == 2:
                tgt = int(insn.operands[0].imm)
                if find_sec(tgt):
                    named.setdefault(tgt, f"sub_{tgt:x}")
            if len(named) >= max_functions:
                break

    if os.path.exists(output_path):
        os.remove(output_path)
    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    con = sqlite3.connect(output_path)
    try:
        for sql in DIAPHORA_TABLES:
            con.execute(sql)
        con.execute("insert into version (value) values (?)", ("3.4",))
        sorted_addrs = sorted(named.keys())[:max_functions]
        cg_factors = {}
        cg_prime = 1
        exported = 0
        for idx, addr in enumerate(sorted_addrs):
            sec = find_sec(addr)
            if sec is None:
                continue
            sec_va, sec_data = sec
            sec_end = sec_va + len(sec_data)
            nxt = sorted_addrs[idx + 1] if idx + 1 < len(sorted_addrs) else sec_end
            if not (sec_va <= nxt < sec_end):
                nxt = sec_end
            end_addr = min(bounds.get(addr, nxt), nxt, addr + 16384)
            if end_addr <= addr:
                end_addr = min(sec_end, addr + 256)
            fn_bytes = sec_data[addr - sec_va:end_addr - sec_va]
            insns = list(md.disasm(fn_bytes, addr))
            if not insns:
                continue
            clean_insns = []
            for ii, ins in enumerate(insns):
                if ins.mnemonic == "int3" and ii > 0:
                    break
                clean_insns.append(ins)
                if ins.mnemonic in ("ret", "retn", "retf"):
                    break
            if not clean_insns:
                continue

            fn_id = exported + 1
            mnems = [ins.mnemonic for ins in clean_insns]
            asm_lines = [f"{ins.mnemonic} {ins.op_str}".strip() for ins in clean_insns]
            asm_text = "\n".join(asm_lines)
            prime_val = 1
            for m in mnems[:32]:
                p = prime_for_mnemonic(m)
                prime_val *= p
                pk = str(p)
                cg_factors[pk] = cg_factors.get(pk, 0) + 1
            cg_prime = (cg_prime * ((prime_val % 997) + 1)) % 1000000007
            b_hash = hashlib.sha256(fn_bytes[:sum(i.size for i in clean_insns)]).hexdigest()
            f_hash = hashlib.md5("\n".join(mnems).encode("utf-8")).hexdigest()
            rva_hex = hex(addr - base if base and addr >= base else addr)

            con.execute(
                """insert into functions (
                    id, name, address, nodes, edges, indegree, outdegree, size, instructions,
                    mnemonics, names, prototype, cyclomatic_complexity, primes_value, mangled_function,
                    bytes_hash, pseudocode, pseudocode_lines, pseudocode_primes, assembly, rva,
                    clean_assembly, clean_pseudo, mnemonics_spp, switches, function_hash, bytes_sum,
                    md_index, constants, constants_count, segment_rva, assembly_addrs, kgh_hash,
                    strongly_connected, loops, tarjan_topological_sort, strongly_connected_spp
                ) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    fn_id, named[addr], str(addr), 1, 0, 0, 0,
                    sum(i.size for i in clean_insns), len(clean_insns),
                    ",".join(mnems), "[]", f"sub_{addr:x}()", 1, str(prime_val), named[addr],
                    b_hash, "", 0, "1", asm_text, rva_hex,
                    asm_text, "", str(prime_val), "[]", f_hash, sum(fn_bytes[:64]),
                    "1.0", "[]", 0, rva_hex, json.dumps([hex(i.address) for i in clean_insns]), f_hash[:16],
                    0, 0, "0", "1",
                ),
            )
            cur_bb = con.execute(
                "insert into basic_blocks (num, address, asm_type) values (?, ?, ?)",
                (1, str(addr), "regular"),
            )
            bb_id = cur_bb.lastrowid
            con.execute(
                "insert into function_bblocks (function_id, basic_block_id, asm_type) values (?, ?, ?)",
                (fn_id, bb_id, "regular"),
            )
            for ins in clean_insns:
                cur_in = con.execute(
                    "insert into instructions (func_id, address, disasm, mnemonic, asm_type) values (?, ?, ?, ?, ?)",
                    (fn_id, str(ins.address), f"{ins.mnemonic} {ins.op_str}".strip(), ins.mnemonic, "regular"),
                )
                con.execute(
                    "insert into bb_instructions (basic_block_id, instruction_id) values (?, ?)",
                    (bb_id, cur_in.lastrowid),
                )
            exported += 1

        if not cg_factors:
            cg_factors["2"] = 1
        con.execute(
            "insert into program (callgraph_primes, callgraph_all_primes, processor, md5sum) values (?, ?, ?, ?)",
            (str(cg_prime), json.dumps(cg_factors), proc_name, md5_hex),
        )
        con.commit()
    finally:
        con.close()

    respond_ok({
        "backend": "builtin",
        "binary_path": os.path.abspath(binary_path),
        "output_path": os.path.abspath(output_path),
        "md5": md5_hex,
        "processor": proc_name,
        "functions": exported,
        "file_size": os.path.getsize(output_path),
    })


def handle_inspect(req):
    db_path = req["diff_db"]
    match_type = (req.get("match_type") or "all").strip().lower()
    min_ratio = req.get("min_ratio")
    max_ratio = req.get("max_ratio")
    name_filter = (req.get("name_filter") or "").strip().lower()
    offset = int(req["offset"])
    limit = int(req["limit"])

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        cfg = {}
        if "config" in tables:
            row = con.execute("SELECT * FROM config LIMIT 1").fetchone()
            if row is not None:
                cfg = {k: row[k] for k in row.keys()}

        matched_rows = []
        counts = {"best": 0, "partial": 0, "unreliable": 0, "unmatched": 0}
        if "results" in tables:
            for r in con.execute("SELECT * FROM results").fetchall():
                t = str(r["type"] or "").lower()
                if t in counts:
                    counts[t] += 1
                ratio = float(r["ratio"]) if r["ratio"] is not None else 0.0
                n1 = str(r["name"] or "")
                n2 = str(r["name2"] or "")
                if match_type not in ("all", t):
                    continue
                if min_ratio is not None and ratio < float(min_ratio):
                    continue
                if max_ratio is not None and ratio > float(max_ratio):
                    continue
                if name_filter and name_filter not in n1.lower() and name_filter not in n2.lower():
                    continue
                matched_rows.append({
                    "type": t,
                    "address1": r["address"],
                    "name1": n1,
                    "address2": r["address2"],
                    "name2": n2,
                    "ratio": ratio,
                    "nodes1": r["nodes1"],
                    "nodes2": r["nodes2"],
                    "description": r["description"],
                })

        unmatched_rows = []
        if "unmatched" in tables:
            for r in con.execute("SELECT * FROM unmatched").fetchall():
                counts["unmatched"] += 1
                if match_type in ("all", "unmatched"):
                    uname = str(r["name"] or "")
                    if not name_filter or name_filter in uname.lower():
                        unmatched_rows.append({
                            "type": "unmatched",
                            "side": r["type"],
                            "address": r["address"],
                            "name": uname,
                        })

        combined = unmatched_rows if match_type == "unmatched" else matched_rows
        page = combined[offset:offset + limit]
        respond_ok({
            "diff_db": os.path.abspath(db_path),
            "config": cfg,
            "counts": counts,
            "filtered_total": len(combined),
            "matches": page,
            "unmatched_sample": unmatched_rows[:limit] if match_type == "all" else [],
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(combined),
            "next_offset": offset + limit if offset + limit < len(combined) else None,
        })
    finally:
        con.close()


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
        else:
            respond_err("INVALID_ARGUMENT", f"unknown diaphora operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
