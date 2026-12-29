import hashlib
import json
import os
import sys
import traceback
import warnings

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)


def send(obj):
    proto_out.write(json.dumps(obj) + "\n")
    proto_out.flush()


def fail_fatal(kind, message):
    send({"ok": False, "error_kind": kind, "error_message": str(message)})
    proto_out.flush()
    os._exit(1)


def error_reply(kind, message):
    return {"ok": False, "error_kind": kind, "error_message": str(message)}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_address(raw):
    if isinstance(raw, int):
        return int(raw)
    if isinstance(raw, str):
        return int(raw.strip(), 0)
    raise ValueError(f"Invalid address value: {raw!r}")


def gh_addr(prog, addr_int):
    space = prog.getAddressFactory().getDefaultAddressSpace()
    return space.getAddress(int(addr_int))


def fmt_addr(addr):
    if addr is None:
        return None
    try:
        return hex(int(addr.getOffset()))
    except Exception:
        return str(addr)


def func_summary(fn):
    entry = fn.getEntryPoint()
    body = fn.getBody()
    return {
        "name": str(fn.getName()),
        "entry": fmt_addr(entry),
        "min_address": fmt_addr(body.getMinAddress()) if body is not None else fmt_addr(entry),
        "max_address": fmt_addr(body.getMaxAddress()) if body is not None else fmt_addr(entry),
        "size": int(body.getNumAddresses()) if body is not None else 0,
        "calling_convention": str(fn.getCallingConventionName()),
        "parameter_count": int(fn.getParameterCount()),
        "is_thunk": bool(fn.isThunk()),
        "is_external": bool(fn.isExternal()),
    }


def resolve_function(prog, addr):
    fm = prog.getFunctionManager()
    fn = fm.getFunctionAt(addr)
    if fn is not None:
        return fn
    return fm.getFunctionContaining(addr)


def build_program_info(prog, input_path, input_sha256, project_location, project_name):
    mem = prog.getMemory()
    blocks = []
    for blk in list(mem.getBlocks())[:128]:
        blocks.append(
            {
                "name": str(blk.getName()),
                "start": fmt_addr(blk.getStart()),
                "end": fmt_addr(blk.getEnd()),
                "size": int(blk.getSize()),
                "read": bool(blk.isRead()),
                "write": bool(blk.isWrite()),
                "execute": bool(blk.isExecute()),
                "initialized": bool(blk.isInitialized()),
            }
        )
    fm = prog.getFunctionManager()
    return {
        "name": str(prog.getName()),
        "input_path": input_path,
        "input_sha256": input_sha256,
        "project_location": project_location,
        "project_name": project_name,
        "language_id": str(prog.getLanguageID()),
        "compiler_spec": str(prog.getCompilerSpec().getCompilerSpecID()),
        "executable_format": str(prog.getExecutableFormat()),
        "image_base": fmt_addr(prog.getImageBase()),
        "min_address": fmt_addr(prog.getMinAddress()),
        "max_address": fmt_addr(prog.getMaxAddress()),
        "function_count": int(fm.getFunctionCount()),
        "block_count": len(list(mem.getBlocks())),
        "blocks": blocks,
    }


def handle_request(jpype, prog, load_res, ifc, input_path, input_sha256, project_location, project_name, req):
    from ghidra.program.model.listing import CodeUnit
    from ghidra.program.model.symbol import SourceType
    from ghidra.util.task import ConsoleTaskMonitor

    op = req.get("op")
    if op == "program_info":
        res = build_program_info(prog, input_path, input_sha256, project_location, project_name)
        res["ok"] = True
        return res

    if op == "functions":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        fm = prog.getFunctionManager()
        matched = []
        for fn in fm.getFunctions(True):
            item = func_summary(fn)
            if flt and flt not in item["name"].lower() and flt not in (item["entry"] or "").lower():
                continue
            matched.append(item)
        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "ok": True,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "functions": page,
        }

    if op == "function_at":
        addr_int = parse_address(req["address"])
        addr = gh_addr(prog, addr_int)
        fn = resolve_function(prog, addr)
        if fn is None:
            return error_reply("target", f"No function found at or containing {hex(addr_int)}")
        info = func_summary(fn)
        info["ok"] = True
        info["requested_address"] = hex(addr_int)
        info["comment"] = prog.getListing().getComment(CodeUnit.EOL_COMMENT, fn.getEntryPoint())
        return info

    if op == "decompile":
        addr_int = parse_address(req["address"])
        timeout_secs = max(1, min(120, int(req.get("decompile_timeout_secs", 30))))
        addr = gh_addr(prog, addr_int)
        fn = resolve_function(prog, addr)
        if fn is None:
            return error_reply("target", f"No function found at or containing {hex(addr_int)}")
        decomp_res = ifc.decompileFunction(fn, timeout_secs, ConsoleTaskMonitor())
        if decomp_res is None or not decomp_res.decompileCompleted():
            err_msg = (
                str(decomp_res.getErrorMessage())
                if decomp_res is not None
                else "Decompiler returned null result"
            )
            return error_reply("target", f"Decompilation failed for {fn.getName()}: {err_msg}")
        decomp_fn = decomp_res.getDecompiledFunction()
        c_code = str(decomp_fn.getC()) if decomp_fn is not None else ""
        sig = str(decomp_fn.getSignature()) if decomp_fn is not None else ""
        return {
            "ok": True,
            "function": func_summary(fn),
            "signature": sig,
            "code": c_code,
        }

    if op == "disassemble":
        addr_int = parse_address(req["address"])
        max_insns = int(req.get("max_instructions", 64))
        addr = gh_addr(prog, addr_int)
        listing = prog.getListing()
        instructions = []
        for insn in listing.getInstructions(addr, True):
            if len(instructions) >= max_insns:
                break
            raw_bytes = bytes((int(b) & 0xFF) for b in insn.getBytes())
            instructions.append(
                {
                    "address": fmt_addr(insn.getAddress()),
                    "size": len(raw_bytes),
                    "bytes": raw_bytes.hex(),
                    "mnemonic": str(insn.getMnemonicString()),
                    "text": str(insn),
                }
            )
        return {
            "ok": True,
            "start_address": hex(addr_int),
            "count": len(instructions),
            "instructions": instructions,
        }

    if op == "strings":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        listing = prog.getListing()
        matched = []
        for data in listing.getDefinedData(True):
            if not data.hasStringValue():
                continue
            raw_val = data.getValue()
            val = str(raw_val) if raw_val is not None else str(data.getDefaultValueRepresentation())
            if flt and flt not in val.lower():
                continue
            matched.append(
                {
                    "address": fmt_addr(data.getMinAddress()),
                    "value": val,
                    "length": int(data.getLength()),
                    "data_type": str(data.getDataType().getName()),
                }
            )
        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "ok": True,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "strings": page,
        }

    if op == "imports":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        symtab = prog.getSymbolTable()
        matched = []
        for sym in symtab.getExternalSymbols():
            name = str(sym.getName())
            lib = str(sym.getParentNamespace().getName())
            if flt and flt not in name.lower() and flt not in lib.lower():
                continue
            matched.append(
                {
                    "name": name,
                    "library": lib,
                    "address": str(sym.getAddress()),
                    "symbol_type": str(sym.getSymbolType()),
                }
            )
        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "ok": True,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "imports": page,
        }

    if op == "exports":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        symtab = prog.getSymbolTable()
        matched = []
        for addr in symtab.getExternalEntryPointIterator():
            sym = symtab.getPrimarySymbol(addr)
            name = str(sym.getName()) if sym is not None else fmt_addr(addr)
            if flt and flt not in name.lower():
                continue
            matched.append(
                {
                    "name": name,
                    "address": fmt_addr(addr),
                    "symbol_type": str(sym.getSymbolType()) if sym is not None else None,
                }
            )
        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "ok": True,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "exports": page,
        }

    if op == "xrefs_to":
        addr_int = parse_address(req["address"])
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        addr = gh_addr(prog, addr_int)
        refman = prog.getReferenceManager()
        fm = prog.getFunctionManager()
        refs = []
        for ref in refman.getReferencesTo(addr):
            from_addr = ref.getFromAddress()
            src_fn = fm.getFunctionContaining(from_addr)
            refs.append(
                {
                    "from": fmt_addr(from_addr),
                    "function_name": str(src_fn.getName()) if src_fn is not None else None,
                    "ref_type": str(ref.getReferenceType()),
                }
            )
        total = len(refs)
        page = refs[offset : offset + limit]
        return {
            "ok": True,
            "address": hex(addr_int),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "refs": page,
        }

    if op == "xrefs_from":
        addr_int = parse_address(req["address"])
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        addr = gh_addr(prog, addr_int)
        refman = prog.getReferenceManager()
        fm = prog.getFunctionManager()
        refs = []
        for ref in refman.getReferencesFrom(addr):
            to_addr = ref.getToAddress()
            dst_fn = fm.getFunctionContaining(to_addr) if not to_addr.isExternalAddress() else None
            refs.append(
                {
                    "to": fmt_addr(to_addr) if not to_addr.isExternalAddress() else str(to_addr),
                    "function_name": str(dst_fn.getName()) if dst_fn is not None else None,
                    "ref_type": str(ref.getReferenceType()),
                    "is_external": bool(to_addr.isExternalAddress()),
                }
            )
        total = len(refs)
        page = refs[offset : offset + limit]
        return {
            "ok": True,
            "address": hex(addr_int),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "refs": page,
        }

    if op == "read_bytes":
        addr_int = parse_address(req["address"])
        size = int(req["size"])
        addr = gh_addr(prog, addr_int)
        mem = prog.getMemory()
        buf = jpype.JByte[size]
        read_len = int(mem.getBytes(addr, buf))
        raw = bytes((int(b) & 0xFF) for b in buf[:read_len])
        return {
            "ok": True,
            "address": hex(addr_int),
            "size": len(raw),
            "hex": raw.hex(),
            "data": list(raw),
        }

    if op == "rename":
        addr_int = parse_address(req["address"])
        new_name = str(req["name"]).strip()
        if not new_name:
            return error_reply("invalid_argument", "name must not be empty")
        addr = gh_addr(prog, addr_int)
        tx = prog.startTransaction("Umbra rename")
        ok = False
        try:
            fm = prog.getFunctionManager()
            fn = fm.getFunctionAt(addr)
            if fn is not None:
                old_name = str(fn.getName())
                fn.setName(new_name, SourceType.USER_DEFINED)
                ok = True
                return {"ok": True, "address": hex(addr_int), "old_name": old_name, "name": new_name}
            symtab = prog.getSymbolTable()
            sym = symtab.getPrimarySymbol(addr)
            if sym is not None:
                old_name = str(sym.getName())
                sym.setName(new_name, SourceType.USER_DEFINED)
                ok = True
                return {"ok": True, "address": hex(addr_int), "old_name": old_name, "name": new_name}
            symtab.createLabel(addr, new_name, SourceType.USER_DEFINED)
            ok = True
            return {"ok": True, "address": hex(addr_int), "old_name": None, "name": new_name}
        finally:
            prog.endTransaction(tx, ok)

    if op == "set_comment":
        addr_int = parse_address(req["address"])
        comment = str(req["comment"])
        addr = gh_addr(prog, addr_int)
        listing = prog.getListing()
        tx = prog.startTransaction("Umbra set_comment")
        ok = False
        try:
            listing.setComment(addr, CodeUnit.EOL_COMMENT, comment)
            ok = True
        finally:
            prog.endTransaction(tx, ok)
        return {"ok": True, "address": hex(addr_int), "comment": comment}

    if op == "save_program":
        load_res.save(ConsoleTaskMonitor())
        return {
            "ok": True,
            "program_name": str(prog.getName()),
            "project_location": project_location,
            "project_name": project_name,
            "status": "saved",
        }

    return error_reply("invalid_argument", f"Unknown Ghidra operation: {op}")


def main():
    warnings.filterwarnings("ignore")
    init = globals().get("UMBRA_INIT")
    if not isinstance(init, dict):
        fail_fatal("target", "Missing UMBRA_INIT payload")

    install_dir = init.get("ghidra_install_dir")
    if install_dir:
        os.environ["GHIDRA_INSTALL_DIR"] = install_dir

    try:
        import jpype
        import pyghidra
    except Exception as exc:
        fail_fatal(
            "not_supported",
            f"pyghidra Python package is not installed in this interpreter: {exc}",
        )

    input_path = init["path"]
    project_location = init["project_location"]
    project_name = init["project_name"]
    analyze = bool(init.get("analyze", True))
    session_id = init["session_id"]

    try:
        pyghidra.start()
        from ghidra.app.decompiler import DecompInterface

        input_sha256 = sha256_file(input_path) if os.path.isfile(input_path) else None
        create_project = not os.path.isfile(os.path.join(project_location, f"{project_name}.gpr"))
        with pyghidra.open_project(project_location, project_name, create=create_project) as proj:
            with pyghidra.program_loader().project(proj).source(input_path).load() as load_res:
                prog = load_res.getPrimaryDomainObject()
                if analyze:
                    pyghidra.analyze(prog)
                ifc = DecompInterface()
                ifc.openProgram(prog)
                try:
                    ready = {
                        "ok": True,
                        "session_id": session_id,
                        "ghidra_install_dir": install_dir,
                        "program_info": build_program_info(
                            prog, input_path, input_sha256, project_location, project_name
                        ),
                    }
                    send(ready)
                    while True:
                        line = sys.stdin.readline()
                        if not line:
                            break
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            req = json.loads(line)
                        except Exception as exc:
                            send(
                                error_reply(
                                    "invalid_argument", f"Malformed worker JSON request: {exc}"
                                )
                            )
                            continue
                        if req.get("op") == "__shutdown__":
                            send({"ok": True, "closed": True})
                            break
                        try:
                            res = handle_request(
                                jpype,
                                prog,
                                load_res,
                                ifc,
                                input_path,
                                input_sha256,
                                project_location,
                                project_name,
                                req,
                            )
                        except Exception as exc:
                            res = error_reply("target", f"{exc}\n{traceback.format_exc(limit=4)}")
                        send(res)
                finally:
                    try:
                        ifc.dispose()
                    except Exception:
                        pass
    except SystemExit:
        raise
    except Exception as exc:
        fail_fatal("target", f"{exc}\n{traceback.format_exc(limit=4)}")

    proto_out.flush()
    os._exit(0)


main()
