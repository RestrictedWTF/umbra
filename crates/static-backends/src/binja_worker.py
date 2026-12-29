import hashlib
import json
import os
import sys
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)


def send(obj):
    proto_out.write(json.dumps(obj) + "\n")
    proto_out.flush()


def fail_fatal(kind, message):
    send({"ok": False, "error_kind": kind, "error_message": str(message)})
    raise SystemExit(1)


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


def hex_addr(val):
    if val is None:
        return None
    return hex(int(val))


def build_binary_info(bv, input_path, input_sha256):
    segments = []
    for seg in list(getattr(bv, "segments", []))[:64]:
        segments.append(
            {
                "start": hex_addr(getattr(seg, "start", 0)),
                "end": hex_addr(getattr(seg, "end", 0)),
                "length": int(getattr(seg, "length", 0)),
                "readable": bool(getattr(seg, "readable", False)),
                "writable": bool(getattr(seg, "writable", False)),
                "executable": bool(getattr(seg, "executable", False)),
            }
        )
    sections = []
    sec_map = getattr(bv, "sections", {}) or {}
    for name, sec in list(sec_map.items())[:128]:
        sections.append(
            {
                "name": str(name),
                "start": hex_addr(getattr(sec, "start", 0)),
                "end": hex_addr(getattr(sec, "end", 0)),
                "length": int(getattr(sec, "length", 0)),
            }
        )
    arch = getattr(bv, "arch", None)
    plat = getattr(bv, "platform", None)
    return {
        "name": os.path.basename(input_path),
        "input_path": input_path,
        "input_sha256": input_sha256,
        "view_type": str(getattr(bv, "view_type", "")),
        "architecture": getattr(arch, "name", str(arch)) if arch is not None else None,
        "platform": getattr(plat, "name", str(plat)) if plat is not None else None,
        "entry_point": hex_addr(getattr(bv, "entry_point", 0)),
        "start": hex_addr(getattr(bv, "start", 0)),
        "end": hex_addr(getattr(bv, "end", 0)),
        "length": int(getattr(bv, "length", 0)),
        "function_count": len(list(getattr(bv, "functions", []))),
        "segment_count": len(list(getattr(bv, "segments", []))),
        "section_count": len(sec_map),
        "segments": segments,
        "sections": sections,
    }


def resolve_function(bv, addr):
    fn = bv.get_function_at(addr)
    if fn is not None:
        return fn
    containing = list(bv.get_functions_containing(addr) or [])
    if containing:
        return containing[0]
    return None


def func_summary(fn):
    cc = getattr(fn, "calling_convention", None)
    sym = getattr(fn, "symbol", None)
    sym_type = getattr(getattr(sym, "type", None), "name", None) or (
        str(getattr(sym, "type", "")) if sym is not None else None
    )
    start = int(getattr(fn, "start", 0))
    total_bytes = int(getattr(fn, "total_bytes", 0) or 0)
    end = int(getattr(fn, "highest_address", start + total_bytes))
    return {
        "name": str(getattr(fn, "name", "")),
        "start": hex(start),
        "end": hex(end),
        "size": total_bytes if total_bytes > 0 else max(0, end - start),
        "calling_convention": getattr(cc, "name", str(cc)) if cc is not None else None,
        "parameter_count": len(list(getattr(fn, "parameter_vars", []) or [])),
        "symbol_type": sym_type,
    }


def handle_request(binaryninja, bv, input_path, input_sha256, req):
    op = req.get("op")
    if op == "binary_info":
        res = build_binary_info(bv, input_path, input_sha256)
        res["ok"] = True
        return res

    if op == "functions":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        all_fns = sorted(list(getattr(bv, "functions", [])), key=lambda f: int(getattr(f, "start", 0)))
        matched = []
        for fn in all_fns:
            item = func_summary(fn)
            if flt and flt not in item["name"].lower() and flt not in item["start"].lower():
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
        addr = parse_address(req["address"])
        fn = resolve_function(bv, addr)
        if fn is None:
            return error_reply("target", f"No function found at or containing {hex(addr)}")
        info = func_summary(fn)
        info["ok"] = True
        info["requested_address"] = hex(addr)
        info["comment"] = bv.get_comment_at(int(getattr(fn, "start", addr)))
        return info

    if op == "decompile":
        addr = parse_address(req["address"])
        il_level = (req.get("il_level") or "pseudo_c").lower()
        fn = resolve_function(bv, addr)
        if fn is None:
            return error_reply("target", f"No function found at or containing {hex(addr)}")
        if il_level == "llil":
            il_obj = getattr(fn, "llil", None)
        elif il_level == "mlil":
            il_obj = getattr(fn, "mlil", None)
        elif il_level == "hlil":
            il_obj = getattr(fn, "hlil", None)
        else:
            il_obj = getattr(fn, "pseudo_c", None) or getattr(fn, "hlil", None)
        if il_obj is None:
            return error_reply("target", f"IL level `{il_level}` is unavailable for function {fn.name}")
        if hasattr(il_obj, "lines"):
            code = "\n".join(str(line) for line in il_obj.lines)
        elif hasattr(il_obj, "root") and getattr(il_obj.root, "lines", None) is not None:
            code = "\n".join(str(line) for line in il_obj.root.lines)
        else:
            code = str(il_obj)
        return {
            "ok": True,
            "function": func_summary(fn),
            "il_level": il_level,
            "code": code,
        }

    if op == "disassemble":
        addr = parse_address(req["address"])
        max_insns = int(req.get("max_instructions", 64))
        cur = addr
        instructions = []
        arch = getattr(bv, "arch", None)
        for _ in range(max_insns):
            text = None
            insn_len = 0
            if hasattr(bv, "get_disassembly"):
                text = bv.get_disassembly(cur)
            if hasattr(bv, "get_instruction_length"):
                insn_len = int(bv.get_instruction_length(cur) or 0)
            if (text is None or insn_len <= 0) and arch is not None and hasattr(arch, "get_instruction_text"):
                raw = bv.read(cur, 16)
                if raw:
                    tokens, parsed_len = arch.get_instruction_text(raw, cur)
                    if parsed_len and parsed_len > 0:
                        text = "".join(str(getattr(t, "text", t)) for t in tokens)
                        insn_len = int(parsed_len)
            if not text or insn_len <= 0:
                break
            raw_bytes = bv.read(cur, insn_len) or b""
            instructions.append(
                {
                    "address": hex(cur),
                    "size": insn_len,
                    "bytes": raw_bytes.hex(),
                    "text": str(text).strip(),
                }
            )
            cur += insn_len
        return {
            "ok": True,
            "start_address": hex(addr),
            "count": len(instructions),
            "instructions": instructions,
        }

    if op == "strings":
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        matched = []
        for s in getattr(bv, "get_strings", lambda: [])():
            val = str(getattr(s, "value", ""))
            if flt and flt not in val.lower():
                continue
            stype = getattr(getattr(s, "type", None), "name", None) or str(getattr(s, "type", ""))
            matched.append(
                {
                    "address": hex(int(getattr(s, "start", 0))),
                    "value": val,
                    "length": int(getattr(s, "length", len(val))),
                    "string_type": stype,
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

    if op in ("imports", "exports"):
        flt = (req.get("filter") or "").lower()
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        matched = []
        target_is_import = op == "imports"
        for sym in list(bv.get_symbols()):
            stype_obj = getattr(sym, "type", None)
            stype_name = str(getattr(stype_obj, "name", stype_obj) or "")
            is_imp = "Import" in stype_name
            is_exp = "Export" in stype_name or (not is_imp and int(getattr(sym, "address", -1)) == int(getattr(bv, "entry_point", -2)))
            if target_is_import and not is_imp:
                continue
            if not target_is_import and not is_exp:
                continue
            name = str(getattr(sym, "full_name", None) or getattr(sym, "name", ""))
            if flt and flt not in name.lower():
                continue
            ns = getattr(sym, "namespace", None)
            matched.append(
                {
                    "name": name,
                    "address": hex(int(getattr(sym, "address", 0))),
                    "namespace": str(getattr(ns, "name", ns)) if ns is not None else None,
                    "symbol_type": stype_name,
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
            op: page,
        }

    if op == "xrefs_to":
        addr = parse_address(req["address"])
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        refs = []
        for ref in list(bv.get_code_refs(addr) or []):
            src_fn = getattr(ref, "function", None)
            refs.append(
                {
                    "from": hex(int(getattr(ref, "address", 0))),
                    "function_name": str(getattr(src_fn, "name", "")) if src_fn is not None else None,
                    "ref_type": "code",
                }
            )
        for daddr in list(bv.get_data_refs(addr) or []):
            refs.append(
                {
                    "from": hex(int(daddr)),
                    "function_name": None,
                    "ref_type": "data",
                }
            )
        total = len(refs)
        page = refs[offset : offset + limit]
        return {
            "ok": True,
            "address": hex(addr),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "refs": page,
        }

    if op == "xrefs_from":
        addr = parse_address(req["address"])
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 100))
        refs = []
        for dst in list(bv.get_code_refs_from(addr) or []):
            refs.append({"to": hex(int(dst)), "ref_type": "code"})
        for dst in list(bv.get_data_refs_from(addr) or []):
            refs.append({"to": hex(int(dst)), "ref_type": "data"})
        total = len(refs)
        page = refs[offset : offset + limit]
        return {
            "ok": True,
            "address": hex(addr),
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "refs": page,
        }

    if op == "read_bytes":
        addr = parse_address(req["address"])
        size = int(req["size"])
        raw = bv.read(addr, size)
        if raw is None or len(raw) == 0:
            return error_reply("target", f"No readable bytes at {hex(addr)}")
        return {
            "ok": True,
            "address": hex(addr),
            "size": len(raw),
            "hex": raw.hex(),
            "data": list(raw),
        }

    if op == "rename":
        addr = parse_address(req["address"])
        new_name = str(req["name"]).strip()
        if not new_name:
            return error_reply("invalid_argument", "name must not be empty")
        fn = bv.get_function_at(addr)
        if fn is not None:
            old_name = str(fn.name)
            fn.name = new_name
            return {"ok": True, "address": hex(addr), "old_name": old_name, "name": new_name}
        sym_cls = getattr(binaryninja, "Symbol", None)
        sym_type = getattr(getattr(binaryninja, "SymbolType", None), "DataSymbol", None)
        if sym_cls is not None and sym_type is not None:
            old_sym = bv.get_symbol_at(addr)
            old_name = str(old_sym.name) if old_sym is not None else None
            bv.define_user_symbol(sym_cls(sym_type, addr, new_name))
            return {"ok": True, "address": hex(addr), "old_name": old_name, "name": new_name}
        return error_reply("target", f"Cannot rename symbol at {hex(addr)}")

    if op == "set_comment":
        addr = parse_address(req["address"])
        comment = str(req["comment"])
        fn = resolve_function(bv, addr)
        if fn is not None and hasattr(fn, "set_comment_at"):
            fn.set_comment_at(addr, comment)
        else:
            bv.set_comment_at(addr, comment)
        return {"ok": True, "address": hex(addr), "comment": comment}

    if op == "save_database":
        out_path = str(req["output_path"])
        out_dir = os.path.dirname(os.path.abspath(out_path))
        if out_dir and not os.path.isdir(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        bv.create_database(out_path)
        size = os.path.getsize(out_path) if os.path.isfile(out_path) else 0
        return {
            "ok": True,
            "input_path": input_path,
            "output_path": out_path,
            "output_size": int(size),
        }

    return error_reply("invalid_argument", f"Unknown Binary Ninja operation: {op}")


def main():
    init = globals().get("UMBRA_INIT")
    if not isinstance(init, dict):
        fail_fatal("target", "Missing UMBRA_INIT payload")

    api_dir = init.get("api_dir")
    if api_dir:
        sys.path.insert(0, api_dir)

    try:
        import binaryninja
    except Exception as exc:
        fail_fatal(
            "not_supported",
            f"binaryninja Python API is not available in this interpreter: {exc}",
        )

    input_path = init["path"]
    analyze = bool(init.get("analyze", True))
    session_id = init["session_id"]

    try:
        bv = binaryninja.load(input_path, update_analysis=analyze)
        if bv is None:
            fail_fatal("target", f"Binary Ninja failed to open binary: {input_path}")
        input_sha256 = sha256_file(input_path) if os.path.isfile(input_path) else None
        bn_version = str(
            getattr(binaryninja, "core_version", lambda: getattr(binaryninja, "__version__", "unknown"))()
            if callable(getattr(binaryninja, "core_version", None))
            else getattr(binaryninja, "__version__", "unknown")
        )
        ready = {
            "ok": True,
            "session_id": session_id,
            "binaryninja_version": bn_version,
            "binary_info": build_binary_info(bv, input_path, input_sha256),
        }
        send(ready)
    except SystemExit:
        raise
    except Exception as exc:
        fail_fatal("target", f"{exc}\n{traceback.format_exc(limit=4)}")

    try:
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
                send(error_reply("invalid_argument", f"Malformed worker JSON request: {exc}"))
                continue
            if req.get("op") == "__shutdown__":
                send({"ok": True, "closed": True})
                break
            try:
                res = handle_request(binaryninja, bv, input_path, input_sha256, req)
            except Exception as exc:
                res = error_reply("target", f"{exc}\n{traceback.format_exc(limit=4)}")
            send(res)
    finally:
        try:
            f = getattr(bv, "file", None)
            if f is not None and hasattr(f, "close"):
                f.close()
        except Exception:
            pass


main()
