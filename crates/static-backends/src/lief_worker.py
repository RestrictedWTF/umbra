import json
import os
import sys
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)


def fail(kind, message):
    proto_out.write(
        json.dumps(
            {
                "ok": False,
                "error_kind": kind,
                "error_message": str(message),
            }
        )
        + "\n"
    )
    proto_out.flush()
    raise SystemExit(1)


def enum_str(val):
    if val is None:
        return None
    name = getattr(val, "name", None)
    if name:
        return str(name)
    return str(val)


def hex_or_none(val):
    if val is None:
        return None
    return hex(int(val))


def parse_binary(lief, path, slice_index):
    parsed = lief.parse(path)
    if parsed is None:
        fail("target", f"LIEF failed to parse binary: {path}")
    if isinstance(parsed, lief.MachO.FatBinary):
        count = int(parsed.size)
        idx = 0 if slice_index is None else int(slice_index)
        if idx < 0 or idx >= count:
            fail(
                "invalid_argument",
                f"Mach-O slice_index {idx} out of range (fat binary has {count} slices)",
            )
        return parsed.at(idx), count, idx
    if slice_index is not None and int(slice_index) != 0:
        fail(
            "invalid_argument",
            "slice_index > 0 is only valid for universal Mach-O fat binaries",
        )
    return parsed, 1, 0


def format_sections(binary, limit=200):
    items = []
    sections = list(getattr(binary, "sections", []))
    for sec in sections[:limit]:
        entry = {
            "name": getattr(sec, "name", ""),
            "virtual_address": hex_or_none(getattr(sec, "virtual_address", None)),
            "virtual_size": int(getattr(sec, "virtual_size", getattr(sec, "size", 0))),
            "offset": int(getattr(sec, "offset", 0)),
            "size": int(getattr(sec, "size", 0)),
            "entropy": round(float(getattr(sec, "entropy", 0.0)), 4),
        }
        if hasattr(sec, "sizeof_raw_data"):
            entry["raw_size"] = int(sec.sizeof_raw_data)
        items.append(entry)
    return items, len(sections)


def inspect_binary(lief, req):
    path = req["path"]
    slice_index = req.get("slice_index")
    binary, slice_count, selected_slice = parse_binary(lief, path, slice_index)
    sections, total_sections = format_sections(binary)
    imagebase = None
    if hasattr(binary, "imagebase"):
        try:
            imagebase = hex(int(binary.imagebase))
        except Exception:
            imagebase = None
    is_pie = None
    if hasattr(binary, "is_pie"):
        try:
            is_pie = bool(binary.is_pie)
        except Exception:
            is_pie = None
    has_nx = None
    if hasattr(binary, "has_nx"):
        try:
            has_nx = bool(binary.has_nx)
        except Exception:
            has_nx = None

    fmt = enum_str(getattr(binary, "format", None))
    result = {
        "ok": True,
        "lief_version": str(getattr(lief, "__version__", "unknown")),
        "path": path,
        "format": fmt,
        "slice_count": slice_count,
        "slice_index": selected_slice,
        "entrypoint": hex_or_none(getattr(binary, "entrypoint", None)),
        "imagebase": imagebase,
        "is_pie": is_pie,
        "has_nx": has_nx,
        "section_count": total_sections,
        "sections": sections,
    }

    if isinstance(binary, lief.PE.Binary):
        opt = binary.optional_header
        hdr = binary.header
        auth_sha256 = None
        try:
            auth_sha256 = binary.authentihash(lief.PE.ALGORITHMS.SHA_256).hex()
        except Exception:
            auth_sha256 = None
        verify_res = None
        try:
            verify_res = enum_str(binary.verify_signature())
        except Exception:
            verify_res = None
        rich_entries = []
        if getattr(binary, "has_rich_header", False):
            for entry in list(binary.rich_header.entries)[:64]:
                rich_entries.append(
                    {
                        "id": int(getattr(entry, "id", 0)),
                        "build_id": int(getattr(entry, "build_id", 0)),
                        "count": int(getattr(entry, "count", 0)),
                    }
                )
        data_dirs = []
        for dd in list(getattr(binary, "data_directories", []))[:32]:
            data_dirs.append(
                {
                    "type": enum_str(getattr(dd, "type", None)),
                    "rva": hex(int(getattr(dd, "rva", 0))),
                    "size": int(getattr(dd, "size", 0)),
                }
            )
        result["pe"] = {
            "machine": enum_str(getattr(hdr, "machine", None)),
            "pe_type": enum_str(getattr(opt, "magic", None)),
            "subsystem": enum_str(getattr(opt, "subsystem", None)),
            "characteristics": int(getattr(hdr, "characteristics", 0)),
            "dll_characteristics": int(getattr(opt, "dll_characteristics", 0)),
            "checksum": hex(int(getattr(opt, "checksum", 0))),
            "sizeof_image": int(getattr(opt, "sizeof_image", 0)),
            "sizeof_headers": int(getattr(opt, "sizeof_headers", 0)),
            "authentihash_sha256": auth_sha256,
            "verify_signature": verify_res,
            "has_signatures": bool(getattr(binary, "has_signatures", False)),
            "signature_count": len(list(getattr(binary, "signatures", []))),
            "has_rich_header": bool(getattr(binary, "has_rich_header", False)),
            "rich_header_entries": rich_entries,
            "has_tls": bool(getattr(binary, "has_tls", False)),
            "has_debug": bool(getattr(binary, "has_debug", False)),
            "data_directories": data_dirs,
        }
    elif isinstance(binary, lief.ELF.Binary):
        hdr = binary.header
        segments = []
        all_segments = list(getattr(binary, "segments", []))
        for seg in all_segments[:64]:
            segments.append(
                {
                    "type": enum_str(getattr(seg, "type", None)),
                    "flags": int(getattr(seg, "flags", 0)),
                    "virtual_address": hex(int(getattr(seg, "virtual_address", 0))),
                    "virtual_size": int(getattr(seg, "virtual_size", 0)),
                    "file_offset": int(getattr(seg, "file_offset", 0)),
                    "physical_size": int(getattr(seg, "physical_size", 0)),
                }
            )
        result["elf"] = {
            "machine_type": enum_str(getattr(hdr, "machine_type", None)),
            "file_type": enum_str(getattr(hdr, "file_type", None)),
            "identity_class": enum_str(getattr(hdr, "identity_class", None)),
            "identity_data": enum_str(getattr(hdr, "identity_data", None)),
            "has_interpreter": bool(getattr(binary, "has_interpreter", False)),
            "interpreter": getattr(binary, "interpreter", None),
            "libraries": list(getattr(binary, "libraries", []))[:200],
            "segment_count": len(all_segments),
            "segments": segments,
            "dynamic_entry_count": len(list(getattr(binary, "dynamic_entries", []))),
        }
    elif isinstance(binary, lief.MachO.Binary):
        hdr = binary.header
        segments = []
        all_segments = list(getattr(binary, "segments", []))
        for seg in all_segments[:64]:
            segments.append(
                {
                    "name": getattr(seg, "name", ""),
                    "virtual_address": hex(int(getattr(seg, "virtual_address", 0))),
                    "virtual_size": int(getattr(seg, "virtual_size", 0)),
                    "file_offset": int(getattr(seg, "file_offset", 0)),
                    "file_size": int(getattr(seg, "file_size", 0)),
                }
            )
        libs = []
        for lib in list(getattr(binary, "libraries", []))[:200]:
            libs.append(getattr(lib, "name", str(lib)))
        result["macho"] = {
            "cpu_type": enum_str(getattr(hdr, "cpu_type", None)),
            "file_type": enum_str(getattr(hdr, "file_type", None)),
            "flags": int(getattr(hdr, "flags", 0)),
            "fat_offset": int(getattr(binary, "fat_offset", 0)),
            "has_code_signature": bool(getattr(binary, "has_code_signature", False)),
            "libraries": libs,
            "segment_count": len(all_segments),
            "segments": segments,
            "command_count": len(list(getattr(binary, "commands", []))),
        }

    return result


def collect_symbols(lief, req):
    path = req["path"]
    slice_index = req.get("slice_index")
    kind_filter = (req.get("kind") or "all").lower()
    substr = req.get("filter")
    offset = int(req.get("offset", 0))
    limit = int(req.get("limit", 100))

    binary, slice_count, selected_slice = parse_binary(lief, path, slice_index)
    entries = []
    seen = set()

    def push_entry(kind, name, address=None, library=None, ordinal=None):
        key = (kind, library or "", name, address, ordinal)
        if key in seen:
            return
        seen.add(key)
        if substr:
            needle = substr.lower()
            hay = f"{name} {library or ''}".lower()
            if needle not in hay:
                return
        item = {
            "kind": kind,
            "name": name,
        }
        if library is not None:
            item["library"] = library
        if address is not None:
            item["address"] = hex(int(address))
        if ordinal is not None:
            item["ordinal"] = int(ordinal)
        entries.append(item)

    if kind_filter in ("all", "imports"):
        if isinstance(binary, lief.PE.Binary):
            for imp in binary.imports:
                lib_name = getattr(imp, "name", "")
                for e in imp.entries:
                    is_ord = bool(getattr(e, "is_ordinal", False))
                    ord_val = int(getattr(e, "ordinal", 0)) if is_ord else None
                    sym_name = (
                        f"ordinal_{ord_val}"
                        if is_ord or not getattr(e, "name", "")
                        else str(e.name)
                    )
                    iat = getattr(e, "iat_address", None)
                    push_entry("import", sym_name, address=iat, library=lib_name, ordinal=ord_val)
        else:
            for fn in getattr(binary, "imported_functions", []):
                push_entry("import", str(getattr(fn, "name", "")), address=getattr(fn, "address", None))

    if kind_filter in ("all", "exports"):
        exp_funcs = list(getattr(binary, "exported_functions", []))
        for fn in exp_funcs:
            push_entry("export", str(getattr(fn, "name", "")), address=getattr(fn, "address", None))
        if isinstance(binary, lief.PE.Binary) and not exp_funcs and getattr(binary, "has_exports", False):
            export_dir = binary.get_export()
            for e in getattr(export_dir, "entries", []):
                push_entry(
                    "export",
                    str(getattr(e, "name", "")) or f"ordinal_{getattr(e, 'ordinal', 0)}",
                    address=getattr(e, "address", None),
                    ordinal=getattr(e, "ordinal", None),
                )

    if kind_filter in ("all", "symbols"):
        for sym in getattr(binary, "symbols", []):
            name = str(getattr(sym, "name", ""))
            if name:
                push_entry("symbol", name, address=getattr(sym, "value", None))

    total = len(entries)
    page = entries[offset : offset + limit]
    has_more = offset + len(page) < total
    return {
        "ok": True,
        "lief_version": str(getattr(lief, "__version__", "unknown")),
        "path": path,
        "format": enum_str(getattr(binary, "format", None)),
        "slice_count": slice_count,
        "slice_index": selected_slice,
        "kind": kind_filter,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "items": page,
    }


def patch_binary(lief, req):
    path = req["path"]
    output_path = req["output_path"]
    slice_index = req.get("slice_index")
    patches = req["patches"]

    parsed = lief.parse(path)
    if parsed is None:
        fail("target", f"LIEF failed to parse binary: {path}")
    if isinstance(parsed, lief.MachO.FatBinary):
        fail(
            "invalid_argument",
            "LIEF cannot write patched slices inside a universal Mach-O FatBinary directly; extract or target a thin slice",
        )
    if slice_index is not None and int(slice_index) != 0:
        fail("invalid_argument", "slice_index > 0 is not supported for patching")

    applied = []
    va_map = {
        "auto": lief.Binary.VA_TYPES.AUTO,
        "va": lief.Binary.VA_TYPES.VA,
        "rva": lief.Binary.VA_TYPES.RVA,
    }
    for patch in patches:
        addr = int(patch["address"])
        data = [int(b) for b in patch["bytes"]]
        va_key = (patch.get("va_type") or "auto").lower()
        if va_key not in va_map:
            fail("invalid_argument", f"Invalid va_type: {va_key}")
        parsed.patch_address(addr, data, va_map[va_key])
        applied.append(
            {
                "address": hex(addr),
                "size": len(data),
                "va_type": va_key,
            }
        )

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    parsed.write(output_path)
    output_size = os.path.getsize(output_path)
    return {
        "ok": True,
        "lief_version": str(getattr(lief, "__version__", "unknown")),
        "input_path": path,
        "output_path": output_path,
        "output_size": int(output_size),
        "format": enum_str(getattr(parsed, "format", None)),
        "patches_applied": applied,
    }


def main():
    req = globals().get("UMBRA_REQUEST")
    if not isinstance(req, dict):
        fail("target", "Missing UMBRA_REQUEST payload")

    try:
        import lief
    except Exception as exc:
        fail(
            "not_supported",
            f"lief Python package is not installed in this interpreter: {exc}",
        )

    op = req.get("op")
    try:
        if op == "inspect":
            res = inspect_binary(lief, req)
        elif op == "symbols":
            res = collect_symbols(lief, req)
        elif op == "patch":
            res = patch_binary(lief, req)
        else:
            fail("invalid_argument", f"Unknown LIEF operation: {op}")
    except SystemExit:
        raise
    except Exception as exc:
        fail("target", f"{exc}\n{traceback.format_exc(limit=4)}")

    proto_out.write(json.dumps(res) + "\n")
    proto_out.flush()


main()
