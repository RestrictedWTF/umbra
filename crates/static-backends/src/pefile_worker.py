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


def decode_name(val):
    if val is None:
        return None
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def extract_version_info(pe):
    strings = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            if hasattr(entry, "StringTable"):
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        strings[decode_name(k)] = decode_name(v)
    fixed = None
    vs_fixed = getattr(pe, "VS_FIXEDFILEINFO", None)
    if vs_fixed:
        info = vs_fixed[0] if isinstance(vs_fixed, list) else vs_fixed
        fixed = {
            "file_version": (
                f"{(info.FileVersionMS >> 16) & 0xFFFF}."
                f"{info.FileVersionMS & 0xFFFF}."
                f"{(info.FileVersionLS >> 16) & 0xFFFF}."
                f"{info.FileVersionLS & 0xFFFF}"
            ),
            "product_version": (
                f"{(info.ProductVersionMS >> 16) & 0xFFFF}."
                f"{info.ProductVersionMS & 0xFFFF}."
                f"{(info.ProductVersionLS >> 16) & 0xFFFF}."
                f"{info.ProductVersionLS & 0xFFFF}"
            ),
            "file_flags": hex(int(info.FileFlags)),
        }
    return {"strings": strings, "fixed_file_info": fixed}


def inspect_pe(pefile, req):
    path = req["path"]
    fast_load = bool(req.get("fast_load", False))
    pe = pefile.PE(path, fast_load=fast_load)
    try:
        file_hdr = pe.FILE_HEADER
        opt_hdr = pe.OPTIONAL_HEADER
        sections = []
        for sec in getattr(pe, "sections", [])[:200]:
            raw_name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            sections.append(
                {
                    "name": raw_name,
                    "virtual_address": hex(int(sec.VirtualAddress)),
                    "virtual_size": int(sec.Misc_VirtualSize),
                    "raw_offset": int(sec.PointerToRawData),
                    "raw_size": int(sec.SizeOfRawData),
                    "characteristics": hex(int(sec.Characteristics)),
                    "entropy": round(float(sec.get_entropy()), 4),
                }
            )

        rich = None
        parsed_rich = pe.parse_rich_header()
        if parsed_rich:
            values = parsed_rich.get("values") or []
            rich_entries = []
            for i in range(0, len(values) - 1, 2):
                rich_entries.append(
                    {
                        "comp_id": hex(int(values[i])),
                        "build": int(values[i]) & 0xFFFF,
                        "product_id": (int(values[i]) >> 16) & 0xFFFF,
                        "count": int(values[i + 1]),
                    }
                )
            key_bytes = parsed_rich.get("key")
            rich = {
                "present": True,
                "key_hex": key_bytes.hex() if isinstance(key_bytes, (bytes, bytearray)) else str(key_bytes),
                "entry_count": len(rich_entries),
                "entries": rich_entries[:64],
            }

        debug_dirs = []
        for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            entry = getattr(d, "entry", None)
            pdb_path = None
            guid_age = None
            if entry is not None:
                raw_pdb = getattr(entry, "PdbFileName", None)
                if isinstance(raw_pdb, bytes):
                    pdb_path = raw_pdb.rstrip(b"\x00").decode("utf-8", errors="replace")
                elif raw_pdb is not None:
                    pdb_path = str(raw_pdb)
                sig_str = getattr(entry, "Signature_String", None)
                if sig_str is not None:
                    guid_age = str(sig_str)
            debug_dirs.append(
                {
                    "type": pefile.DEBUG_TYPE.get(int(d.struct.Type), str(d.struct.Type)),
                    "timestamp": int(d.struct.TimeDateStamp),
                    "size_of_data": int(d.struct.SizeOfData),
                    "pdb_path": pdb_path,
                    "signature": guid_age,
                }
            )

        tls_info = None
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls_dir is not None:
            tls_struct = tls_dir.struct
            tls_info = {
                "start_address_of_raw_data": hex(int(tls_struct.StartAddressOfRawData)),
                "end_address_of_raw_data": hex(int(tls_struct.EndAddressOfRawData)),
                "address_of_callbacks": hex(int(tls_struct.AddressOfCallBacks)),
            }

        import_dll_count = len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
        import_symbol_count = sum(
            len(getattr(dll, "imports", []) or [])
            for dll in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
        )
        export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        export_count = len(getattr(export_dir, "symbols", []) or []) if export_dir else 0

        overlay_offset = pe.get_overlay_data_start_offset()
        file_size = os.path.getsize(path)
        overlay_size = int(file_size - overlay_offset) if overlay_offset is not None and file_size >= overlay_offset else 0

        header_checksum = int(opt_hdr.CheckSum)
        actual_checksum = None if fast_load else int(pe.generate_checksum())
        warnings = [str(w) for w in pe.get_warnings()]

        return {
            "ok": True,
            "pefile_version": str(getattr(pefile, "__version__", "unknown")),
            "path": path,
            "fast_load": fast_load,
            "imphash": None if fast_load else pe.get_imphash(),
            "is_exe": bool(pe.is_exe()),
            "is_dll": bool(pe.is_dll()),
            "is_driver": bool(pe.is_driver()),
            "machine": pefile.MACHINE_TYPE.get(int(file_hdr.Machine), hex(int(file_hdr.Machine))),
            "pe_type": hex(int(opt_hdr.Magic)),
            "subsystem": pefile.SUBSYSTEM_TYPE.get(int(opt_hdr.Subsystem), str(opt_hdr.Subsystem)),
            "timestamp": int(file_hdr.TimeDateStamp),
            "entrypoint_rva": hex(int(opt_hdr.AddressOfEntryPoint)),
            "imagebase": hex(int(opt_hdr.ImageBase)),
            "checksum_header": hex(header_checksum),
            "checksum_actual": hex(actual_checksum) if actual_checksum is not None else None,
            "checksum_valid": None if actual_checksum is None else (header_checksum == actual_checksum),
            "overlay_offset": int(overlay_offset) if overlay_offset is not None else None,
            "overlay_size": overlay_size,
            "rich_header": rich,
            "section_count": len(getattr(pe, "sections", [])),
            "sections": sections,
            "version_info": extract_version_info(pe),
            "debug_directories": debug_dirs,
            "tls": tls_info,
            "import_dll_count": import_dll_count,
            "import_symbol_count": import_symbol_count,
            "export_count": export_count,
            "warning_count": len(warnings),
            "warnings": warnings[:100],
        }
    finally:
        pe.close()


def collect_resources(pefile, req):
    path = req["path"]
    type_filter = req.get("resource_type")
    include_preview = bool(req.get("include_preview_hex", False))
    offset = int(req.get("offset", 0))
    limit = int(req.get("limit", 100))

    pe = pefile.PE(path, fast_load=False)
    try:
        items = []
        res_dir = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if res_dir is not None:
            for type_entry in getattr(res_dir, "entries", []) or []:
                type_id = getattr(type_entry, "id", None)
                type_name = (
                    pefile.RESOURCE_TYPE.get(type_id, f"ID_{type_id}")
                    if type_id is not None
                    else decode_name(getattr(type_entry, "name", None))
                )
                if type_filter:
                    needle = type_filter.lower()
                    hay = f"{type_name or ''} {type_id if type_id is not None else ''}".lower()
                    if needle not in hay:
                        continue
                type_subdir = getattr(type_entry, "directory", None)
                if type_subdir is None:
                    continue
                for name_entry in getattr(type_subdir, "entries", []) or []:
                    res_id = getattr(name_entry, "id", None)
                    res_name = decode_name(getattr(name_entry, "name", None))
                    name_subdir = getattr(name_entry, "directory", None)
                    if name_subdir is None:
                        continue
                    for lang_entry in getattr(name_subdir, "entries", []) or []:
                        data_entry = getattr(lang_entry, "data", None)
                        if data_entry is None:
                            continue
                        lang_id = getattr(data_entry, "lang", None)
                        sublang_id = getattr(data_entry, "sublang", None)
                        rva = int(data_entry.struct.OffsetToData)
                        size = int(data_entry.struct.Size)
                        row = {
                            "type_name": type_name,
                            "type_id": int(type_id) if type_id is not None else None,
                            "name": res_name,
                            "id": int(res_id) if res_id is not None else None,
                            "lang_id": int(lang_id) if lang_id is not None else None,
                            "lang_name": pefile.LANG.get(lang_id) if lang_id is not None else None,
                            "sublang_id": int(sublang_id) if sublang_id is not None else None,
                            "rva": hex(rva),
                            "size": size,
                            "codepage": int(data_entry.struct.CodePage),
                        }
                        if include_preview:
                            preview_len = min(size, 256)
                            raw = pe.get_data(rva, preview_len) if preview_len > 0 else b""
                            row["preview_hex"] = raw.hex()
                            if type_id == 24 or type_name == "RT_MANIFEST":
                                row["preview_text"] = raw.decode("utf-8", errors="replace")
                        items.append(row)

        total = len(items)
        page = items[offset : offset + limit]
        return {
            "ok": True,
            "pefile_version": str(getattr(pefile, "__version__", "unknown")),
            "path": path,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "version_info": extract_version_info(pe),
            "items": page,
        }
    finally:
        pe.close()


def main():
    req = globals().get("UMBRA_REQUEST")
    if not isinstance(req, dict):
        fail("target", "Missing UMBRA_REQUEST payload")

    try:
        import pefile
    except Exception as exc:
        fail(
            "not_supported",
            f"pefile Python package is not installed in this interpreter: {exc}",
        )

    op = req.get("op")
    try:
        if op == "inspect":
            res = inspect_pe(pefile, req)
        elif op == "resources":
            res = collect_resources(pefile, req)
        else:
            fail("invalid_argument", f"Unknown pefile operation: {op}")
    except pefile.PEFormatError as exc:
        fail("target", f"Invalid PE file: {exc}")
    except SystemExit:
        raise
    except Exception as exc:
        fail("target", f"{exc}\n{traceback.format_exc(limit=4)}")

    proto_out.write(json.dumps(res) + "\n")
    proto_out.flush()


main()
