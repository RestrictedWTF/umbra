import contextlib
import gdb
import json
import os
import struct
import sys


class UmbraUnsupported(Exception):
    pass


def umbra_native_inferior(platform="linux"):
    inferior = gdb.selected_inferior()
    connection = getattr(inferior, "connection", None)
    if (platform is not None and sys.platform != platform) or connection is None or connection.type != "native":
        raise UmbraUnsupported("This operation requires a native %s inferior" % (platform or "local"))
    if inferior.pid <= 0 or not inferior.threads():
        raise UmbraUnsupported("This operation requires a live process")
    if any(not thread.is_stopped() for thread in inferior.threads()):
        raise gdb.GdbError("All inferior threads must be stopped")
    return inferior


def umbra_maps(inferior):
    with open("/proc/%d/maps" % inferior.pid, "rb") as stream:
        data = stream.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise gdb.GdbError("Process maps exceed 8 MiB")
    mappings = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        columns = line.split(None, 5)
        if len(columns) < 5:
            raise gdb.GdbError("Malformed process map")
        start, end = [int(value, 16) for value in columns[0].split("-")]
        mappings.append((start, end, columns[1], int(columns[2], 16),
                         columns[3], int(columns[4]), columns[5] if len(columns) > 5 else ""))
        if len(mappings) > 32768:
            raise gdb.GdbError("Process maps exceed 32768 regions")
    return mappings


def umbra_elf(path):
    with open(path, "rb") as stream:
        header = stream.read(64)
        if len(header) < 52 or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] not in (1, 2):
            raise UmbraUnsupported("Only ELF32/ELF64 symbol and core files are supported")
        if header[4] == 2 and len(header) < 64:
            raise gdb.GdbError("Truncated ELF64 header")
        order = "<" if header[5] == 1 else ">"
        kind, machine = struct.unpack_from(order + "HH", header, 16)
        if header[4] == 2:
            phoff = struct.unpack_from(order + "Q", header, 32)[0]
            phentsize, phnum = struct.unpack_from(order + "HH", header, 54)
            minimum = 56
        else:
            phoff = struct.unpack_from(order + "I", header, 28)[0]
            phentsize, phnum = struct.unpack_from(order + "HH", header, 42)
            minimum = 32
        loads = []
        if kind in (2, 3):
            if phnum > 4096 or phentsize < minimum or phentsize > 4096:
                raise UmbraUnsupported("Unsupported ELF program header table")
            for index in range(phnum):
                stream.seek(phoff + index * phentsize)
                entry = stream.read(minimum)
                if len(entry) != minimum:
                    raise gdb.GdbError("Truncated ELF program header")
                if struct.unpack_from(order + "I", entry)[0] == 1:
                    if header[4] == 2:
                        offset, virtual = struct.unpack_from(order + "QQ", entry, 8)
                    else:
                        offset, virtual = struct.unpack_from(order + "II", entry, 4)
                    loads.append((offset, virtual))
        return {"class": header[4], "order": header[5], "kind": kind,
                "machine": machine, "loads": loads}


def umbra_symbol_at(arguments):
    pc = int(arguments["address"], 16)
    space = gdb.current_progspace()
    block = space.block_for_pc(pc)
    while block is not None and block.function is None:
        block = block.superblock
    symbol = block.function if block is not None else None
    line = space.find_pc_line(pc)
    result = {"address": hex(pc), "found": symbol is not None,
              "lookup_scope": "debug-info-function-blocks", "symbol": None,
              "module": space.solib_name(pc), "source": None}
    if symbol is not None:
        value = symbol.value()
        start = int(value.address if value.address is not None else value)
        result["symbol"] = {"name": symbol.name, "linkage_name": symbol.linkage_name,
                            "address": hex(start), "displacement": pc - start,
                            "type": str(symbol.type)}
        if symbol.symtab is not None:
            result["module"] = symbol.symtab.objfile.filename
    if line.symtab is not None:
        result["source"] = {"file": line.symtab.fullname(), "line": line.line}
    return result


def umbra_optional_integer(owner, attribute):
    try:
        value = getattr(owner, attribute, None)
        return int(value) if value is not None else None
    except (gdb.error, TypeError, ValueError):
        return None


def umbra_resolve_type(arguments):
    declared = gdb.lookup_type(arguments["type_name"])
    value = declared.strip_typedefs()
    result = {"type_name": arguments["type_name"], "name": str(declared),
              "canonical_type": str(value), "size": umbra_optional_integer(value, "sizeof"),
              "size_unit": "target-char", "alignment": umbra_optional_integer(value, "alignof"),
              "fields": [], "fields_available": False, "fields_truncated": False}
    try:
        fields = value.fields()
    except (gdb.error, TypeError):
        return result
    result["fields_available"] = True
    for field in fields[:1024]:
        result["fields"].append({"name": field.name,
            "type": str(field.type) if field.type is not None else None,
            "bit_offset": umbra_optional_integer(field, "bitpos"),
            "bit_size": umbra_optional_integer(field, "bitsize"),
            "enum_value": umbra_optional_integer(field, "enumval"),
            "base_class": field.is_base_class, "artificial": field.artificial})
    result["fields_truncated"] = len(fields) > 1024
    return result


def umbra_memory_query(arguments):
    inferior = umbra_native_inferior(None)
    address = int(arguments["address"], 16)
    if sys.platform == "win32":
        return umbra_windows_memory_query(inferior, address)
    if sys.platform != "linux":
        raise UmbraUnsupported("Memory query supports native Windows and Linux inferiors")
    result = {"address": hex(address), "pid": inferior.pid,
              "source": "linux-proc-maps", "mapped": False, "region": None}
    for start, end, permissions, offset, device, inode, path in umbra_maps(inferior):
        if start <= address < end:
            result["mapped"] = True
            result["region"] = {"start": hex(start), "end": hex(end), "size": end - start,
                "permissions": permissions, "readable": permissions[0] == "r",
                "writable": permissions[1] == "w", "executable": permissions[2] == "x",
                "private": permissions[3] == "p", "file_offset": offset,
                "device": device, "inode": inode, "path": path}
            break
    return result


def umbra_windows_memory_query(inferior, address):
    try:
        import ctypes
        from ctypes import wintypes
    except ImportError as error:
        raise UmbraUnsupported("Windows memory query requires Python ctypes: %s" % error)

    pointer_size = ctypes.sizeof(ctypes.c_void_p)
    if address >= 1 << (pointer_size * 8):
        raise UmbraUnsupported("Address exceeds the GDB host pointer width")

    class MemoryBasicInformation(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD)]
        if pointer_size == 8:
            _fields_.append(("PartitionId", wintypes.WORD))
        _fields_ += [("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                     ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]

    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x00000800)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                     ctypes.POINTER(MemoryBasicInformation), ctypes.c_size_t]
    kernel.VirtualQueryEx.restype = ctypes.c_size_t
    handle = kernel.OpenProcess(0x0400, False, inferior.pid)
    if not handle:
        raise gdb.GdbError("OpenProcess failed: %d" % ctypes.get_last_error())
    try:
        information = MemoryBasicInformation()
        count = kernel.VirtualQueryEx(handle, address, ctypes.byref(information), ctypes.sizeof(information))
        if count != ctypes.sizeof(information):
            raise gdb.GdbError("VirtualQueryEx failed or returned an incomplete region: %d" % ctypes.get_last_error())
        start, size = information.BaseAddress or 0, information.RegionSize
        if not start <= address < start + size:
            raise gdb.GdbError("VirtualQueryEx returned a region outside the requested address")
        committed = information.State == 0x1000
        protection = information.Protect if committed else 0
        access = protection & 0xff
        accessible = committed and not protection & 0x100
        return {"address": hex(address), "pid": inferior.pid, "source": "VirtualQueryEx",
                "mapped": information.State != 0x10000,
                "region": {"start": hex(start), "end": hex(start + size), "size": size,
                    "allocation_base": hex(information.AllocationBase or 0) if information.State != 0x10000 else None,
                    "allocation_protection": information.AllocationProtect if information.State != 0x10000 else None,
                    "state": information.State, "protection": protection if committed else None,
                    "type": information.Type if information.State != 0x10000 else None,
                    "guard": bool(protection & 0x100),
                    "readable": accessible and access in (2, 4, 8, 32, 64, 128),
                    "writable": accessible and access in (4, 8, 64, 128),
                    "executable": accessible and access in (16, 32, 64, 128)}}
    finally:
        if not kernel.CloseHandle(handle):
            raise gdb.GdbError("CloseHandle failed: %d" % ctypes.get_last_error())


def umbra_symbols_reload(arguments):
    inferior = umbra_native_inferior()
    space = inferior.progspace
    filename = space.filename
    if not filename or not os.path.isabs(filename) or any(character in filename for character in "\r\n\x00"):
        raise UmbraUnsupported("Reload requires an absolute main symbol source")
    requested = arguments.get("module")
    if requested is not None and requested not in (filename, os.path.basename(filename)):
        raise UmbraUnsupported("Reload supports only the selected main symbol source")
    main = getattr(space, "symbol_file", None)
    if main is None or not hasattr(main, "owner"):
        raise UmbraUnsupported("Reload requires GDB's main objfile provenance API")
    if main.owner is not None or not main.filename or not os.path.samefile(main.filename, filename):
        raise UmbraUnsupported("Reload does not support a separate main symbol source")
    for objfile in space.objfiles():
        if objfile != main and getattr(objfile, "owner", None) == main:
            raise UmbraUnsupported("Reload does not support main executable separate debug objfiles")
    target_path = "/proc/%d/exe" % inferior.pid
    if not os.path.samefile(filename, target_path):
        raise UmbraUnsupported("Main symbol source must be the native inferior executable")
    elf = umbra_elf(filename)
    if elf["kind"] not in (2, 3):
        raise UmbraUnsupported("Reload requires an ELF executable or PIE")
    page = os.sysconf("SC_PAGE_SIZE")
    identity = os.stat(target_path)
    mappings = [mapping for mapping in umbra_maps(inferior)
                if mapping[5] == identity.st_ino
                and mapping[4] == "%02x:%02x" % (os.major(identity.st_dev), os.minor(identity.st_dev))]
    biases = set()
    for offset, virtual in elf["loads"]:
        if offset // page != 0:
            continue
        for start, end, permissions, file_offset, device, inode, path in mappings:
            if file_offset == 0:
                biases.add(start - virtual // page * page)
    if len(biases) != 1:
        raise UmbraUnsupported("Cannot determine an unambiguous main ELF load bias")
    bias = biases.pop()
    if bias < 0 or (elf["kind"] == 2 and bias != 0):
        raise UmbraUnsupported("Unsupported main executable relocation")
    pid, number = inferior.pid, inferior.num
    escaped = '"' + filename.replace('\\', '\\\\').replace('"', '\\"') + '"'
    gdb.execute("symbol-file -readnow -o %s %s" % (hex(bias), escaped), from_tty=False, to_string=False)
    selected = gdb.selected_inferior()
    if selected.num != number or selected.pid != pid or selected.progspace.filename != filename:
        raise gdb.GdbError("Inferior or main symbol source changed during reload")
    return {"module": filename, "reloaded": True, "pid": pid,
            "load_bias": hex(bias), "scope": "main-executable",
            "breakpoint_symbol_bindings_may_change": True}


def umbra_dump_write(arguments):
    inferior = umbra_native_inferior()
    path = arguments["path"]
    if not os.path.isabs(path) or any(character in path for character in "\r\n\x00"):
        raise gdb.GdbError("Core staging path must be absolute without line breaks")
    if os.path.lexists(path):
        raise gdb.GdbError("Core staging file already exists")
    pid, number = inferior.pid, inferior.num
    architecture = inferior.architecture().name()
    target = umbra_elf("/proc/%d/exe" % pid)
    with contextlib.ExitStack() as settings:
        if arguments.get("full", False):
            if not hasattr(gdb, "with_parameter"):
                raise UmbraUnsupported("Full core generation requires gdb.with_parameter")
            settings.enter_context(gdb.with_parameter("use-coredump-filter", False))
            settings.enter_context(gdb.with_parameter("dump-excluded-mappings", True))
        gdb.execute("generate-core-file " + path, from_tty=False, to_string=False)
    core = umbra_elf(path)
    selected = gdb.selected_inferior()
    if selected.num != number or selected.pid != pid or selected.architecture().name() != architecture:
        raise gdb.GdbError("Inferior changed during core generation")
    if core["kind"] != 4 or any(core[key] != target[key] for key in ("class", "order", "machine")):
        raise gdb.GdbError("Generated core does not match the target ELF architecture")
    return {"pid": pid, "architecture": architecture, "format": "elf-core",
            "full": arguments.get("full", False), "memory_completeness": "gdb-best-effort",
            "size": os.stat(path).st_size}


class UmbraNativeCommand(gdb.MICommand):
    def __init__(self):
        super().__init__("-umbra-native")

    def invoke(self, argv):
        try:
            if len(argv) != 1 or len(argv[0]) > 32768:
                raise gdb.GdbError("Expected one bounded JSON request")
            request = json.loads(argv[0])
            operations = {"symbol_at": umbra_symbol_at, "resolve_type": umbra_resolve_type,
                          "memory_query": umbra_memory_query, "symbols_reload": umbra_symbols_reload,
                          "dump_write": umbra_dump_write}
            operation = operations.get(request["operation"])
            if operation is None:
                raise UmbraUnsupported("Unknown owned GDB API operation")
            response = {"ok": True, "result": operation(request["arguments"])}
        except UmbraUnsupported as error:
            response = {"ok": False, "kind": "unsupported", "message": str(error)}
        except Exception as error:
            response = {"ok": False, "kind": "target", "message": str(error)}
        serialized = json.dumps(response, ensure_ascii=True, separators=(",", ":"))
        if len(serialized) > 256 * 1024:
            raise gdb.GdbError("Owned API response exceeds 256 KiB")
        return {"umbra": serialized}


UmbraNativeCommand()
