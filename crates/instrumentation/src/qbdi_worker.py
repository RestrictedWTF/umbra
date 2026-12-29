import ctypes
import ctypes.util
import json
import os
import platform
import struct
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


def import_pyqbdi():
    try:
        import pyqbdi
        return pyqbdi
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"PyQBDI is not available in this Python environment: {exc}")
        sys.exit(0)


def host_pointer_bits():
    return struct.calcsize("P") * 8


def gpr_names_for_arch(bits):
    if bits == 64:
        return [
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags",
        ]
    return ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"]


def snapshot_gprs(state, bits):
    out = {}
    for name in gpr_names_for_arch(bits):
        if hasattr(state, name):
            out[name] = hex(int(getattr(state, name)))
    return out


class AllocTracker:
    def __init__(self, pyqbdi):
        self.pyqbdi = pyqbdi
        self.is_windows = os.name == "nt"
        self.regions = []
        self.stacks = []
        self.libraries = []
        if self.is_windows:
            self.k32 = ctypes.windll.kernel32
            self.k32.VirtualAlloc.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_uint32,
                ctypes.c_uint32,
            ]
            self.k32.VirtualAlloc.restype = ctypes.c_void_p
            self.k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
            self.k32.VirtualFree.restype = ctypes.c_int
            self.k32.VirtualProtect.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            self.k32.VirtualProtect.restype = ctypes.c_int
            self.k32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
            self.k32.LoadLibraryW.restype = ctypes.c_void_p
            self.k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            self.k32.GetProcAddress.restype = ctypes.c_void_p
            self.k32.FreeLibrary.argtypes = [ctypes.c_void_p]
            self.k32.FreeLibrary.restype = ctypes.c_int
        else:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            self.libc = ctypes.CDLL(libc_name)
            self.libc.mmap.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_longlong,
            ]
            self.libc.mmap.restype = ctypes.c_void_p
            self.libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            self.libc.munmap.restype = ctypes.c_int
            self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            self.libc.mprotect.restype = ctypes.c_int

    def alloc_bytes(self, initial_data, total_size=None, executable=False, writable=True):
        data = bytes(initial_data)
        alloc_size = max(1, total_size if total_size is not None else len(data))
        if len(data) > alloc_size:
            raise ValueError("region data length exceeds requested size")
        if self.is_windows:
            init_prot = 0x40 if executable else 0x04
            addr = self.k32.VirtualAlloc(None, alloc_size, 0x3000, init_prot)
            if not addr:
                raise MemoryError(f"VirtualAlloc({alloc_size}) failed")
            if data:
                ctypes.memmove(addr, data, len(data))
            if not executable and not writable:
                old_prot = ctypes.c_uint32(0)
                if not self.k32.VirtualProtect(ctypes.c_void_p(addr), alloc_size, 0x02, ctypes.byref(old_prot)):
                    self.k32.VirtualFree(ctypes.c_void_p(addr), 0, 0x8000)
                    raise MemoryError(f"VirtualProtect({alloc_size}) failed")
            self.regions.append((addr, alloc_size))
            return int(addr), alloc_size
        init_prot = 0x1 | 0x2 | (0x4 if executable else 0)
        flags = 0x22
        addr = self.libc.mmap(None, alloc_size, init_prot, flags, -1, 0)
        if not addr or int(addr) == (1 << host_pointer_bits()) - 1:
            raise MemoryError(f"mmap({alloc_size}) failed")
        if data:
            ctypes.memmove(addr, data, len(data))
        if not executable and not writable:
            if self.libc.mprotect(ctypes.c_void_p(addr), alloc_size, 0x1) != 0:
                self.libc.munmap(ctypes.c_void_p(addr), alloc_size)
                raise MemoryError(f"mprotect({alloc_size}) failed")
        self.regions.append((addr, alloc_size))
        return int(addr), alloc_size

    def read_bytes(self, addr, size):
        return (ctypes.c_ubyte * size).from_address(addr)

    def alloc_stack(self, state, size):
        stack = self.pyqbdi.allocateVirtualStack(state, size)
        if not stack:
            raise MemoryError(f"allocateVirtualStack({size}) failed")
        self.stacks.append(stack)
        return stack

    def load_library(self, library_path):
        if self.is_windows:
            handle = self.k32.LoadLibraryW(os.path.abspath(library_path))
            if not handle:
                raise OSError(f"LoadLibraryW failed for {library_path}")
            self.libraries.append(handle)
            return int(handle)
        lib = ctypes.CDLL(os.path.abspath(library_path))
        self.libraries.append(lib)
        return int(lib._handle)

    def resolve_export(self, handle, library_path, export_name, rva):
        if export_name is not None:
            if self.is_windows:
                addr = self.k32.GetProcAddress(ctypes.c_void_p(handle), export_name.encode("ascii"))
                if not addr:
                    raise LookupError(f"Export '{export_name}' not found in {library_path}")
                return int(addr), handle
            lib = self.libraries[-1]
            sym = getattr(lib, export_name, None)
            if sym is None:
                raise LookupError(f"Export '{export_name}' not found in {library_path}")
            addr = ctypes.cast(sym, ctypes.c_void_p).value
            return int(addr), handle
        if self.is_windows:
            return handle + int(rva), handle
        base = find_module_base(self.pyqbdi, library_path)
        return (base if base else handle) + int(rva), (base if base else handle)

    def cleanup(self):
        for stack in reversed(self.stacks):
            try:
                self.pyqbdi.alignedFree(stack)
            except Exception:
                pass
        for addr, size in reversed(self.regions):
            try:
                if self.is_windows:
                    self.k32.VirtualFree(ctypes.c_void_p(addr), 0, 0x8000)
                else:
                    self.libc.munmap(ctypes.c_void_p(addr), size)
            except Exception:
                pass
        for lib in reversed(self.libraries):
            try:
                if self.is_windows:
                    self.k32.FreeLibrary(ctypes.c_void_p(lib))
            except Exception:
                pass


def find_module_base(pyqbdi, library_path):
    target_norm = os.path.normcase(os.path.abspath(library_path))
    target_name = os.path.normcase(os.path.basename(library_path))
    low = None
    for m in pyqbdi.getCurrentProcessMaps(False):
        name = m.name or ""
        norm = os.path.normcase(os.path.abspath(name)) if name else ""
        if norm == target_norm or os.path.normcase(os.path.basename(name)) == target_name:
            start = int(m.range[0])
            if low is None or start < low:
                low = start
    return low


def allocate_user_buffers(tracker, specs):
    buffers = {}
    ordered = []
    for spec in specs:
        name = spec["name"]
        if name in buffers:
            raise ValueError(f"duplicate buffer name '{name}'")
        raw = bytes.fromhex(spec.get("data_hex") or "")
        total_size = spec.get("size")
        if total_size is None:
            total_size = max(1, len(raw))
        writable = bool(spec.get("writable", True))
        addr, alloc_size = tracker.alloc_bytes(raw, total_size=total_size, executable=False, writable=writable)
        info = {"name": name, "address": addr, "size": alloc_size, "writable": writable}
        buffers[name] = info
        ordered.append(info)
    return buffers, ordered


def resolve_call_args(arg_specs, buffers):
    resolved = []
    for item in arg_specs:
        buf_name = item.get("buffer")
        if buf_name is not None:
            if buf_name not in buffers:
                raise ValueError(f"argument references unknown buffer '{buf_name}'")
            offset = int(item.get("offset") or 0)
            addr = buffers[buf_name]["address"] + offset
            resolved.append(addr)
        else:
            val = item.get("value")
            if val is None:
                raise ValueError("call arg must provide either value or buffer")
            resolved.append(int(val))
    return resolved


def serialize_buffers(tracker, ordered):
    out = []
    for info in ordered:
        preview_len = min(info["size"], 4096)
        raw = bytes(tracker.read_bytes(info["address"], preview_len))
        out.append({
            "name": info["name"],
            "address": hex(info["address"]),
            "size": info["size"],
            "writable": info["writable"],
            "hex": raw.hex(),
            "truncated": info["size"] > preview_len,
        })
    return out


def format_mem_access(pyqbdi, access):
    atype = str(access.type)
    if access.type == pyqbdi.MEMORY_READ:
        kind = "read"
    elif access.type == pyqbdi.MEMORY_WRITE:
        kind = "write"
    elif access.type == pyqbdi.MEMORY_READ_WRITE:
        kind = "read_write"
    else:
        kind = atype
    return {
        "type": kind,
        "address": hex(int(access.accessAddress)),
        "size": int(access.size),
        "value": hex(int(access.value)),
        "inst_address": hex(int(access.instAddress)),
    }


def parse_registers_map(reg_map):
    out = {}
    for k, v in (reg_map or {}).items():
        out[str(k).lower()] = int(v)
    return out


def apply_register_overrides(state, overrides):
    for name, value in overrides.items():
        if not hasattr(state, name):
            raise ValueError(f"unsupported GPR register '{name}'")
        setattr(state, name, int(value))


def handle_info(pyqbdi):
    bits = host_pointer_bits()
    respond_ok({
        "pyqbdi_version": getattr(pyqbdi, "__version__", "unknown"),
        "python_version": platform.python_version(),
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "pointer_bits": bits,
        "operations": ["info", "trace_shellcode", "trace_export", "coverage"],
    })


def handle_trace_shellcode(pyqbdi, req):
    code = bytes.fromhex(req["code_hex"])
    bits = host_pointer_bits()
    tracker = AllocTracker(pyqbdi)
    try:
        code_addr, _ = tracker.alloc_bytes(code, total_size=len(code), executable=True, writable=True)
        buf_map, buf_list = allocate_user_buffers(tracker, req.get("memory_regions") or [])
        resolved_args = resolve_call_args(req.get("args") or [], buf_map)
        reg_overrides = parse_registers_map(req.get("registers") or {})

        vm = pyqbdi.VM()
        state = vm.getGPRState()
        tracker.alloc_stack(state, int(req["stack_size"]))
        fake_ret = code_addr + len(code)
        if resolved_args:
            pyqbdi.simulateCall(state, fake_ret, resolved_args)
        else:
            pyqbdi.simulateCall(state, fake_ret, [])
        apply_register_overrides(state, reg_overrides)
        vm.setGPRState(state)
        vm.addInstrumentedRange(code_addr, code_addr + len(code))

        record_memory = bool(req["record_memory"])
        if record_memory:
            vm.recordMemoryAccess(pyqbdi.MEMORY_READ_WRITE)

        max_instructions = int(req["max_instructions"])
        trace_limit = int(req["trace_limit"])
        memory_limit = int(req["memory_limit"])
        trace = []
        mem_events = []
        counters = {"executed": 0, "hit_limit": False, "trace_truncated": False, "memory_truncated": False}

        def on_inst(v, gpr, fpr, _data):
            counters["executed"] += 1
            ia = v.getInstAnalysis()
            if len(trace) < trace_limit:
                trace.append({
                    "index": counters["executed"] - 1,
                    "address": hex(int(ia.address)),
                    "offset": int(ia.address) - code_addr if code_addr <= int(ia.address) < code_addr + len(code) else None,
                    "mnemonic": ia.mnemonic,
                    "disassembly": " ".join(ia.disassembly.split()),
                    "size": int(ia.instSize),
                })
            else:
                counters["trace_truncated"] = True
            if record_memory:
                for ma in v.getInstMemoryAccess():
                    if len(mem_events) < memory_limit:
                        mem_events.append(format_mem_access(pyqbdi, ma))
                    else:
                        counters["memory_truncated"] = True
                        break
            if counters["executed"] >= max_instructions:
                counters["hit_limit"] = True
                return pyqbdi.STOP
            return pyqbdi.CONTINUE

        vm.addCodeCB(pyqbdi.POSTINST, on_inst, None)
        completed = bool(vm.run(code_addr, fake_ret))
        final_state = vm.getGPRState()
        ret_reg = int(final_state.rax if bits == 64 else final_state.eax)
        respond_ok({
            "completed": completed,
            "code_base": hex(code_addr),
            "code_size": len(code),
            "instructions_executed": counters["executed"],
            "hit_instruction_limit": counters["hit_limit"],
            "return_value": hex(ret_reg),
            "return_value_int": ret_reg,
            "registers": snapshot_gprs(final_state, bits),
            "trace": trace,
            "trace_truncated": counters["trace_truncated"],
            "memory_accesses": mem_events,
            "memory_truncated": counters["memory_truncated"],
            "allocated_buffers": serialize_buffers(tracker, buf_list),
        })
    finally:
        tracker.cleanup()


def handle_trace_export(pyqbdi, req):
    library_path = req["library_path"]
    export_name = req.get("export_name")
    rva = req.get("rva")
    bits = host_pointer_bits()
    tracker = AllocTracker(pyqbdi)
    try:
        handle = tracker.load_library(library_path)
        target_addr, mod_base = tracker.resolve_export(handle, library_path, export_name, rva)
        buf_map, buf_list = allocate_user_buffers(tracker, req.get("buffers") or [])
        resolved_args = resolve_call_args(req.get("args") or [], buf_map)

        vm = pyqbdi.VM()
        state = vm.getGPRState()
        tracker.alloc_stack(state, int(req["stack_size"]))
        vm.setGPRState(state)
        if req.get("module_only", True):
            vm.addInstrumentedModuleFromAddr(target_addr)
        else:
            vm.instrumentAllExecutableMaps()

        record_memory = bool(req["record_memory"])
        if record_memory:
            vm.recordMemoryAccess(pyqbdi.MEMORY_READ_WRITE)

        max_instructions = int(req["max_instructions"])
        trace_limit = int(req["trace_limit"])
        memory_limit = int(req["memory_limit"])
        trace = []
        mem_events = []
        counters = {"executed": 0, "hit_limit": False, "trace_truncated": False, "memory_truncated": False}

        def on_inst(v, gpr, fpr, _data):
            counters["executed"] += 1
            ia = v.getInstAnalysis()
            if len(trace) < trace_limit:
                trace.append({
                    "index": counters["executed"] - 1,
                    "address": hex(int(ia.address)),
                    "mnemonic": ia.mnemonic,
                    "disassembly": " ".join(ia.disassembly.split()),
                    "size": int(ia.instSize),
                    "symbol": ia.symbol if getattr(ia, "symbol", None) else None,
                })
            else:
                counters["trace_truncated"] = True
            if record_memory:
                for ma in v.getInstMemoryAccess():
                    if len(mem_events) < memory_limit:
                        mem_events.append(format_mem_access(pyqbdi, ma))
                    else:
                        counters["memory_truncated"] = True
                        break
            if counters["executed"] >= max_instructions:
                counters["hit_limit"] = True
                return pyqbdi.STOP
            return pyqbdi.CONTINUE

        vm.addCodeCB(pyqbdi.POSTINST, on_inst, None)
        completed, ret_val = vm.call(target_addr, resolved_args)
        final_state = vm.getGPRState()
        respond_ok({
            "completed": bool(completed),
            "library_path": os.path.abspath(library_path),
            "module_base": hex(mod_base),
            "target_address": hex(target_addr),
            "export_name": export_name,
            "instructions_executed": counters["executed"],
            "hit_instruction_limit": counters["hit_limit"],
            "return_value": hex(int(ret_val)),
            "return_value_int": int(ret_val),
            "registers": snapshot_gprs(final_state, bits),
            "trace": trace,
            "trace_truncated": counters["trace_truncated"],
            "memory_accesses": mem_events,
            "memory_truncated": counters["memory_truncated"],
            "allocated_buffers": serialize_buffers(tracker, buf_list),
        })
    finally:
        tracker.cleanup()


def collect_module_ranges(pyqbdi, code_range=None):
    modules = []
    seen = {}
    if code_range is not None:
        base, end, path = code_range
        seen[path] = 0
        modules.append({"id": 0, "base": base, "end": end, "path": path})
    for m in pyqbdi.getCurrentProcessMaps(False):
        name = m.name or ""
        if not name:
            continue
        start = int(m.range[0])
        end = int(m.range[1])
        if name in seen:
            idx = seen[name]
            modules[idx]["base"] = min(modules[idx]["base"], start)
            modules[idx]["end"] = max(modules[idx]["end"], end)
        else:
            seen[name] = len(modules)
            modules.append({"id": len(modules), "base": start, "end": end, "path": name})
    return modules


def write_drcov_v2(output_path, modules, block_records):
    used_mod_ids = sorted({rec["module_id"] for rec in block_records})
    if not used_mod_ids:
        used_mod_ids = [0] if modules else []
    remap = {old_id: idx for idx, old_id in enumerate(used_mod_ids)}
    selected_mods = []
    for old_id in used_mod_ids:
        if 0 <= old_id < len(modules):
            m = modules[old_id]
            selected_mods.append((remap[old_id], m["base"], m["end"], m["path"]))

    lines = [
        "DRCOV VERSION: 2",
        "DRCOV FLAVOR: drcov",
        f"Module Table: version 2, count {len(selected_mods)}",
        "Columns: id, base, end, entry, checksum, timestamp, path",
    ]
    for mod_id, base, end, path in selected_mods:
        lines.append(
            f"  {mod_id}, 0x{base:016x}, 0x{end:016x}, 0x{base:016x}, 0x00000000, 0x00000000, {path}"
        )
    lines.append(f"BB Table: {len(block_records)} bbs")
    header = ("\n".join(lines) + "\n").encode("utf-8")
    body = bytearray()
    for rec in block_records:
        new_mod = remap.get(rec["module_id"], 0)
        off = max(0, min(0xFFFFFFFF, rec["offset"]))
        sz = max(1, min(0xFFFF, rec["size"]))
        body.extend(struct.pack("<IHH", off, sz, new_mod))
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "wb") as handle:
        handle.write(header)
        handle.write(body)


def handle_coverage(pyqbdi, req):
    is_shellcode = req.get("code_hex") is not None
    tracker = AllocTracker(pyqbdi)
    try:
        vm = pyqbdi.VM()
        state = vm.getGPRState()
        tracker.alloc_stack(state, int(req["stack_size"]))
        buf_map, buf_list = allocate_user_buffers(tracker, req.get("buffers") or [])
        resolved_args = resolve_call_args(req.get("args") or [], buf_map)

        code_range = None
        target_addr = 0
        mod_base = 0

        if is_shellcode:
            code = bytes.fromhex(req["code_hex"])
            code_addr, _ = tracker.alloc_bytes(code, total_size=len(code), executable=True, writable=True)
            fake_ret = code_addr + len(code)
            pyqbdi.simulateCall(state, fake_ret, resolved_args)
            apply_register_overrides(state, parse_registers_map(req.get("registers") or {}))
            vm.setGPRState(state)
            vm.addInstrumentedRange(code_addr, code_addr + len(code))
            code_range = (code_addr, code_addr + len(code), "<shellcode>")
            target_addr = code_addr
            mod_base = code_addr
        else:
            library_path = req["library_path"]
            handle = tracker.load_library(library_path)
            target_addr, mod_base = tracker.resolve_export(
                handle, library_path, req.get("export_name"), req.get("rva")
            )
            vm.setGPRState(state)
            if req.get("module_only", True):
                vm.addInstrumentedModuleFromAddr(target_addr)
            else:
                vm.instrumentAllExecutableMaps()

        max_blocks = int(req["max_blocks"])
        block_limit = int(req["block_limit"])
        bb_hits = {}
        stats = {"total": 0, "hit_limit": False}

        def on_bb(_v, vm_state, _gpr, _fpr, _data):
            start = int(vm_state.basicBlockStart)
            end = int(vm_state.basicBlockEnd)
            size = max(1, end - start)
            key = (start, size)
            bb_hits[key] = bb_hits.get(key, 0) + 1
            stats["total"] += 1
            if stats["total"] >= max_blocks:
                stats["hit_limit"] = True
                return pyqbdi.STOP
            return pyqbdi.CONTINUE

        vm.addVMEventCB(pyqbdi.BASIC_BLOCK_ENTRY, on_bb, None)

        if is_shellcode:
            completed = bool(vm.run(target_addr, target_addr + len(bytes.fromhex(req["code_hex"]))))
            final_state = vm.getGPRState()
            ret_val = int(final_state.rax if host_pointer_bits() == 64 else final_state.eax)
        else:
            completed, ret_val = vm.call(target_addr, resolved_args)

        modules = collect_module_ranges(pyqbdi, code_range=code_range)
        records = []
        for (start, size), hits in sorted(bb_hits.items()):
            matched_mod = None
            for m in modules:
                if m["base"] <= start < m["end"]:
                    matched_mod = m
                    break
            if matched_mod is None:
                matched_mod = modules[0] if modules else {"id": 0, "base": mod_base, "end": start + size, "path": "<unknown>"}
            records.append({
                "module_id": matched_mod["id"],
                "module_name": os.path.basename(matched_mod["path"]) or matched_mod["path"],
                "address": hex(start),
                "offset": start - matched_mod["base"] if start >= matched_mod["base"] else 0,
                "size": size,
                "hits": hits,
            })

        output_drcov_path = req.get("output_drcov_path")
        if output_drcov_path:
            write_drcov_v2(output_drcov_path, modules, records)

        formatted_blocks = [
            {
                "module_id": rec["module_id"],
                "module_name": rec["module_name"],
                "address": rec["address"],
                "offset": hex(rec["offset"]),
                "size": rec["size"],
                "hits": rec["hits"],
            }
            for rec in records[:block_limit]
        ]

        result = {
            "completed": completed,
            "target_address": hex(target_addr),
            "module_base": hex(mod_base),
            "return_value": hex(int(ret_val)),
            "return_value_int": int(ret_val),
            "total_basic_blocks": stats["total"],
            "unique_basic_blocks": len(records),
            "hit_block_limit": stats["hit_limit"],
            "blocks_truncated": len(records) > block_limit,
            "basic_blocks": formatted_blocks,
            "allocated_buffers": serialize_buffers(tracker, buf_list),
        }
        if output_drcov_path:
            result["output_drcov_path"] = os.path.abspath(output_drcov_path)
        respond_ok(result)
    finally:
        tracker.cleanup()


def main():
    raw = sys.stdin.readline()
    if not raw:
        respond_err("BACKEND_ERROR", "empty request")
        return
    try:
        req = json.loads(raw)
        op = req.get("op")
        pyqbdi = import_pyqbdi()
        if op == "info":
            handle_info(pyqbdi)
        elif op == "trace_shellcode":
            handle_trace_shellcode(pyqbdi, req)
        elif op == "trace_export":
            handle_trace_export(pyqbdi, req)
        elif op == "coverage":
            handle_coverage(pyqbdi, req)
        else:
            respond_err("INVALID_ARGUMENT", f"unknown QBDI operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
