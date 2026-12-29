import json
import os
import platform
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


def import_memprocfs():
    try:
        import leechcorepyc
        import memprocfs
        return memprocfs, leechcorepyc
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"memprocfs Python package is not available: {exc}")
        sys.exit(0)


def build_device_target(req):
    if req.get("dump_path"):
        return os.path.abspath(req["dump_path"])
    return req["device"]


def open_vmm_or_leechcore(memprocfs, leechcorepyc, target, extra_args, allow_leechcore_fallback):
    args = ["-device", target, "-norefresh", "-waitinitialize"] + list(extra_args or [])
    try:
        vmm = memprocfs.Vmm(args)
        return vmm, None, None
    except Exception as vmm_exc:
        if allow_leechcore_fallback:
            try:
                lc = leechcorepyc.LeechCore(target)
                return None, lc, str(vmm_exc)
            except Exception as lc_exc:
                raise RuntimeError(f"MemProcFS VMM failed ({vmm_exc}); LeechCore fallback failed ({lc_exc})")
        raise RuntimeError(f"MemProcFS VMM initialization failed: {vmm_exc}")


def mem_model_name(memprocfs, val):
    mapping = {
        getattr(memprocfs, "MEMORYMODEL_X64", -1): "x64",
        getattr(memprocfs, "MEMORYMODEL_X86", -1): "x86",
        getattr(memprocfs, "MEMORYMODEL_X86PAE", -1): "x86pae",
        getattr(memprocfs, "MEMORYMODEL_ARM64", -1): "arm64",
        getattr(memprocfs, "MEMORYMODEL_NA", -1): "na",
    }
    return mapping.get(val, str(val))


def handle_info(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    base_info = {
        "memprocfs_version": getattr(memprocfs, "__version__", None),
        "python_version": platform.python_version(),
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "operations": ["info", "processes", "modules", "read_memory", "vfs_list", "vfs_read"],
    }
    if not target:
        base_info["source_opened"] = False
        respond_ok(base_info)
        return

    vmm, lc, vmm_note = open_vmm_or_leechcore(
        memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=True
    )
    if vmm is not None:
        try:
            major = vmm.get_config(memprocfs.OPT_CONFIG_VMM_VERSION_MAJOR)
            minor = vmm.get_config(memprocfs.OPT_CONFIG_VMM_VERSION_MINOR)
            rev = vmm.get_config(memprocfs.OPT_CONFIG_VMM_VERSION_REVISION)
            model = mem_model_name(memprocfs, vmm.get_config(memprocfs.OPT_CORE_MEMORYMODEL))
            max_addr = vmm.get_config(memprocfs.OPT_CORE_MAX_NATIVE_ADDRESS)
            win_maj = vmm.get_config(memprocfs.OPT_WIN_VERSION_MAJOR)
            win_min = vmm.get_config(memprocfs.OPT_WIN_VERSION_MINOR)
            win_bld = vmm.get_config(memprocfs.OPT_WIN_VERSION_BUILD)
            procs = vmm.process_list()
            base_info.update({
                "source_opened": True,
                "mode": "vmm",
                "os_detected": True,
                "vmm_version": f"{major}.{minor}.{rev}",
                "memory_model": model,
                "max_native_address": hex(int(max_addr)),
                "windows_version": f"{win_maj}.{win_min}.{win_bld}" if win_maj else None,
                "process_count": len(procs),
            })
            respond_ok(base_info)
            return
        finally:
            vmm.close()

    try:
        max_addr = int(getattr(lc, "maxaddr", 0) or 0)
        base_info.update({
            "source_opened": True,
            "mode": "physical_leechcore",
            "os_detected": False,
            "max_native_address": hex(max_addr),
            "vmm_note": vmm_note,
        })
        respond_ok(base_info)
    finally:
        lc.close()


def handle_processes(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    vmm, _, _ = open_vmm_or_leechcore(memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=False)
    flt = (req.get("filter") or "").strip().lower()
    include_term = bool(req.get("include_terminated", False))
    offset = int(req["offset"])
    limit = int(req["limit"])
    try:
        rows = []
        for p in vmm.process_list():
            state = int(getattr(p, "state", 0) or 0)
            if not include_term and state != 0:
                continue
            name = str(getattr(p, "name", "") or "")
            fullname = str(getattr(p, "fullname", "") or "")
            pid = int(getattr(p, "pid", 0))
            if flt and flt not in name.lower() and flt not in fullname.lower() and flt != str(pid):
                continue
            rows.append({
                "pid": pid,
                "ppid": int(getattr(p, "ppid", 0)),
                "name": name,
                "fullname": fullname or None,
                "state": state,
                "dtb": hex(int(getattr(p, "dtb", 0) or 0)),
                "peb": hex(int(getattr(p, "peb", 0) or 0)),
                "is_wow64": bool(getattr(p, "is_wow64", False)),
            })
        page = rows[offset:offset + limit]
        respond_ok({
            "total_processes": len(rows),
            "processes": page,
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(rows),
            "next_offset": offset + limit if offset + limit < len(rows) else None,
        })
    finally:
        vmm.close()


def handle_modules(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    vmm, _, _ = open_vmm_or_leechcore(memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=False)
    pid = req.get("pid")
    flt = (req.get("filter") or "").strip().lower()
    offset = int(req["offset"])
    limit = int(req["limit"])
    try:
        if pid is not None:
            proc = vmm.process(int(pid))
            raw_mods = proc.module_list()
        else:
            raw_mods = vmm.kernel.module_list() if hasattr(vmm, "kernel") else vmm.process(4).module_list()
        rows = []
        for m in raw_mods:
            name = str(getattr(m, "name", "") or "")
            fullname = str(getattr(m, "fullname", "") or "")
            if flt and flt not in name.lower() and flt not in fullname.lower():
                continue
            base = int(getattr(m, "base", 0) or 0)
            size = int(getattr(m, "image_size", getattr(m, "size", 0)) or 0)
            rows.append({
                "name": name,
                "fullname": fullname or None,
                "base": hex(base),
                "size": size,
                "entry": hex(int(getattr(m, "entry", 0) or 0)),
            })
        page = rows[offset:offset + limit]
        respond_ok({
            "pid": pid,
            "total_modules": len(rows),
            "modules": page,
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(rows),
            "next_offset": offset + limit if offset + limit < len(rows) else None,
        })
    finally:
        vmm.close()


def handle_read_memory(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    addr = int(req["address"])
    size = int(req["size"])
    pid = req.get("pid")
    allow_fallback = pid is None
    vmm, lc, vmm_note = open_vmm_or_leechcore(
        memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=allow_fallback
    )
    if vmm is not None:
        try:
            if pid is not None:
                data = bytes(vmm.process(int(pid)).memory.read(addr, size))
                mode = "virtual"
            else:
                data = bytes(vmm.memory.read(addr, size))
                mode = "physical_vmm"
            respond_ok({
                "mode": mode,
                "pid": pid,
                "address": hex(addr),
                "requested_size": size,
                "bytes_read": len(data),
                "hex": data.hex(),
            })
            return
        finally:
            vmm.close()

    try:
        aligned_start = addr & ~0xFFF
        aligned_end = ((addr + size) + 0xFFF) & ~0xFFF
        raw_pages = bytes(lc.read(aligned_start, aligned_end - aligned_start))
        offset = addr - aligned_start
        data = raw_pages[offset:offset + size]
        respond_ok({
            "mode": "physical_leechcore",
            "pid": None,
            "address": hex(addr),
            "requested_size": size,
            "bytes_read": len(data),
            "hex": data.hex(),
            "vmm_note": vmm_note,
        })
    finally:
        lc.close()


def handle_vfs_list(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    vmm, _, _ = open_vmm_or_leechcore(memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=False)
    vfs_path = req["path"]
    offset = int(req["offset"])
    limit = int(req["limit"])
    try:
        entries = vmm.vfs.list(vfs_path)
        items = []
        if isinstance(entries, dict):
            for name, meta in sorted(entries.items()):
                items.append({
                    "name": str(name),
                    "size": int(meta.get("size", 0)) if isinstance(meta, dict) else int(getattr(meta, "size", 0) or 0),
                    "is_dir": bool(meta.get("f_isdir", False)) if isinstance(meta, dict) else bool(getattr(meta, "is_dir", False)),
                })
        else:
            for e in entries:
                items.append({
                    "name": str(e),
                    "size": None,
                    "is_dir": None,
                })
        page = items[offset:offset + limit]
        respond_ok({
            "path": vfs_path,
            "total_entries": len(items),
            "entries": page,
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(items),
            "next_offset": offset + limit if offset + limit < len(items) else None,
        })
    finally:
        vmm.close()


def handle_vfs_read(memprocfs, leechcorepyc, req):
    target = build_device_target(req)
    vmm, _, _ = open_vmm_or_leechcore(memprocfs, leechcorepyc, target, req.get("extra_args"), allow_leechcore_fallback=False)
    vfs_path = req["path"]
    offset = int(req["offset"])
    size = int(req["size"])
    encoding = req["encoding"]
    try:
        data = bytes(vmm.vfs.read(vfs_path, size, offset))
        res = {
            "path": vfs_path,
            "offset": offset,
            "bytes_read": len(data),
            "encoding": encoding,
        }
        if encoding == "hex":
            res["hex"] = data.hex()
        else:
            res["text"] = data.decode("utf-8", errors="replace")
        respond_ok(res)
    finally:
        vmm.close()


def main():
    raw = sys.stdin.readline()
    if not raw:
        respond_err("BACKEND_ERROR", "empty request")
        return
    try:
        req = json.loads(raw)
        op = req.get("op")
        memprocfs, leechcorepyc = import_memprocfs()
        if op == "info":
            handle_info(memprocfs, leechcorepyc, req)
        elif op == "processes":
            handle_processes(memprocfs, leechcorepyc, req)
        elif op == "modules":
            handle_modules(memprocfs, leechcorepyc, req)
        elif op == "read_memory":
            handle_read_memory(memprocfs, leechcorepyc, req)
        elif op == "vfs_list":
            handle_vfs_list(memprocfs, leechcorepyc, req)
        elif op == "vfs_read":
            handle_vfs_read(memprocfs, leechcorepyc, req)
        else:
            respond_err("INVALID_ARGUMENT", f"unknown memprocfs operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
