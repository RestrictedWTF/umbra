import importlib.metadata
import json
import os
import sys
import tempfile
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

try:
    import qiling
    from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
except Exception as exc:
    proto_out.write(
        json.dumps({"ok": False, "error": {"code": "not_supported", "message": f"Failed to import qiling: {exc}"}})
        + "\n"
    )
    proto_out.flush()
    sys.exit(0)


ARCH_MAP = {
    "x86": QL_ARCH.X86,
    "x64": QL_ARCH.X8664,
    "arm": QL_ARCH.ARM,
    "arm64": QL_ARCH.ARM64,
    "mips": QL_ARCH.MIPS,
    "riscv32": QL_ARCH.RISCV,
    "riscv64": QL_ARCH.RISCV64,
}

OS_MAP = {
    "linux": QL_OS.LINUX,
    "windows": QL_OS.WINDOWS,
    "macos": QL_OS.MACOS,
    "freebsd": QL_OS.FREEBSD,
    "dos": QL_OS.DOS,
    "uefi": QL_OS.UEFI,
}


def qiling_version():
    try:
        return importlib.metadata.version("qiling")
    except Exception:
        return None


def serialize_regs(ql):
    out = {}
    try:
        saved = ql.arch.regs.save()
        for k, v in saved.items():
            if isinstance(v, int):
                out[k] = hex(v)
    except Exception:
        pass
    return out


def run_qiling_instance(ql, count, timeout_secs, max_trace_entries):
    trace = []
    truncated = False
    executed = 0

    def hook_code(_ql, address, size):
        nonlocal executed, truncated
        executed += 1
        if len(trace) < max_trace_entries:
            trace.append({"address": hex(address), "size": size})
        else:
            truncated = True

    handle = ql.hook_code(hook_code)
    error = None
    try:
        ql.run(count=int(count), timeout=int(timeout_secs) * 1000)
    except Exception as exc:
        error = str(exc)
    finally:
        try:
            ql.hook_del(handle)
        except Exception:
            pass

    return {
        "qiling_version": qiling_version(),
        "instructions_executed": executed,
        "pc": hex(ql.arch.regs.arch_pc),
        "registers": serialize_regs(ql),
        "trace": trace,
        "trace_truncated": truncated,
        "emulation_error": error,
    }


def op_emulate_shellcode(args):
    arch_key = args["arch"]
    os_key = args["ostype"]
    if arch_key not in ARCH_MAP:
        raise ValueError(f"Unsupported Qiling arch '{arch_key}'")
    if os_key not in OS_MAP:
        raise ValueError(f"Unsupported Qiling ostype '{os_key}'")

    if args.get("bytes") is not None:
        code = bytes(args["bytes"])
    else:
        with open(args["path"], "rb") as handle:
            code = handle.read()

    explicit_rootfs = args.get("rootfs")
    count = int(args.get("max_instructions", 10000))
    timeout_s = int(args.get("emulation_timeout_secs", 15))
    max_trace = int(args.get("max_trace_entries", 200))

    if explicit_rootfs:
        ql = qiling.Qiling(
            code=code,
            rootfs=explicit_rootfs,
            archtype=ARCH_MAP[arch_key],
            ostype=OS_MAP[os_key],
            verbose=QL_VERBOSE.OFF,
        )
        res = run_qiling_instance(ql, count, timeout_s, max_trace)
    else:
        with tempfile.TemporaryDirectory(prefix="umbra-ql-") as tmp:
            ql = qiling.Qiling(
                code=code,
                rootfs=tmp,
                archtype=ARCH_MAP[arch_key],
                ostype=OS_MAP[os_key],
                verbose=QL_VERBOSE.OFF,
            )
            res = run_qiling_instance(ql, count, timeout_s, max_trace)

    res["arch"] = arch_key
    res["ostype"] = os_key
    res["mode"] = "shellcode"
    return res


def op_emulate_binary(args):
    path = args["path"]
    explicit_rootfs = args.get("rootfs")
    argv = [path, *[str(a) for a in (args.get("argv") or [])]]
    env = {str(k): str(v) for k, v in (args.get("env") or {}).items()}
    count = int(args.get("max_instructions", 100000))
    timeout_s = int(args.get("emulation_timeout_secs", 15))
    max_trace = int(args.get("max_trace_entries", 200))

    if explicit_rootfs:
        ql = qiling.Qiling(
            argv=argv,
            rootfs=explicit_rootfs,
            env=env,
            verbose=QL_VERBOSE.OFF,
        )
        res = run_qiling_instance(ql, count, timeout_s, max_trace)
    else:
        with tempfile.TemporaryDirectory(prefix="umbra-ql-") as tmp:
            ql = qiling.Qiling(
                argv=argv,
                rootfs=tmp,
                env=env,
                verbose=QL_VERBOSE.OFF,
            )
            res = run_qiling_instance(ql, count, timeout_s, max_trace)

    res["path"] = path
    res["mode"] = "binary"
    return res


HANDLERS = {
    "emulate_shellcode": op_emulate_shellcode,
    "emulate_binary": op_emulate_binary,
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
        raise ValueError(f"Unknown Qiling operation '{op}'")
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
