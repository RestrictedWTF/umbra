import importlib.metadata
import json
import os
import sys
import traceback

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

try:
    import speakeasy
except Exception as exc:
    proto_out.write(
        json.dumps({"ok": False, "error": {"code": "not_supported", "message": f"Failed to import speakeasy: {exc}"}})
        + "\n"
    )
    proto_out.flush()
    sys.exit(0)


def speakeasy_version():
    try:
        return importlib.metadata.version("speakeasy-emulator")
    except Exception:
        return None


def bucket_report(raw_report, max_trace_entries):
    runs_summary = []
    api_calls = []
    file_access = []
    registry_access = []
    network_events = []
    memory_allocations = []
    other_events = []
    truncated = {
        "api_calls": False,
        "file_access": False,
        "registry_access": False,
        "network_events": False,
        "memory_allocations": False,
        "other_events": False,
        "strings": False,
    }

    def push(bucket, key, item):
        if len(bucket) >= max_trace_entries:
            truncated[key] = True
            return
        bucket.append(item)

    for run in raw_report.get("runs") or []:
        runs_summary.append({
            "type": run.get("type"),
            "name": run.get("name"),
            "start_address": run.get("start_address"),
            "instruction_count": run.get("instruction_count", 0),
            "api_call_count": run.get("api_call_count", 0),
            "return_value": run.get("return_value"),
            "error": run.get("error"),
        })
        for ev in run.get("events") or []:
            kind = str(ev.get("event") or "")
            if kind == "api":
                push(api_calls, "api_calls", ev)
            elif kind.startswith("file_") or kind.startswith("dir_"):
                push(file_access, "file_access", ev)
            elif kind.startswith("reg_"):
                push(registry_access, "registry_access", ev)
            elif kind.startswith("net_"):
                push(network_events, "network_events", ev)
            elif kind.startswith("mem_"):
                push(memory_allocations, "memory_allocations", ev)
            else:
                push(other_events, "other_events", ev)

    raw_strings = raw_report.get("strings") or {}
    in_mem = raw_strings.get("in_memory") or {}
    static_str = raw_strings.get("static") or {}
    ansi_mem = list(in_mem.get("ansi") or [])
    unicode_mem = list(in_mem.get("unicode") or [])
    if len(ansi_mem) > max_trace_entries or len(unicode_mem) > max_trace_entries:
        truncated["strings"] = True

    return {
        "speakeasy_version": speakeasy_version(),
        "report_version": raw_report.get("report_version"),
        "arch": raw_report.get("arch"),
        "file_type": raw_report.get("file_type"),
        "sha256": raw_report.get("sha256"),
        "image_base": raw_report.get("image_base"),
        "runtime_seconds": raw_report.get("emulation_total_runtime"),
        "errors": raw_report.get("errors") or [],
        "runs": runs_summary,
        "api_calls": api_calls,
        "file_access": file_access,
        "registry_access": registry_access,
        "network_events": network_events,
        "memory_allocations": memory_allocations,
        "other_events": other_events,
        "strings": {
            "in_memory_ansi": ansi_mem[:max_trace_entries],
            "in_memory_unicode": unicode_mem[:max_trace_entries],
            "static_ansi_count": len(static_str.get("ansi") or []),
            "static_unicode_count": len(static_str.get("unicode") or []),
        },
        "truncated": truncated,
    }


def make_emulator(args, force_disable_exports=False):
    max_api = int(args.get("max_api_count", 2000))
    timeout_s = int(args.get("emulation_timeout_secs", 15))
    cfg = speakeasy.SpeakeasyConfig().model_dump()
    cfg["limits"]["api_calls"] = max_api
    cfg["limits"]["api_loop_calls"] = min(max_api, 5000)
    cfg["limits"]["per_run_time"] = timeout_s
    cfg["limits"]["total_time"] = timeout_s
    cfg["runs"]["children"] = False
    if force_disable_exports:
        cfg["runs"]["exports"] = False
    elif "run_exports" in args:
        cfg["runs"]["exports"] = bool(args["run_exports"])
    if args.get("command_line"):
        cfg["process"]["command_line"] = str(args["command_line"])
    return speakeasy.Speakeasy(config=cfg)


def run_pe(args):
    path = args["path"]
    export_names = list(args.get("export_names") or [])
    se = make_emulator(args, force_disable_exports=bool(export_names))
    mod = se.load_module(path=path)
    if export_names:
        exports = {getattr(exp, "name", ""): exp for exp in (mod.get_exports() or [])}
        missing = [name for name in export_names if name not in exports]
        if missing:
            raise ValueError(f"Requested export(s) not found in '{path}': {missing}")
        se.run_module(mod)
        for name in export_names:
            exp = exports[name]
            rva = getattr(exp, "rva", None)
            if rva is not None:
                se.run_module(mod, entry_point=rva)
    else:
        se.run_module(mod)
    raw_report = json.loads(se.get_json_report())
    return bucket_report(raw_report, int(args.get("max_trace_entries", 200)))


def run_shellcode(args):
    se = make_emulator(args)
    arch = args["arch"]
    offset = int(args.get("offset", 0))
    if args.get("bytes") is not None:
        raw = bytes(args["bytes"])
        sc_addr = se.load_shellcode(data=raw, arch=arch)
    else:
        sc_addr = se.load_shellcode(fpath=args["path"], arch=arch)
    se.run_shellcode(sc_addr, offset=offset)
    raw_report = json.loads(se.get_json_report())
    out = bucket_report(raw_report, int(args.get("max_trace_entries", 200)))
    out["load_address"] = hex(sc_addr)
    return out


def main():
    raw_line = sys.stdin.readline()
    if not raw_line.strip():
        raise ValueError("Empty worker request")
    req = json.loads(raw_line)
    op = req.get("op")
    args = req.get("arguments") or {}
    if op == "emulate_pe":
        result = run_pe(args)
    elif op == "emulate_shellcode":
        result = run_shellcode(args)
    else:
        raise ValueError(f"Unknown Speakeasy operation '{op}'")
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
