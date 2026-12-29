import csv
import json
import os
import sys
import traceback
from collections import Counter
from datetime import datetime, timezone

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


def filetime_to_iso(ft):
    if not ft:
        return None
    try:
        unix_us = (int(ft) - 116444736000000000) / 10.0
        dt = datetime.fromtimestamp(unix_us / 1_000_000.0, tz=timezone.utc)
        return dt.isoformat()
    except Exception:
        return str(ft)


def detect_format(path, explicit):
    if explicit:
        fmt = str(explicit).strip().lower()
        if fmt in ("pml", "csv"):
            return fmt
        fail("invalid_argument", f"Unsupported source_format `{explicit}`; expected `pml` or `csv`")
    ext = os.path.splitext(path)[1].lower()
    if ext == ".csv":
        return "csv"
    return "pml"


def load_procmon_parser():
    try:
        import procmon_parser
        from procmon_parser.consts import get_error_message
        return procmon_parser, get_error_message
    except Exception as exc:
        fail(
            "not_supported",
            f"procmon-parser Python package is not installed in this interpreter: {exc}",
        )


def matches_filter(needle, value):
    if not needle:
        return True
    if value is None:
        return False
    return needle in str(value).lower()


def format_pml_event(ev, get_error_message, include_stack):
    csv_info = ev.get_compatible_csv_info()
    item = {
        "time_of_day": csv_info.get("Time of Day"),
        "date_and_time": csv_info.get("Date & Time"),
        "timestamp_utc": filetime_to_iso(getattr(ev, "date_filetime", None)),
        "process_name": csv_info.get("Process Name") or "",
        "pid": int(ev.process.pid),
        "parent_pid": int(getattr(ev.process, "parent_pid", 0) or 0),
        "tid": int(getattr(ev, "tid", 0) or 0),
        "event_class": csv_info.get("Event Class") or "",
        "category": csv_info.get("Category") or "",
        "operation": csv_info.get("Operation") or "",
        "path": csv_info.get("Path") or "",
        "result": csv_info.get("Result") or get_error_message(ev.result),
        "detail": csv_info.get("Detail") or "",
        "duration": csv_info.get("Duration") or "",
        "image_path": csv_info.get("Image Path") or "",
        "command_line": csv_info.get("Command Line") or "",
        "user": csv_info.get("User") or "",
        "integrity": csv_info.get("Integrity") or "",
    }
    if include_stack:
        item["stacktrace"] = [hex(int(addr)) for addr in (getattr(ev, "stacktrace", None) or [])]
    return item


def inspect_pml(req):
    procmon_parser, get_error_message = load_procmon_parser()
    path = req["path"]
    process_counts = Counter()
    process_meta = {}
    categories = Counter()
    operations = Counter()
    results = Counter()
    event_count = 0
    first_ft = None
    last_ft = None

    with open(path, "rb") as fh:
        reader = procmon_parser.ProcmonLogsReader(
            fh, should_get_stacktrace=False, should_get_details=False
        )
        sys_details = None
        try:
            sd = reader.system_details()
            if isinstance(sd, dict):
                sys_details = {str(k): str(v) for k, v in sd.items()}
        except Exception:
            sys_details = None

        skipped_events = 0
        for idx in range(len(reader)):
            try:
                ev = reader[idx]
            except Exception:
                skipped_events += 1
                continue
            event_count += 1
            ft = int(getattr(ev, "date_filetime", 0) or 0)
            if ft:
                if first_ft is None or ft < first_ft:
                    first_ft = ft
                if last_ft is None or ft > last_ft:
                    last_ft = ft

            proc = ev.process
            pid = int(proc.pid)
            pname = str(proc.process_name or "")
            pkey = (pid, pname)
            process_counts[pkey] += 1
            if pkey not in process_meta:
                process_meta[pkey] = {
                    "pid": pid,
                    "parent_pid": int(getattr(proc, "parent_pid", 0) or 0),
                    "process_name": pname,
                    "image_path": str(getattr(proc, "image_path", "") or ""),
                    "command_line": str(getattr(proc, "command_line", "") or ""),
                    "user": str(getattr(proc, "user", "") or ""),
                    "integrity": str(getattr(proc, "integrity", "") or ""),
                    "is_64bit": bool(getattr(proc, "is_process_64bit", True)),
                }

            ev_class = getattr(getattr(ev, "event_class", None), "csv_name", None) or str(
                getattr(ev, "event_class", "")
            )
            cat_name = str(getattr(ev, "category", "") or ev_class)
            categories[ev_class] += 1
            op_fn = getattr(ev, "_get_compatible_csv_operation_name", None)
            op_name = op_fn() if callable(op_fn) else str(getattr(ev, "operation", ""))
            operations[op_name] += 1
            res_name = str(get_error_message(ev.result) or ev.result)
            results[res_name] += 1

    processes = []
    for pkey, cnt in process_counts.most_common(100):
        row = dict(process_meta[pkey])
        row["event_count"] = cnt
        processes.append(row)

    return {
        "ok": True,
        "path": path,
        "source_format": "pml",
        "system_details": sys_details,
        "event_count": event_count,
        "skipped_events": skipped_events,
        "time_range": {
            "start_utc": filetime_to_iso(first_ft),
            "end_utc": filetime_to_iso(last_ft),
        },
        "process_count": len(process_counts),
        "processes": processes,
        "event_classes": dict(categories.most_common()),
        "top_operations": [{"operation": k, "count": v} for k, v in operations.most_common(25)],
        "top_results": [{"result": k, "count": v} for k, v in results.most_common(25)],
    }


def inspect_csv(req):
    path = req["path"]
    process_counts = Counter()
    event_classes = Counter()
    operations = Counter()
    results = Counter()
    event_count = 0
    first_time = None
    last_time = None

    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            event_count += 1
            tod = row.get("Time of Day") or row.get("Date & Time") or ""
            if tod:
                if first_time is None:
                    first_time = tod
                last_time = tod
            pname = row.get("Process Name") or ""
            pid_raw = row.get("PID") or "0"
            try:
                pid = int(pid_raw)
            except ValueError:
                pid = 0
            process_counts[(pid, pname)] += 1
            ev_class = row.get("Event Class") or row.get("Category") or "Unknown"
            event_classes[ev_class] += 1
            operations[row.get("Operation") or ""] += 1
            results[row.get("Result") or ""] += 1

    return {
        "ok": True,
        "path": path,
        "source_format": "csv",
        "system_details": None,
        "event_count": event_count,
        "skipped_events": 0,
        "time_range": {
            "start": first_time,
            "end": last_time,
        },
        "process_count": len(process_counts),
        "processes": [
            {"pid": pid, "process_name": pname, "event_count": cnt}
            for (pid, pname), cnt in process_counts.most_common(100)
        ],
        "event_classes": dict(event_classes.most_common()),
        "top_operations": [{"operation": k, "count": v} for k, v in operations.most_common(25)],
        "top_results": [{"result": k, "count": v} for k, v in results.most_common(25)],
    }


def query_pml_events(req):
    procmon_parser, get_error_message = load_procmon_parser()
    path = req["path"]
    proc_filter = (req.get("process_name") or "").strip().lower()
    pid_filter = req.get("pid")
    cat_filter = (req.get("category") or "").strip().lower()
    op_filter = (req.get("operation") or "").strip().lower()
    path_filter = (req.get("path_contains") or "").strip().lower()
    res_filter = (req.get("result") or "").strip().lower()
    include_stack = bool(req.get("include_stack", False))
    offset = int(req.get("offset", 0))
    limit = int(req.get("limit", 100))

    total_scanned = 0
    matched_total = 0
    items = []

    with open(path, "rb") as fh, open(path, "rb") as fh_nodetails:
        reader = procmon_parser.ProcmonLogsReader(
            fh, should_get_stacktrace=include_stack, should_get_details=True
        )
        reader_nodetails = procmon_parser.ProcmonLogsReader(
            fh_nodetails, should_get_stacktrace=include_stack, should_get_details=False
        )
        for ev_idx in range(len(reader)):
            try:
                ev = reader[ev_idx]
            except Exception:
                try:
                    ev = reader_nodetails[ev_idx]
                except Exception:
                    continue
            total_scanned += 1
            if pid_filter is not None and int(ev.process.pid) != int(pid_filter):
                continue
            if proc_filter and proc_filter not in str(ev.process.process_name or "").lower():
                continue
            if path_filter and path_filter not in str(getattr(ev, "path", "") or "").lower():
                continue

            if cat_filter:
                ev_class = getattr(getattr(ev, "event_class", None), "csv_name", "") or ""
                ev_cat = str(getattr(ev, "category", "") or "")
                if cat_filter not in ev_class.lower() and cat_filter not in ev_cat.lower():
                    continue

            if op_filter:
                op_fn = getattr(ev, "_get_compatible_csv_operation_name", None)
                op_name = op_fn() if callable(op_fn) else str(getattr(ev, "operation", ""))
                if op_filter not in op_name.lower():
                    continue

            if res_filter:
                res_name = str(get_error_message(ev.result) or ev.result)
                if res_filter not in res_name.lower():
                    continue

            idx = matched_total
            matched_total += 1
            if idx >= offset and len(items) < limit:
                items.append(format_pml_event(ev, get_error_message, include_stack))

    return {
        "ok": True,
        "path": path,
        "source_format": "pml",
        "total_scanned": total_scanned,
        "matched_total": matched_total,
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(items) < matched_total,
        "items": items,
    }


def query_csv_events(req):
    path = req["path"]
    proc_filter = (req.get("process_name") or "").strip().lower()
    pid_filter = req.get("pid")
    cat_filter = (req.get("category") or "").strip().lower()
    op_filter = (req.get("operation") or "").strip().lower()
    path_filter = (req.get("path_contains") or "").strip().lower()
    res_filter = (req.get("result") or "").strip().lower()
    offset = int(req.get("offset", 0))
    limit = int(req.get("limit", 100))

    total_scanned = 0
    matched_total = 0
    items = []

    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            total_scanned += 1
            pname = row.get("Process Name") or ""
            pid_raw = row.get("PID") or ""
            try:
                pid_val = int(pid_raw) if pid_raw != "" else None
            except ValueError:
                pid_val = None
            if pid_filter is not None and pid_val != int(pid_filter):
                continue
            if not matches_filter(proc_filter, pname):
                continue
            ev_class = row.get("Event Class") or ""
            ev_cat = row.get("Category") or ""
            if cat_filter and cat_filter not in ev_class.lower() and cat_filter not in ev_cat.lower():
                continue
            if not matches_filter(op_filter, row.get("Operation") or ""):
                continue
            if not matches_filter(path_filter, row.get("Path") or ""):
                continue
            if not matches_filter(res_filter, row.get("Result") or ""):
                continue

            idx = matched_total
            matched_total += 1
            if idx >= offset and len(items) < limit:
                items.append(
                    {
                        "time_of_day": row.get("Time of Day") or row.get("Date & Time"),
                        "process_name": pname,
                        "pid": pid_val,
                        "event_class": ev_class,
                        "category": ev_cat,
                        "operation": row.get("Operation") or "",
                        "path": row.get("Path") or "",
                        "result": row.get("Result") or "",
                        "detail": row.get("Detail") or "",
                        "command_line": row.get("Command Line") or "",
                    }
                )

    return {
        "ok": True,
        "path": path,
        "source_format": "csv",
        "total_scanned": total_scanned,
        "matched_total": matched_total,
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(items) < matched_total,
        "items": items,
    }


def main():
    req = globals().get("UMBRA_REQUEST")
    if not isinstance(req, dict):
        fail("target", "Missing UMBRA_REQUEST payload")

    op = req.get("op")
    fmt = detect_format(req["path"], req.get("source_format"))
    try:
        if op == "inspect":
            res = inspect_pml(req) if fmt == "pml" else inspect_csv(req)
        elif op == "events":
            res = query_pml_events(req) if fmt == "pml" else query_csv_events(req)
        else:
            fail("invalid_argument", f"Unknown Procmon worker operation: {op}")
    except SystemExit:
        raise
    except Exception as exc:
        fail("target", f"{exc}\n{traceback.format_exc(limit=4)}")

    proto_out.write(json.dumps(res) + "\n")
    proto_out.flush()


main()
