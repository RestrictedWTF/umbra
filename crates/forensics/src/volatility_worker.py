import gc
import json
import os
import pathlib
import platform
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


def import_vol3():
    try:
        import volatility3.framework as fw
        import volatility3.framework.automagic as automagic
        import volatility3.framework.constants as constants
        import volatility3.framework.contexts as contexts
        import volatility3.framework.plugins as fw_plugins
        import volatility3.plugins as plugins_pkg
        return fw, automagic, constants, contexts, fw_plugins, plugins_pkg
    except Exception as exc:
        respond_err("NOT_SUPPORTED", f"volatility3 Python package is not available: {exc}")
        sys.exit(0)


def build_symbol_paths(constants, symbol_dirs):
    paths = list(constants.SYMBOL_BASEPATHS) if hasattr(constants, "SYMBOL_BASEPATHS") else []
    for d in symbol_dirs or []:
        abs_d = os.path.abspath(d)
        if abs_d not in paths:
            paths.append(abs_d)
    if symbol_dirs and hasattr(constants, "SYMBOL_BASEPATHS"):
        constants.SYMBOL_BASEPATHS = paths
    return paths


def serialize_cell(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    tname = type(value).__name__
    if "NotApplicableValue" in tname:
        return None
    if "UnreadableValue" in tname or "UnparsableValue" in tname:
        return "<unreadable>"
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def handle_info(req):
    fw, _, constants, _, _, plugins_pkg = import_vol3()
    sym_paths = build_symbol_paths(constants, req.get("symbol_dirs"))
    fw.import_files(plugins_pkg, True)
    plist = fw.list_plugins()
    respond_ok({
        "volatility3_version": getattr(constants, "PACKAGE_VERSION", "unknown"),
        "python_version": platform.python_version(),
        "os": platform.system().lower(),
        "plugin_count": len(plist),
        "symbol_paths": sym_paths,
        "operations": ["info", "plugins", "run_plugin"],
    })


def handle_plugins(req):
    fw, _, _, _, _, plugins_pkg = import_vol3()
    fw.import_files(plugins_pkg, True)
    plist = fw.list_plugins()
    os_filter = (req.get("os_filter") or "all").strip().lower()
    query = (req.get("query") or "").strip().lower()
    offset = int(req["offset"])
    limit = int(req["limit"])

    items = []
    for name in sorted(plist.keys()):
        cls = plist[name]
        lower_name = name.lower()
        if lower_name.startswith("windows."):
            os_tag = "windows"
        elif lower_name.startswith("linux."):
            os_tag = "linux"
        elif lower_name.startswith("mac."):
            os_tag = "mac"
        else:
            os_tag = "other"
        if os_filter != "all" and os_tag != os_filter:
            continue
        doc = " ".join((getattr(cls, "__doc__", "") or "").split())
        if query and query not in lower_name and query not in doc.lower():
            continue
        items.append({
            "name": name,
            "os": os_tag,
            "description": doc[:240],
        })

    page = items[offset:offset + limit]
    respond_ok({
        "os_filter": os_filter,
        "total_matched": len(items),
        "plugins": page,
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < len(items),
        "next_offset": offset + limit if offset + limit < len(items) else None,
    })


def close_context_layers(ctx):
    try:
        layers = getattr(ctx, "layers", None)
        if layers is not None:
            for lname in list(layers.keys()):
                layer = layers.get(lname)
                if layer is not None and hasattr(layer, "destroy"):
                    try:
                        layer.destroy()
                    except Exception:
                        pass
    except Exception:
        pass
    gc.collect()


def handle_run_plugin(req):
    fw, automagic, constants, contexts, fw_plugins, plugins_pkg = import_vol3()
    build_symbol_paths(constants, req.get("symbol_dirs"))
    fw.import_files(plugins_pkg, True)
    plist = fw.list_plugins()

    plugin_name = req["plugin"]
    if plugin_name not in plist:
        raise LookupError(f"Volatility 3 plugin '{plugin_name}' not found")

    image_path = os.path.abspath(req["image_path"])
    offset = int(req["offset"])
    limit = int(req["limit"])

    ctx = contexts.Context()
    try:
        ctx.config["automagic.LayerStacker.single_location"] = pathlib.Path(image_path).as_uri()
        for k, v in (req.get("plugin_args") or {}).items():
            ctx.config[f"plugins.{plugin_name}.{k}"] = v
        available_am = automagic.available(ctx)
        pl_cls = plist[plugin_name]
        constructed = fw_plugins.construct_plugin(ctx, available_am, pl_cls, "plugins", None, None)
        grid = constructed.run()
        cols = [c.name for c in grid.columns]
        all_rows = []

        def visitor(node, acc):
            entry = {}
            for col_name, val in zip(cols, node.values):
                entry[col_name] = serialize_cell(val)
            acc.append(entry)
            return acc

        grid.populate(visitor, all_rows)
        page = all_rows[offset:offset + limit]
        respond_ok({
            "plugin": plugin_name,
            "image_path": image_path,
            "columns": cols,
            "total_rows": len(all_rows),
            "rows": page,
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(all_rows),
            "next_offset": offset + limit if offset + limit < len(all_rows) else None,
        })
    finally:
        close_context_layers(ctx)


def main():
    raw = sys.stdin.readline()
    if not raw:
        respond_err("BACKEND_ERROR", "empty request")
        return
    try:
        req = json.loads(raw)
        op = req.get("op")
        if op == "info":
            handle_info(req)
        elif op == "plugins":
            handle_plugins(req)
        elif op == "run_plugin":
            handle_run_plugin(req)
        else:
            respond_err("INVALID_ARGUMENT", f"unknown volatility operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
