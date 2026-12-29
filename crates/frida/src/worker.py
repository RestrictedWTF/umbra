import collections
import json
import os
import sys
import threading
import time

proto_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", newline="\n", buffering=1)

try:
    import frida
except Exception as exc:
    proto_out.write(json.dumps({"ready": False, "error": f"Failed to import frida: {exc}"}) + "\n")
    proto_out.flush()
    sys.exit(0)

RO_JS = """
rpc.exports = {
  modules: function () {
    return Process.enumerateModules().map(function (m) {
      return { name: m.name, base: m.base.toString(), size: m.size, path: m.path };
    });
  },
  exports: function (modName) {
    return Process.getModuleByName(modName).enumerateExports().map(function (e) {
      return { type: e.type, name: e.name, address: e.address.toString() };
    });
  },
  imports: function (modName) {
    return Process.getModuleByName(modName).enumerateImports().map(function (i) {
      return {
        type: i.type || null,
        name: i.name,
        module: i.module || null,
        address: i.address ? i.address.toString() : null,
        slot: i.slot ? i.slot.toString() : null
      };
    });
  },
  ranges: function (prot) {
    return Process.enumerateRanges(prot).map(function (r) {
      return {
        base: r.base.toString(),
        size: r.size,
        protection: r.protection,
        file: r.file ? { path: r.file.path, offset: r.file.offset, size: r.file.size } : null
      };
    });
  },
  readbytes: function (addr, size) {
    var raw = ptr(addr).readByteArray(size);
    if (raw === null) {
      throw new Error("Memory unreadable at " + addr);
    }
    return Array.from(new Uint8Array(raw));
  }
};
"""

MAX_EVENTS = 4096
MAX_DRAIN_BYTES = 1048576

state = {
    "device": frida.get_local_device(),
    "session": None,
    "pid": None,
    "spawned": False,
    "resumed": False,
    "ro_script": None,
    "user_script": None,
    "detached_reason": None,
    "events": collections.deque(),
    "dropped_events": 0,
    "lock": threading.Lock(),
}


def push_event(kind, payload=None, data=None):
    item = {"type": kind, "ts": round(time.time(), 6)}
    if payload is not None:
        item["payload"] = payload
    if data is not None:
        item["data_hex"] = bytes(data).hex()
    with state["lock"]:
        q = state["events"]
        if len(q) >= MAX_EVENTS:
            q.popleft()
            state["dropped_events"] += 1
        q.append(item)


def on_detached(reason, crash):
    state["detached_reason"] = str(reason)
    info = {"reason": str(reason)}
    if crash is not None:
        info["crash"] = str(crash)
    push_event("detached", payload=info)


def on_user_message(message, data):
    push_event(message.get("type", "message"), payload=message, data=data)


def on_output(pid, fd, data):
    if state["session"] is not None and pid == state["pid"] and data:
        raw = bytes(data)
        push_event(
            "output",
            payload={
                "fd": fd,
                "text": raw[:4096].decode("utf-8", errors="replace"),
                "truncated": len(raw) > 4096,
            },
        )


state["device"].on("output", on_output)


def require_session():
    sess = state["session"]
    if sess is None:
        raise ValueError("No active Frida session")
    raw_detached = getattr(sess, "is_detached", False)
    detached = raw_detached() if callable(raw_detached) else raw_detached
    if detached:
        reason = state["detached_reason"] or "session detached"
        raise RuntimeError(f"Frida target detached: {reason}")
    return sess


def ensure_ro():
    sess = require_session()
    if state["ro_script"] is None:
        sc = sess.create_script(RO_JS, name="umbra_readonly")
        sc.load()
        state["ro_script"] = sc
    return state["ro_script"]


def paginate(items, offset, limit):
    total = len(items)
    page = items[offset : offset + limit]
    return page, total, (offset + len(page)) < total


def apply_filter(items, needle, *keys):
    if not needle:
        return items
    q = needle.lower()
    out = []
    for item in items:
        for k in keys:
            val = item.get(k)
            if isinstance(val, str) and q in val.lower():
                out.append(item)
                break
    return out


def unload_script_ref(key):
    sc = state.get(key)
    state[key] = None
    if sc is not None:
        try:
            sc.unload()
        except Exception:
            pass


def handle_request(req):
    op = req.get("op")
    args = req.get("arguments") or {}
    dev = state["device"]

    if op == "ping":
        return {"frida_version": frida.__version__, "device": dev.id}

    if op == "processes":
        procs = [{"pid": p.pid, "name": p.name} for p in dev.enumerate_processes()]
        procs = apply_filter(procs, args.get("filter"), "name")
        procs.sort(key=lambda x: (x["name"].lower(), x["pid"]))
        page, total, trunc = paginate(procs, int(args.get("offset", 0)), int(args.get("limit", 100)))
        return {
            "frida_version": frida.__version__,
            "processes": page,
            "offset": int(args.get("offset", 0)),
            "limit": int(args.get("limit", 100)),
            "total": total,
            "truncated": trunc,
        }

    if op == "spawn":
        if state["session"] is not None:
            raise ValueError("Worker already owns a Frida session")
        program = args["program"]
        argv = [program] + list(args.get("args") or [])
        kw = {}
        if args.get("cwd"):
            kw["cwd"] = args["cwd"]
        if args.get("env"):
            kw["env"] = dict(args["env"])
        pid = dev.spawn(argv, stdio="pipe", **kw)
        try:
            sess = dev.attach(pid)
            sess.on("detached", on_detached)
            state["session"] = sess
            state["pid"] = pid
            state["spawned"] = True
            paused = bool(args.get("paused", True))
            if not paused:
                dev.resume(pid)
                state["resumed"] = True
            return {
                "pid": pid,
                "paused": paused,
                "frida_version": frida.__version__,
                "program": program,
            }
        except Exception:
            try:
                dev.kill(pid)
            except Exception:
                pass
            raise

    if op == "attach":
        if state["session"] is not None:
            raise ValueError("Worker already owns a Frida session")
        target = args["pid"] if args.get("pid") is not None else args["process_name"]
        sess = dev.attach(target)
        sess.on("detached", on_detached)
        state["session"] = sess
        resolved_pid = args.get("pid")
        if resolved_pid is None:
            for p in dev.enumerate_processes():
                if p.name.lower() == str(target).lower():
                    resolved_pid = p.pid
                    break
        state["pid"] = resolved_pid
        state["spawned"] = False
        state["resumed"] = True
        return {
            "pid": resolved_pid,
            "target": target,
            "frida_version": frida.__version__,
        }

    if op == "resume":
        require_session()
        if not state["spawned"]:
            raise ValueError("Only spawned Frida targets can be resumed")
        if state["resumed"]:
            return {"pid": state["pid"], "paused": False, "already_resumed": True}
        dev.resume(state["pid"])
        state["resumed"] = True
        return {"pid": state["pid"], "paused": False}

    if op == "detach":
        kill_target = bool(args.get("kill", False))
        pid = state["pid"]
        unload_script_ref("user_script")
        unload_script_ref("ro_script")
        sess = state["session"]
        state["session"] = None
        if sess is not None:
            try:
                sess.detach()
            except Exception:
                pass
        if kill_target and pid is not None:
            try:
                dev.kill(pid)
            except Exception:
                pass
        return {"detached": True, "pid": pid, "killed": kill_target}

    if op == "modules":
        ro = ensure_ro()
        items = apply_filter(ro.exports_sync.modules(), args.get("filter"), "name", "path")
        offset = int(args.get("offset", 0))
        limit = int(args.get("limit", 100))
        page, total, trunc = paginate(items, offset, limit)
        return {"modules": page, "offset": offset, "limit": limit, "total": total, "truncated": trunc}

    if op == "exports":
        ro = ensure_ro()
        mod_name = args["module_name"]
        items = apply_filter(ro.exports_sync.exports(mod_name), args.get("filter"), "name", "type")
        offset = int(args.get("offset", 0))
        limit = int(args.get("limit", 100))
        page, total, trunc = paginate(items, offset, limit)
        return {"module_name": mod_name, "exports": page, "offset": offset, "limit": limit, "total": total, "truncated": trunc}

    if op == "imports":
        ro = ensure_ro()
        mod_name = args["module_name"]
        items = apply_filter(ro.exports_sync.imports(mod_name), args.get("filter"), "name", "module")
        offset = int(args.get("offset", 0))
        limit = int(args.get("limit", 100))
        page, total, trunc = paginate(items, offset, limit)
        return {"module_name": mod_name, "imports": page, "offset": offset, "limit": limit, "total": total, "truncated": trunc}

    if op == "ranges":
        ro = ensure_ro()
        prot = args.get("protection", "---")
        items = ro.exports_sync.ranges(prot)
        offset = int(args.get("offset", 0))
        limit = int(args.get("limit", 100))
        page, total, trunc = paginate(items, offset, limit)
        return {"protection": prot, "ranges": page, "offset": offset, "limit": limit, "total": total, "truncated": trunc}

    if op == "read_bytes":
        ro = ensure_ro()
        raw = ro.exports_sync.readbytes(args["address"], int(args["size"]))
        data = [int(b) for b in raw]
        return {
            "address": args["address"],
            "size": len(data),
            "hex": bytes(data).hex(),
            "data": data,
        }

    if op == "load_script":
        sess = require_session()
        unload_script_ref("user_script")
        name = args.get("name") or "umbra_user"
        sc = sess.create_script(args["source"], name=name)
        sc.on("message", on_user_message)
        sc.load()
        state["user_script"] = sc
        return {"loaded": True, "name": name}

    if op == "unload_script":
        require_session()
        was_loaded = state["user_script"] is not None
        unload_script_ref("user_script")
        return {"unloaded": was_loaded}

    if op == "rpc_call":
        require_session()
        sc = state["user_script"]
        if sc is None:
            raise ValueError("No Frida script loaded; call instrumentation.frida.load_script first")
        method = args["method"]
        call_args = list(args.get("args") or [])
        fn = getattr(sc.exports_sync, method)
        result = fn(*call_args)
        return {"method": method, "result": result}

    if op == "events":
        if state["session"] is None:
            raise ValueError("No active Frida session")
        limit = int(args.get("limit", 100))
        batch = []
        used_bytes = 0
        with state["lock"]:
            q = state["events"]
            while q and len(batch) < limit:
                nxt = q[0]
                encoded_len = len(json.dumps(nxt)) + 2
                if batch and used_bytes + encoded_len > MAX_DRAIN_BYTES:
                    break
                batch.append(q.popleft())
                used_bytes += encoded_len
            remaining = len(q)
            dropped = state["dropped_events"]
            state["dropped_events"] = 0
        return {
            "events": batch,
            "count": len(batch),
            "remaining_events": remaining,
            "dropped_events": dropped,
            "truncated": remaining > 0,
        }

    raise ValueError(f"Unknown Frida worker op '{op}'")


proto_out.write(json.dumps({"ready": True, "frida_version": frida.__version__}) + "\n")
proto_out.flush()

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    req = None
    req_id = None
    try:
        req = json.loads(line)
        req_id = req.get("id")
        res = handle_request(req)
        resp = {"id": req_id, "ok": True, "result": res}
    except ValueError as exc:
        resp = {"id": req_id, "ok": False, "code": "INVALID_ARGUMENT", "message": str(exc)}
    except Exception as exc:
        resp = {"id": req_id, "ok": False, "code": "TARGET", "message": str(exc)}
    proto_out.write(json.dumps(resp) + "\n")
    proto_out.flush()
    if req_id is not None and isinstance(req, dict) and req.get("op") == "detach":
        break
