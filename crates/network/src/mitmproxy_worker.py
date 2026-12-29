import base64
import datetime
import json
import os
import sys


def _addr_str(conn):
    if conn is None:
        return None
    peer = getattr(conn, "peername", None) or getattr(conn, "address", None)
    if not peer:
        return None
    if isinstance(peer, (tuple, list)) and len(peer) >= 2:
        return f"{peer[0]}:{peer[1]}"
    return str(peer)


def _format_addr_obj(conn):
    if conn is None:
        return None
    peer = getattr(conn, "peername", None) or getattr(conn, "address", None)
    sni = getattr(conn, "sni", None)
    alpn = getattr(conn, "alpn", None)
    tls_version = getattr(conn, "tls_version", None)
    return {
        "address": _addr_str(conn),
        "sni": sni.decode("utf-8", "replace") if isinstance(sni, bytes) else sni,
        "alpn": alpn.decode("utf-8", "replace") if isinstance(alpn, bytes) else alpn,
        "tls_version": tls_version,
        "tls_established": getattr(conn, "tls_established", None),
    }


def _safe_len(obj):
    if obj is None:
        return 0
    raw = getattr(obj, "raw_content", None)
    if raw is not None:
        return len(raw)
    content = getattr(obj, "content", None)
    if content is not None:
        return len(content)
    return 0


def _flow_summary(index, flow):
    ftype = getattr(flow, "type", type(flow).__name__.lower())
    client = _addr_str(getattr(flow, "client_conn", None))
    server = _addr_str(getattr(flow, "server_conn", None))
    ts_start = getattr(flow, "timestamp_start", None)
    err = getattr(flow, "error", None)
    err_msg = getattr(err, "msg", str(err)) if err is not None else None
    entry = {
        "index": index,
        "id": getattr(flow, "id", None),
        "type": ftype,
        "timestamp_start": ts_start,
        "client_addr": client,
        "server_addr": server,
        "method": None,
        "url": None,
        "host": None,
        "path": None,
        "http_version": None,
        "status_code": None,
        "reason": None,
        "request_content_length": None,
        "response_content_length": None,
        "content_type": None,
        "duration_ms": None,
        "flow_error": err_msg,
    }
    if ftype == "http":
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        if req is not None:
            entry["method"] = getattr(req, "method", None)
            entry["url"] = getattr(req, "pretty_url", None) or getattr(req, "url", None)
            entry["host"] = getattr(req, "pretty_host", None) or getattr(req, "host", None)
            entry["path"] = getattr(req, "path", None)
            entry["http_version"] = getattr(req, "http_version", None)
            entry["request_content_length"] = _safe_len(req)
        if resp is not None:
            entry["status_code"] = getattr(resp, "status_code", None)
            entry["reason"] = getattr(resp, "reason", None)
            entry["response_content_length"] = _safe_len(resp)
            headers = getattr(resp, "headers", None)
            if headers is not None:
                entry["content_type"] = headers.get("content-type")
            t_req = getattr(req, "timestamp_start", None) if req is not None else None
            t_resp = getattr(resp, "timestamp_end", None)
            if t_req is not None and t_resp is not None and t_resp >= t_req:
                entry["duration_ms"] = round((t_resp - t_req) * 1000.0, 3)
    elif ftype in ("tcp", "udp"):
        msgs = getattr(flow, "messages", []) or []
        entry["request_content_length"] = sum(
            len(getattr(m, "content", b"") or b"") for m in msgs if getattr(m, "from_client", False)
        )
        entry["response_content_length"] = sum(
            len(getattr(m, "content", b"") or b"") for m in msgs if not getattr(m, "from_client", False)
        )
    elif ftype == "dns":
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        if req is not None:
            questions = getattr(req, "questions", None) or []
            if questions:
                entry["url"] = getattr(questions[0], "name", None)
                entry["method"] = getattr(questions[0], "type", None)
        if resp is not None:
            entry["status_code"] = getattr(resp, "response_code", None)
    return entry


def _decode_body(raw_bytes, max_bytes, include_hex):
    if raw_bytes is None:
        raw_bytes = b""
    truncated = len(raw_bytes) > max_bytes
    sliced = raw_bytes[:max_bytes]
    out = {
        "total_bytes": len(raw_bytes),
        "returned_bytes": len(sliced),
        "truncated": truncated,
        "text": sliced.decode("utf-8", errors="replace"),
    }
    if include_hex:
        out["hex"] = sliced.hex()
    return out


def _headers_list(headers):
    if headers is None:
        return []
    return [[str(k), str(v)] for k, v in headers.items(multi=True)]


def _read_matching_flows(flow_path, filt_str, flow_type):
    from mitmproxy import flowfilter
    from mitmproxy import io as mitm_io

    matcher = flowfilter.parse(filt_str) if filt_str else None
    matched = []
    with open(flow_path, "rb") as fp:
        reader = mitm_io.FlowReader(fp)
        for idx, flow in enumerate(reader.stream()):
            ftype = getattr(flow, "type", type(flow).__name__.lower())
            if flow_type != "all" and ftype != flow_type:
                continue
            if matcher is not None and not flowfilter.match(matcher, flow):
                continue
            matched.append((idx, flow))
    return matched


def _fallback_har(http_flows, mitmproxy_version):
    entries = []
    for flow in http_flows:
        req = flow.request
        resp = flow.response
        t_start = getattr(req, "timestamp_start", None) or getattr(flow, "timestamp_start", 0.0) or 0.0
        t_end = getattr(resp, "timestamp_end", None) if resp is not None else None
        total_ms = max(0.0, (t_end - t_start) * 1000.0) if (t_end is not None and t_end >= t_start) else 0.0
        started_iso = datetime.datetime.fromtimestamp(t_start, tz=datetime.timezone.utc).isoformat()
        req_content = getattr(req, "content", None) or b""
        req_headers = [{"name": str(k), "value": str(v)} for k, v in req.headers.items(multi=True)]
        req_query = [{"name": str(k), "value": str(v)} for k, v in req.query.items(multi=True)]
        req_obj = {
            "method": req.method,
            "url": req.pretty_url,
            "httpVersion": req.http_version,
            "cookies": [],
            "headers": req_headers,
            "queryString": req_query,
            "headersSize": -1,
            "bodySize": len(req_content),
        }
        if req_content:
            req_obj["postData"] = {
                "mimeType": req.headers.get("content-type", "application/octet-stream"),
                "text": req_content.decode("utf-8", errors="replace"),
            }
        if resp is not None:
            resp_content = getattr(resp, "content", None) or b""
            resp_headers = [{"name": str(k), "value": str(v)} for k, v in resp.headers.items(multi=True)]
            mime = resp.headers.get("content-type", "")
            content_entry = {
                "size": len(resp_content),
                "mimeType": mime,
            }
            if mime.startswith("text/") or "json" in mime or "xml" in mime or "javascript" in mime:
                content_entry["text"] = resp_content.decode("utf-8", errors="replace")
            else:
                content_entry["text"] = base64.b64encode(resp_content).decode("ascii")
                content_entry["encoding"] = "base64"
            resp_obj = {
                "status": resp.status_code,
                "statusText": resp.reason or "",
                "httpVersion": resp.http_version,
                "cookies": [],
                "headers": resp_headers,
                "content": content_entry,
                "redirectURL": resp.headers.get("location", ""),
                "headersSize": -1,
                "bodySize": len(resp_content),
            }
        else:
            resp_obj = {
                "status": 0,
                "statusText": "",
                "httpVersion": req.http_version,
                "cookies": [],
                "headers": [],
                "content": {"size": 0, "mimeType": ""},
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": 0,
            }
        entries.append(
            {
                "startedDateTime": started_iso,
                "time": round(total_ms, 3),
                "request": req_obj,
                "response": resp_obj,
                "cache": {},
                "timings": {"send": 0, "wait": round(total_ms, 3), "receive": 0},
            }
        )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "umbra-mitmproxy", "version": mitmproxy_version},
            "pages": [],
            "entries": entries,
        }
    }


def _handle(req):
    op = req["op"]
    if op == "info":
        import mitmproxy.version as mv

        return {
            "mitmproxy_version": getattr(mv, "VERSION", "unknown"),
            "python_version": sys.version.split()[0],
        }
    if op == "inspect_flows":
        matched = _read_matching_flows(
            req["flow_path"], req.get("filter"), req.get("flow_type", "all")
        )
        total = len(matched)
        offset = int(req.get("offset", 0))
        limit = int(req.get("limit", 50))
        sliced = matched[offset : offset + limit]
        return {
            "flow_path": req["flow_path"],
            "filter": req.get("filter"),
            "flow_type": req.get("flow_type", "all"),
            "offset": offset,
            "limit": limit,
            "total": total,
            "returned": len(sliced),
            "has_more": offset + len(sliced) < total,
            "flows": [_flow_summary(idx, flow) for idx, flow in sliced],
        }
    if op == "flow_detail":
        from mitmproxy import io as mitm_io

        flow_path = req["flow_path"]
        target_id = req.get("flow_id")
        target_index = req.get("index")
        max_body = int(req.get("max_body_bytes", 16384))
        include_hex = bool(req.get("include_hex", False))
        found_idx = None
        found_flow = None
        with open(flow_path, "rb") as fp:
            reader = mitm_io.FlowReader(fp)
            for idx, flow in enumerate(reader.stream()):
                if target_index is not None and idx == int(target_index):
                    found_idx = idx
                    found_flow = flow
                    break
                if target_id is not None and getattr(flow, "id", None) == target_id:
                    found_idx = idx
                    found_flow = flow
                    break
        if found_flow is None:
            raise KeyError("flow not found")
        summary = _flow_summary(found_idx, found_flow)
        summary["client_conn"] = _format_addr_obj(getattr(found_flow, "client_conn", None))
        summary["server_conn"] = _format_addr_obj(getattr(found_flow, "server_conn", None))
        ftype = summary["type"]
        if ftype == "http":
            http_req = getattr(found_flow, "request", None)
            http_resp = getattr(found_flow, "response", None)
            if http_req is not None:
                req_raw = getattr(http_req, "content", None)
                if req_raw is None:
                    req_raw = getattr(http_req, "raw_content", None)
                summary["request"] = {
                    "method": getattr(http_req, "method", None),
                    "scheme": getattr(http_req, "scheme", None),
                    "host": getattr(http_req, "pretty_host", None) or getattr(http_req, "host", None),
                    "port": getattr(http_req, "port", None),
                    "path": getattr(http_req, "path", None),
                    "url": getattr(http_req, "pretty_url", None) or getattr(http_req, "url", None),
                    "http_version": getattr(http_req, "http_version", None),
                    "query": [[str(k), str(v)] for k, v in http_req.query.items(multi=True)],
                    "headers": _headers_list(getattr(http_req, "headers", None)),
                    "body": _decode_body(req_raw, max_body, include_hex),
                }
            else:
                summary["request"] = None
            if http_resp is not None:
                resp_raw = getattr(http_resp, "content", None)
                if resp_raw is None:
                    resp_raw = getattr(http_resp, "raw_content", None)
                summary["response"] = {
                    "status_code": getattr(http_resp, "status_code", None),
                    "reason": getattr(http_resp, "reason", None),
                    "http_version": getattr(http_resp, "http_version", None),
                    "headers": _headers_list(getattr(http_resp, "headers", None)),
                    "body": _decode_body(resp_raw, max_body, include_hex),
                }
            else:
                summary["response"] = None
        elif ftype in ("tcp", "udp"):
            msgs = getattr(found_flow, "messages", []) or []
            out_msgs = []
            for m in msgs[:200]:
                out_msgs.append(
                    {
                        "from_client": bool(getattr(m, "from_client", False)),
                        "timestamp": getattr(m, "timestamp", None),
                        "body": _decode_body(getattr(m, "content", b""), max_body, include_hex),
                    }
                )
            summary["messages"] = out_msgs
        return summary
    if op == "export_har":
        import mitmproxy.version as mv

        matched = _read_matching_flows(req["flow_path"], req.get("filter"), "http")
        http_flows = [flow for _, flow in matched]
        version_str = getattr(mv, "VERSION", "unknown")
        har_dict = None
        try:
            from mitmproxy.addons.savehar import SaveHar

            har_dict = SaveHar().make_har(http_flows)
        except Exception:
            har_dict = _fallback_har(http_flows, version_str)
        output_path = req["output_path"]
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fp:
            json.dump(har_dict, fp, indent=2)
        return {
            "flow_path": req["flow_path"],
            "output_path": output_path,
            "exported_flows": len(http_flows),
            "file_size_bytes": os.path.getsize(output_path),
        }
    raise ValueError(f"unsupported mitmproxy worker operation: {op}")


def main():
    raw = sys.stdin.readline()
    try:
        req = json.loads(raw)
        result = _handle(req)
        sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    except Exception as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n"
        )
    sys.stdout.flush()


if __name__ == "__main__":
    main()
