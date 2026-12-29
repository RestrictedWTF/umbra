import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_RESP_BYTES = 4 * 1024 * 1024


def _ssl_context(verify_tls):
    if verify_tls:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request_bytes(url, method="GET", data=None, headers=None, timeout_s=15.0, verify_tls=True, max_bytes=MAX_RESP_BYTES):
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    ctx = _ssl_context(verify_tls)
    try:
        with urllib.request.urlopen(request, timeout=timeout_s, context=ctx) as resp:
            status_code = resp.getcode()
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"CAPE HTTP response exceeded {max_bytes} byte limit")
            return status_code, raw
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", "replace")
        raise RuntimeError(f"CAPE HTTP {exc.code}: {body.strip() or exc.reason}")


def _request_json(url, method="GET", data=None, headers=None, timeout_s=15.0, verify_tls=True, max_bytes=MAX_RESP_BYTES):
    status_code, raw = _request_bytes(
        url,
        method=method,
        data=data,
        headers=headers,
        timeout_s=timeout_s,
        verify_tls=verify_tls,
        max_bytes=max_bytes,
    )
    return status_code, json.loads(raw.decode("utf-8"))


def _build_multipart(field_name, filename, file_bytes, fields):
    boundary = f"----UmbraBoundary{uuid.uuid4().hex}"
    chunks = []
    for k, v in fields:
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    safe_name = os.path.basename(filename).replace('"', "_")
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return boundary, b"".join(chunks)


def _handle(req):
    op = req["op"]
    base_url = req["base_url"].rstrip("/")
    token = req.get("api_token")
    verify_tls = bool(req.get("verify_tls", True))
    timeout_s = max(1.0, float(req.get("timeout_ms", 15000)) / 1000.0)
    auth_headers = {"Authorization": f"Token {token}"} if token else {}

    if op == "status":
        status_code, data = _request_json(
            f"{base_url}/apiv2/cuckoo/status/",
            headers=auth_headers,
            timeout_s=timeout_s,
            verify_tls=verify_tls,
        )
        return {"http_status": status_code, "base_url": base_url, "status": data}

    if op == "task_status":
        task_id = req.get("task_id")
        sha256 = req.get("sha256")
        if task_id is not None:
            endpoint = f"{base_url}/apiv2/tasks/view/{int(task_id)}/"
        else:
            endpoint = f"{base_url}/apiv2/tasks/search/sha256/{urllib.parse.quote(str(sha256), safe='')}/"
        status_code, data = _request_json(
            endpoint,
            headers=auth_headers,
            timeout_s=timeout_s,
            verify_tls=verify_tls,
        )
        return {"http_status": status_code, "base_url": base_url, "result": data}

    if op == "get_report":
        task_id = int(req["task_id"])
        status_code, data = _request_json(
            f"{base_url}/apiv2/tasks/get/report/{task_id}/json/",
            headers=auth_headers,
            timeout_s=timeout_s,
            verify_tls=verify_tls,
            max_bytes=MAX_REPORT_BYTES,
        )
        return {"http_status": status_code, "task_id": task_id, "report": data}

    if op == "submit_file":
        file_path = req["file_path"]
        with open(file_path, "rb") as fp:
            file_bytes = fp.read()
        fields = []
        for key in ("package", "machine", "options", "tags"):
            val = req.get(key)
            if val:
                fields.append((key, str(val)))
        if req.get("task_timeout") is not None:
            fields.append(("timeout", str(int(req["task_timeout"]))))
        if req.get("memory"):
            fields.append(("memory", "1"))
        if req.get("enforce_timeout"):
            fields.append(("enforce_timeout", "1"))
        boundary, body = _build_multipart("file", file_path, file_bytes, fields)
        headers = dict(auth_headers)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        headers["Content-Length"] = str(len(body))
        status_code, data = _request_json(
            f"{base_url}/apiv2/tasks/create/file/",
            method="POST",
            data=body,
            headers=headers,
            timeout_s=timeout_s,
            verify_tls=verify_tls,
        )
        return {"http_status": status_code, "base_url": base_url, "submission": data}

    if op == "submit_url":
        fields = [("url", req["url"])]
        for key in ("machine", "options", "tags"):
            val = req.get(key)
            if val:
                fields.append((key, str(val)))
        if req.get("task_timeout") is not None:
            fields.append(("timeout", str(int(req["task_timeout"]))))
        body = urllib.parse.urlencode(fields).encode("utf-8")
        headers = dict(auth_headers)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        status_code, data = _request_json(
            f"{base_url}/apiv2/tasks/create/url/",
            method="POST",
            data=body,
            headers=headers,
            timeout_s=timeout_s,
            verify_tls=verify_tls,
        )
        return {"http_status": status_code, "base_url": base_url, "submission": data}

    raise ValueError(f"unsupported CAPE worker op: {op}")


def main():
    raw = sys.stdin.readline()
    try:
        req = json.loads(raw)
        result = _handle(req)
        sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    except Exception as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error_msg": f"{type(exc).__name__}: {exc}"}) + "\n"
        )
    sys.stdout.flush()


if __name__ == "__main__":
    main()
