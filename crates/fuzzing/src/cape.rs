use crate::catalogue::{
    CapeExtractIocsArgs, CapeGetReportArgs, CapeInspectReportArgs, CapeStatusArgs,
    CapeSubmitFileArgs, CapeSubmitUrlArgs, CapeTaskStatusArgs, MAX_CAPE_LIMIT, MAX_IOC_LIMIT,
};
use crate::winafl::validate_timeout_ms;
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_cape_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("cape_worker.py");
const MAX_REPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WORKER_STDOUT_BYTES: usize = 36 * 1024 * 1024;
const MAX_ERR_BYTES: usize = 32 * 1024;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn validate_no_ctrl(value: &str, label: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be non-empty without NUL or newline characters"),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_http_url(raw: &str, label: &str) -> Result<String> {
    let clean = validate_no_ctrl(raw, label)?;
    let lower = clean.to_ascii_lowercase();
    if (!lower.starts_with("http://") && !lower.starts_with("https://"))
        || clean.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be an http:// or https:// URL without whitespace"),
        });
    }
    Ok(clean.trim_end_matches('/').to_string())
}

fn resolve_base_url(explicit: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_http_url(raw, "base_url");
    }
    if let Some(raw) = std::env::var_os("UMBRA_CAPE_URL") {
        let s = raw.to_string_lossy().into_owned();
        if !s.trim().is_empty() {
            return validate_http_url(&s, "UMBRA_CAPE_URL");
        }
    }
    Err(DebugError::NotSupported {
        message: "CAPEv2 base_url not configured. Pass `base_url` or set UMBRA_CAPE_URL."
            .to_string(),
    })
}

fn resolve_api_token(explicit: Option<&str>) -> Option<String> {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("UMBRA_CAPE_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_python(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "fuzzing.cape Python executable not found at '{}'",
                    p.display()
                ),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os("UMBRA_CAPE_PYTHON") {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("UMBRA_CAPE_PYTHON points to missing file '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    for candidate in if cfg!(windows) {
        ["python.exe", "python3.exe"].as_slice()
    } else {
        ["python3", "python"].as_slice()
    } {
        if let Some(found) = find_in_path(candidate) {
            return Ok(found);
        }
    }
    Err(DebugError::NotSupported {
        message: "Python executable not found for fuzzing.cape HTTP client".to_string(),
    })
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < cap {
            let take = n.min(cap - out.len());
            out.extend_from_slice(&buf[..take]);
        }
    }
    Ok(out)
}

async fn run_python_worker(python: &Path, request: Value, timeout: Duration) -> Result<Value> {
    let mut cmd = Command::new(python);
    cmd.arg("-u")
        .arg("-c")
        .arg(WORKER_BOOTSTRAP)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("failed to launch fuzzing.cape Python worker: {e}"),
    })?;
    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Com {
        message: "missing stdin pipe for fuzzing.cape worker".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Com {
        message: "missing stdout pipe for fuzzing.cape worker".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Com {
        message: "missing stderr pipe for fuzzing.cape worker".to_string(),
    })?;
    let out_task = tokio::spawn(read_capped(stdout, MAX_WORKER_STDOUT_BYTES));
    let err_task = tokio::spawn(read_capped(stderr, MAX_ERR_BYTES));
    let script_line = serde_json::to_string(&WORKER_SCRIPT)?;
    let req_line = serde_json::to_string(&request)?;
    let write_res = async {
        stdin.write_all(script_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.write_all(req_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        drop(stdin);
        Ok::<(), std::io::Error>(())
    }
    .await;
    if let Err(e) = write_res {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(DebugError::Com {
            message: format!("failed writing to fuzzing.cape worker stdin: {e}"),
        });
    }
    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Com {
            message: format!("error waiting for fuzzing.cape worker: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(DebugError::Timeout);
        }
    };
    let out_bytes = out_task.await.map_err(|e| DebugError::Com {
        message: format!("fuzzing.cape stdout task failed: {e}"),
    })??;
    let err_bytes = err_task.await.map_err(|e| DebugError::Com {
        message: format!("fuzzing.cape stderr task failed: {e}"),
    })??;
    let out_str = String::from_utf8_lossy(&out_bytes);
    let err_str = String::from_utf8_lossy(&err_bytes);
    let last_line = out_str
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| DebugError::Com {
            message: format!(
                "fuzzing.cape worker produced no output (exit {:?}): {}",
                status.code(),
                err_str.trim()
            ),
        })?;
    let envelope: Value = serde_json::from_str(last_line).map_err(|e| DebugError::Com {
        message: format!("invalid JSON from fuzzing.cape worker: {e}"),
    })?;
    if envelope.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = envelope
            .get("error_msg")
            .and_then(Value::as_str)
            .unwrap_or("unknown fuzzing.cape HTTP failure");
        return Err(DebugError::Com {
            message: msg.to_string(),
        });
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

fn load_report_json(report_path: &str) -> Result<(PathBuf, Value)> {
    let clean = validate_no_ctrl(report_path, "report_path")?;
    let path = PathBuf::from(&clean);
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("report_path not found: '{}'", path.display()),
        });
    }
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_REPORT_FILE_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "report_path '{}' exceeds {} byte limit",
                path.display(),
                MAX_REPORT_FILE_BYTES
            ),
        });
    }
    let text = std::fs::read_to_string(&path)?;
    let parsed: Value = serde_json::from_str(&text).map_err(|e| DebugError::InvalidParameter {
        message: format!("invalid JSON in CAPEv2 report '{}': {e}", path.display()),
    })?;
    Ok((path, parsed))
}

pub fn summarize_cape_report(
    report: &Value,
    signature_limit: usize,
    process_limit: usize,
) -> Value {
    let info = &report["info"];
    let target_file = &report["target"]["file"];
    let detections = report["detections"]
        .as_array()
        .or_else(|| report["info"]["detections"].as_array())
        .cloned()
        .unwrap_or_default();

    let all_sigs = report["signatures"].as_array();
    let total_sigs = all_sigs.map(|v| v.len()).unwrap_or(0);
    let mut signatures = Vec::new();
    let mut ttps = BTreeSet::new();
    if let Some(arr) = all_sigs {
        for sig in arr {
            if let Some(t_arr) = sig.get("ttps").and_then(Value::as_array) {
                for t in t_arr {
                    if let Some(id) = t.get("ttp").and_then(Value::as_str).or_else(|| t.as_str()) {
                        ttps.insert(id.to_string());
                    }
                }
            }
            if signatures.len() < signature_limit {
                signatures.push(json!({
                    "name": sig.get("name").cloned().unwrap_or(Value::Null),
                    "severity": sig.get("severity").cloned().unwrap_or(Value::Null),
                    "description": sig.get("description").cloned().unwrap_or(Value::Null),
                    "confidence": sig.get("confidence").cloned().unwrap_or(Value::Null),
                }));
            }
        }
    }

    let raw_procs = report["behavior"]["processes"].as_array();
    let total_procs = raw_procs.map(|v| v.len()).unwrap_or(0);
    let mut processes = Vec::new();
    if let Some(arr) = raw_procs {
        for p in arr.iter().take(process_limit) {
            processes.push(json!({
                "process_id": p.get("process_id").or_else(|| p.get("pid")).cloned().unwrap_or(Value::Null),
                "parent_id": p.get("parent_id").or_else(|| p.get("ppid")).cloned().unwrap_or(Value::Null),
                "process_name": p.get("process_name").or_else(|| p.get("name")).cloned().unwrap_or(Value::Null),
                "command_line": p.get("command_line").or_else(|| p.get("environ").and_then(|e| e.get("CommandLine"))).cloned().unwrap_or(Value::Null),
                "module_path": p.get("module_path").cloned().unwrap_or(Value::Null),
            }));
        }
    }

    let network = &report["network"];
    let counts = json!({
        "signatures": total_sigs,
        "processes": total_procs,
        "dropped": report["dropped"].as_array().map(|v| v.len()).unwrap_or(0),
        "domains": network["domains"].as_array().map(|v| v.len()).unwrap_or(0),
        "hosts": network["hosts"].as_array().map(|v| v.len()).unwrap_or(0),
        "http": network["http"].as_array().map(|v| v.len()).unwrap_or(0),
        "dns": network["dns"].as_array().map(|v| v.len()).unwrap_or(0),
    });

    let target_summary = json!({
        "category": report["target"].get("category").cloned().unwrap_or(Value::Null),
        "name": target_file.get("name").cloned().unwrap_or(Value::Null),
        "size": target_file.get("size").cloned().unwrap_or(Value::Null),
        "md5": target_file.get("md5").cloned().unwrap_or(Value::Null),
        "sha1": target_file.get("sha1").cloned().unwrap_or(Value::Null),
        "sha256": target_file.get("sha256").cloned().unwrap_or(Value::Null),
        "type": target_file.get("type").cloned().unwrap_or(Value::Null),
    });

    json!({
        "info": {
            "id": info.get("id").cloned().unwrap_or(Value::Null),
            "category": info.get("category").cloned().unwrap_or(Value::Null),
            "package": info.get("package").cloned().unwrap_or(Value::Null),
            "malscore": report.get("malscore").or_else(|| info.get("score")).cloned().unwrap_or(Value::Null),
            "duration": info.get("duration").cloned().unwrap_or(Value::Null),
            "started": info.get("started").cloned().unwrap_or(Value::Null),
            "ended": info.get("ended").cloned().unwrap_or(Value::Null),
        },
        "detections": detections,
        "target": target_summary,
        "ttps": ttps.into_iter().collect::<Vec<_>>(),
        "counts": counts,
        "signatures": signatures,
        "signatures_truncated": signatures.len() < total_sigs,
        "processes": processes,
        "processes_truncated": processes.len() < total_procs,
    })
}

fn push_bounded(set: &mut BTreeSet<String>, value: Option<&str>, limit: usize) {
    if set.len() >= limit {
        return;
    }
    if let Some(s) = value.map(str::trim).filter(|s| !s.is_empty()) {
        set.insert(s.to_string());
    }
}

pub fn extract_cape_iocs(report: &Value, limit: usize) -> Value {
    let mut domains = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    let mut urls = BTreeSet::new();
    let mut mutexes = BTreeSet::new();
    let mut registry_keys = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut sha256s = BTreeSet::new();
    let mut ttps = BTreeSet::new();

    push_bounded(
        &mut sha256s,
        report["target"]["file"]["sha256"].as_str(),
        limit,
    );

    let net = &report["network"];
    if let Some(arr) = net["domains"].as_array() {
        for item in arr {
            push_bounded(
                &mut domains,
                item.get("domain")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_str()),
                limit,
            );
            push_bounded(&mut hosts, item.get("ip").and_then(Value::as_str), limit);
        }
    }
    if let Some(arr) = net["dns"].as_array() {
        for item in arr {
            push_bounded(
                &mut domains,
                item.get("request").and_then(Value::as_str),
                limit,
            );
            if let Some(ans) = item.get("answers").and_then(Value::as_array) {
                for a in ans {
                    push_bounded(&mut hosts, a.get("data").and_then(Value::as_str), limit);
                }
            }
        }
    }
    if let Some(arr) = net["hosts"].as_array() {
        for item in arr {
            push_bounded(
                &mut hosts,
                item.get("ip")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_str()),
                limit,
            );
        }
    }
    if let Some(arr) = net["http"].as_array() {
        for item in arr {
            push_bounded(&mut urls, item.get("uri").and_then(Value::as_str), limit);
            push_bounded(&mut hosts, item.get("host").and_then(Value::as_str), limit);
        }
    }

    let summary = &report["behavior"]["summary"];
    for key in ["mutexes"] {
        if let Some(arr) = summary[key].as_array() {
            for item in arr {
                push_bounded(&mut mutexes, item.as_str(), limit);
            }
        }
    }
    for key in ["keys", "write_keys"] {
        if let Some(arr) = summary[key].as_array() {
            for item in arr {
                push_bounded(&mut registry_keys, item.as_str(), limit);
            }
        }
    }
    for key in ["files", "write_files"] {
        if let Some(arr) = summary[key].as_array() {
            for item in arr {
                push_bounded(&mut files, item.as_str(), limit);
            }
        }
    }

    if let Some(arr) = report["dropped"].as_array() {
        for item in arr {
            push_bounded(
                &mut sha256s,
                item.get("sha256").and_then(Value::as_str),
                limit,
            );
            push_bounded(&mut files, item.get("name").and_then(Value::as_str), limit);
        }
    }
    if let Some(arr) = report["signatures"].as_array() {
        for sig in arr {
            if let Some(t_arr) = sig.get("ttps").and_then(Value::as_array) {
                for t in t_arr {
                    push_bounded(
                        &mut ttps,
                        t.get("ttp").and_then(Value::as_str).or_else(|| t.as_str()),
                        limit,
                    );
                }
            }
        }
    }

    json!({
        "limit": limit,
        "domains": domains.into_iter().collect::<Vec<_>>(),
        "hosts": hosts.into_iter().collect::<Vec<_>>(),
        "urls": urls.into_iter().collect::<Vec<_>>(),
        "mutexes": mutexes.into_iter().collect::<Vec<_>>(),
        "registry_keys": registry_keys.into_iter().collect::<Vec<_>>(),
        "files": files.into_iter().collect::<Vec<_>>(),
        "sha256": sha256s.into_iter().collect::<Vec<_>>(),
        "ttps": ttps.into_iter().collect::<Vec<_>>(),
    })
}

async fn handle_inspect_report(arguments: Value) -> Result<Value> {
    let args: CapeInspectReportArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.inspect_report arguments: {e}"),
        })?;
    if args.signature_limit == 0 || args.signature_limit > MAX_CAPE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "signature_limit must be within 1..={MAX_CAPE_LIMIT}, got {}",
                args.signature_limit
            ),
        });
    }
    if args.process_limit == 0 || args.process_limit > MAX_CAPE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "process_limit must be within 1..={MAX_CAPE_LIMIT}, got {}",
                args.process_limit
            ),
        });
    }
    tokio::task::spawn_blocking(move || {
        let (path, parsed) = load_report_json(&args.report_path)?;
        let mut out = summarize_cape_report(&parsed, args.signature_limit, args.process_limit);
        out["report_path"] = json!(path);
        Ok(out)
    })
    .await
    .map_err(|e| DebugError::Com {
        message: format!("inspect_report task panicked: {e}"),
    })?
}

async fn handle_extract_iocs(arguments: Value) -> Result<Value> {
    let args: CapeExtractIocsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.extract_iocs arguments: {e}"),
        })?;
    if args.limit == 0 || args.limit > MAX_IOC_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_IOC_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    tokio::task::spawn_blocking(move || {
        let (path, parsed) = load_report_json(&args.report_path)?;
        let mut out = extract_cape_iocs(&parsed, args.limit);
        out["report_path"] = json!(path);
        Ok(out)
    })
    .await
    .map_err(|e| DebugError::Com {
        message: format!("extract_iocs task panicked: {e}"),
    })?
}

async fn handle_status(arguments: Value) -> Result<Value> {
    let args: CapeStatusArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.status arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let base_url = resolve_base_url(args.base_url.as_deref())?;
    let api_token = resolve_api_token(args.api_token.as_deref());
    let python = resolve_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "status",
            "base_url": base_url,
            "api_token": api_token,
            "verify_tls": args.verify_tls,
            "timeout_ms": args.timeout_ms,
        }),
        timeout,
    )
    .await
}

async fn handle_task_status(arguments: Value) -> Result<Value> {
    let args: CapeTaskStatusArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.task_status arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let sha256 = args
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if args.task_id.is_some() == sha256.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "specify exactly one of task_id or sha256".to_string(),
        });
    }
    if let Some(ref h) = sha256 {
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DebugError::InvalidParameter {
                message: format!("sha256 must be 64 hexadecimal characters, got '{h}'"),
            });
        }
    }
    let base_url = resolve_base_url(args.base_url.as_deref())?;
    let api_token = resolve_api_token(args.api_token.as_deref());
    let python = resolve_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "task_status",
            "task_id": args.task_id,
            "sha256": sha256,
            "base_url": base_url,
            "api_token": api_token,
            "verify_tls": args.verify_tls,
            "timeout_ms": args.timeout_ms,
        }),
        timeout,
    )
    .await
}

async fn handle_get_report(arguments: Value) -> Result<Value> {
    let args: CapeGetReportArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.get_report arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    if args.signature_limit == 0 || args.signature_limit > MAX_CAPE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "signature_limit must be within 1..={MAX_CAPE_LIMIT}, got {}",
                args.signature_limit
            ),
        });
    }
    if args.process_limit == 0 || args.process_limit > MAX_CAPE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "process_limit must be within 1..={MAX_CAPE_LIMIT}, got {}",
                args.process_limit
            ),
        });
    }
    let base_url = resolve_base_url(args.base_url.as_deref())?;
    let api_token = resolve_api_token(args.api_token.as_deref());
    let python = resolve_python(args.python_path.as_deref())?;
    let raw = run_python_worker(
        &python,
        json!({
            "op": "get_report",
            "task_id": args.task_id,
            "base_url": base_url,
            "api_token": api_token,
            "verify_tls": args.verify_tls,
            "timeout_ms": args.timeout_ms,
        }),
        timeout,
    )
    .await?;
    let mut summarized =
        summarize_cape_report(&raw["report"], args.signature_limit, args.process_limit);
    summarized["task_id"] = json!(args.task_id);
    summarized["http_status"] = raw["http_status"].clone();
    Ok(summarized)
}

async fn handle_submit_file(arguments: Value) -> Result<Value> {
    let args: CapeSubmitFileArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.submit_file arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let clean_file = validate_no_ctrl(&args.file_path, "file_path")?;
    let file_path = PathBuf::from(&clean_file);
    if !file_path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("file_path not found: '{}'", file_path.display()),
        });
    }
    let base_url = resolve_base_url(args.base_url.as_deref())?;
    let api_token = resolve_api_token(args.api_token.as_deref());
    let python = resolve_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "submit_file",
            "file_path": file_path,
            "package": args.package,
            "machine": args.machine,
            "task_timeout": args.task_timeout,
            "options": args.options,
            "tags": args.tags,
            "memory": args.memory,
            "enforce_timeout": args.enforce_timeout,
            "base_url": base_url,
            "api_token": api_token,
            "verify_tls": args.verify_tls,
            "timeout_ms": args.timeout_ms,
        }),
        timeout,
    )
    .await
}

async fn handle_submit_url(arguments: Value) -> Result<Value> {
    let args: CapeSubmitUrlArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.cape.submit_url arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let target_url = validate_http_url(&args.url, "url")?;
    let base_url = resolve_base_url(args.base_url.as_deref())?;
    let api_token = resolve_api_token(args.api_token.as_deref());
    let python = resolve_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "submit_url",
            "url": target_url,
            "machine": args.machine,
            "task_timeout": args.task_timeout,
            "options": args.options,
            "tags": args.tags,
            "base_url": base_url,
            "api_token": api_token,
            "verify_tls": args.verify_tls,
            "timeout_ms": args.timeout_ms,
        }),
        timeout,
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "inspect_report" => handle_inspect_report(arguments).await,
        "extract_iocs" => handle_extract_iocs(arguments).await,
        "status" => handle_status(arguments).await,
        "task_status" => handle_task_status(arguments).await,
        "get_report" => handle_get_report(arguments).await,
        "submit_file" => handle_submit_file(arguments).await,
        "submit_url" => handle_submit_url(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown fuzzing.cape operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validates_offline_report_iocs_xor_and_missing_url() {
        let missing = dispatch("status", json!({})).await.unwrap_err();
        assert!(matches!(missing, DebugError::NotSupported { .. }));

        let bad_scheme = dispatch(
            "status",
            json!({
                "base_url": "ftp://cape.local"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_scheme, DebugError::InvalidParameter { .. }));

        let xor_none = dispatch(
            "task_status",
            json!({
                "base_url": "http://127.0.0.1:8000"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(xor_none, DebugError::InvalidParameter { .. }));

        let xor_both = dispatch(
            "task_status",
            json!({
                "base_url": "http://127.0.0.1:8000",
                "task_id": 1,
                "sha256": "a".repeat(64)
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(xor_both, DebugError::InvalidParameter { .. }));

        let temp =
            std::env::temp_dir().join(format!("umbra_cape_test_{}.json", std::process::id()));
        let sample_sha = "1".repeat(64);
        let dropped_sha = "2".repeat(64);
        let report_json = json!({
            "info": { "id": 7, "category": "file", "package": "exe", "score": 8.5 },
            "malscore": 8.5,
            "detections": [{ "family": "AgentTesla" }],
            "target": {
                "category": "file",
                "file": {
                    "name": "sample.exe",
                    "size": 4096,
                    "sha256": sample_sha
                }
            },
            "signatures": [
                {
                    "name": "persistence_autorun",
                    "severity": 3,
                    "description": "Writes Run key",
                    "ttps": [{ "ttp": "T1547.001" }]
                }
            ],
            "behavior": {
                "processes": [
                    { "process_id": 400, "parent_id": 100, "process_name": "sample.exe" }
                ],
                "summary": {
                    "mutexes": ["Global\\UmbraMutex"],
                    "write_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\App"],
                    "write_files": ["C:\\Temp\\drop.bin"]
                }
            },
            "network": {
                "domains": [{ "domain": "c2.umbra.invalid", "ip": "203.0.113.5" }],
                "http": [{ "host": "c2.umbra.invalid", "uri": "http://c2.umbra.invalid/gate" }]
            },
            "dropped": [{ "name": "drop.bin", "sha256": dropped_sha }]
        });
        std::fs::write(&temp, serde_json::to_string(&report_json).unwrap()).unwrap();

        let inspected = dispatch(
            "inspect_report",
            json!({
                "report_path": temp.to_string_lossy()
            }),
        )
        .await
        .unwrap();
        assert_eq!(inspected["info"]["malscore"], 8.5);
        assert_eq!(inspected["signatures"][0]["name"], "persistence_autorun");
        assert_eq!(inspected["ttps"][0], "T1547.001");
        assert_eq!(inspected["processes"][0]["process_name"], "sample.exe");

        let iocs = dispatch(
            "extract_iocs",
            json!({
                "report_path": temp.to_string_lossy()
            }),
        )
        .await
        .unwrap();
        assert!(iocs["domains"]
            .as_array()
            .unwrap()
            .contains(&json!("c2.umbra.invalid")));
        assert!(iocs["hosts"]
            .as_array()
            .unwrap()
            .contains(&json!("203.0.113.5")));
        assert!(iocs["mutexes"]
            .as_array()
            .unwrap()
            .contains(&json!("Global\\UmbraMutex")));
        assert!(iocs["sha256"]
            .as_array()
            .unwrap()
            .contains(&json!(dropped_sha)));

        let _ = std::fs::remove_file(&temp);
    }
}
