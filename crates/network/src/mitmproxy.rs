use crate::catalogue::{
    MitmproxyExportHarArgs, MitmproxyFlowDetailArgs, MitmproxyInfoArgs, MitmproxyInspectFlowsArgs,
    MitmproxySessionsArgs, MitmproxyStartArgs, MitmproxyStopArgs, MAX_BODY_BYTES, MAX_PAGE_LIMIT,
};
use crate::tshark::validate_timeout_ms;
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_mitmproxy_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("mitmproxy_worker.py");
const MAX_MITMPROXY_SESSIONS: usize = 8;
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERR_BYTES: usize = 32 * 1024;
const MAX_SESSION_TAIL_BYTES: usize = 32 * 1024;
const MAX_EXTRA_OPTIONS: usize = 32;
const ALLOWED_FLOW_TYPES: &[&str] = &["all", "http", "tcp", "udp", "dns"];

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct ActiveMitmSession {
    session_id: String,
    child: Child,
    pid: Option<u32>,
    listen_host: String,
    listen_port: u16,
    mode: String,
    save_path: PathBuf,
    ctrl_script: PathBuf,
    stop_sentinel: PathBuf,
    started_at_ms: u64,
    started_instant: Instant,
    output_buf: Arc<StdMutex<Vec<u8>>>,
}

#[derive(Default)]
pub struct NetworkManager {
    sessions: Mutex<BTreeMap<String, ActiveMitmSession>>,
    next_seq: AtomicU64,
}

impl NetworkManager {
    pub async fn close_all(&self) {
        let drained: Vec<ActiveMitmSession> = {
            let mut guard = self.sessions.lock().await;
            let keys: Vec<String> = guard.keys().cloned().collect();
            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
        };
        for session in drained {
            let _ = terminate_session(session, Duration::from_secs(5)).await;
        }
    }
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

pub fn resolve_mitmdump(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "network.mitmproxy mitmdump executable not found at '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_MITMDUMP_PATH") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_MITMDUMP_PATH points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let uv_bin = PathBuf::from(appdata)
                .join("uv")
                .join("tools")
                .join("mitmproxy")
                .join("Scripts")
                .join("mitmdump.exe");
            if uv_bin.is_file() {
                return Ok(uv_bin);
            }
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let scoop = PathBuf::from(profile)
                .join("scoop")
                .join("apps")
                .join("mitmproxy")
                .join("current")
                .join("mitmdump.exe");
            if scoop.is_file() {
                return Ok(scoop);
            }
        }
        if let Some(found) = find_in_path("mitmdump.exe") {
            return Ok(found);
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let uv_bin = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("uv")
                .join("tools")
                .join("mitmproxy")
                .join("bin")
                .join("mitmdump");
            if uv_bin.is_file() {
                return Ok(uv_bin);
            }
        }
        if let Some(found) = find_in_path("mitmdump") {
            return Ok(found);
        }
    }
    Err(DebugError::NotSupported {
        message: "mitmdump executable not found. Install mitmproxy (`uv tool install mitmproxy`) or set UMBRA_MITMDUMP_PATH.".to_string(),
    })
}

pub fn resolve_mitmproxy_python(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "network.mitmproxy Python executable not found at '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_MITMPROXY_PYTHON") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_MITMPROXY_PYTHON points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let uv_py = PathBuf::from(appdata)
            .join("uv")
            .join("tools")
            .join("mitmproxy")
            .join("Scripts")
            .join("python.exe");
        if uv_py.is_file() {
            return Ok(uv_py);
        }
    }
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME") {
        let uv_py = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("uv")
            .join("tools")
            .join("mitmproxy")
            .join("bin")
            .join("python");
        if uv_py.is_file() {
            return Ok(uv_py);
        }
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
        message: "Python environment for mitmproxy not found. Install via `uv tool install mitmproxy` or set UMBRA_MITMPROXY_PYTHON.".to_string(),
    })
}

async fn read_capped_bytes<R: tokio::io::AsyncRead + Unpin>(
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

async fn drain_into_shared<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    buf: Arc<StdMutex<Vec<u8>>>,
) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Ok(mut guard) = buf.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                    if guard.len() > MAX_SESSION_TAIL_BYTES {
                        let excess = guard.len() - MAX_SESSION_TAIL_BYTES;
                        guard.drain(..excess);
                    }
                }
            }
        }
    }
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
        message: format!(
            "failed to launch network.mitmproxy worker ('{}'): {e}",
            python.display()
        ),
    })?;
    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Com {
        message: "missing stdin pipe for network.mitmproxy worker".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Com {
        message: "missing stdout pipe for network.mitmproxy worker".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Com {
        message: "missing stderr pipe for network.mitmproxy worker".to_string(),
    })?;
    let out_task = tokio::spawn(read_capped_bytes(stdout, MAX_OUTPUT_BYTES));
    let err_task = tokio::spawn(read_capped_bytes(stderr, MAX_ERR_BYTES));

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
            message: format!("failed writing to network.mitmproxy worker stdin: {e}"),
        });
    }

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Com {
            message: format!("error waiting for network.mitmproxy worker: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(DebugError::Timeout);
        }
    };
    let out_bytes = out_task
        .await
        .map_err(|e| DebugError::Com {
            message: format!("network.mitmproxy stdout task failed: {e}"),
        })?
        .map_err(|e| DebugError::Com {
            message: format!("network.mitmproxy stdout read failed: {e}"),
        })?;
    let err_bytes = err_task
        .await
        .map_err(|e| DebugError::Com {
            message: format!("network.mitmproxy stderr task failed: {e}"),
        })?
        .map_err(|e| DebugError::Com {
            message: format!("network.mitmproxy stderr read failed: {e}"),
        })?;
    let out_str = String::from_utf8_lossy(&out_bytes);
    let err_str = String::from_utf8_lossy(&err_bytes);
    let last_line = out_str
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| {
            if err_str.contains("ModuleNotFoundError") || err_str.contains("No module named") {
                DebugError::NotSupported {
                    message: format!(
                        "mitmproxy Python package is not installed in '{}': {}",
                        python.display(),
                        err_str.trim()
                    ),
                }
            } else {
                DebugError::Com {
                    message: format!(
                        "network.mitmproxy produced no output (exit {:?}): {}",
                        status.code(),
                        err_str.trim()
                    ),
                }
            }
        })?;
    let envelope: Value = serde_json::from_str(last_line).map_err(|e| DebugError::Com {
        message: format!(
            "invalid JSON from network.mitmproxy worker: {e}; stderr: {}",
            err_str.trim()
        ),
    })?;
    if envelope.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = envelope
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown mitmproxy worker failure");
        if msg.contains("ModuleNotFoundError") || msg.contains("No module named") {
            return Err(DebugError::NotSupported {
                message: msg.to_string(),
            });
        }
        return Err(DebugError::Com {
            message: msg.to_string(),
        });
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

fn validate_non_empty_no_ctrl(value: &str, label: &str) -> Result<String> {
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

fn validate_existing_file(raw: &str, label: &str) -> Result<PathBuf> {
    let trimmed = validate_non_empty_no_ctrl(raw, label)?;
    let path = PathBuf::from(&trimmed);
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found: '{}'", path.display()),
        });
    }
    Ok(path)
}

fn validate_mode(raw: &str) -> Result<String> {
    let trimmed = validate_non_empty_no_ctrl(raw, "mode")?;
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(DebugError::InvalidParameter {
            message: "mode cannot contain whitespace".to_string(),
        });
    }
    let valid = trimmed == "regular"
        || trimmed == "socks5"
        || trimmed.starts_with("reverse:http://")
        || trimmed.starts_with("reverse:https://")
        || trimmed.starts_with("upstream:http://")
        || trimmed.starts_with("upstream:https://");
    if !valid {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported mode '{trimmed}' (expected regular, socks5, reverse:http(s)://..., or upstream:http(s)://...)"
            ),
        });
    }
    Ok(trimmed)
}

fn validate_extra_options(opts: &[String]) -> Result<Vec<String>> {
    if opts.len() > MAX_EXTRA_OPTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!("extra_options accepts at most {MAX_EXTRA_OPTIONS} entries"),
        });
    }
    let mut out = Vec::with_capacity(opts.len());
    for item in opts {
        let trimmed = validate_non_empty_no_ctrl(item, "extra_options entry")?;
        let Some((key, _val)) = trimmed.split_once('=') else {
            return Err(DebugError::InvalidParameter {
                message: format!("extra_options entry '{item}' must use key=value syntax"),
            });
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            return Err(DebugError::InvalidParameter {
                message: format!("invalid mitmproxy option key '{key}'"),
            });
        }
        out.push(trimmed);
    }
    Ok(out)
}

fn probe_host_for(listen_host: &str) -> &str {
    match listen_host {
        "0.0.0.0" | "*" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other,
    }
}

fn reserve_ephemeral_port(probe_host: &str) -> Result<u16> {
    let listener = TcpListener::bind((probe_host, 0)).map_err(|e| DebugError::Com {
        message: format!("failed binding ephemeral port on '{probe_host}': {e}"),
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| DebugError::Com {
            message: format!("failed reading ephemeral port: {e}"),
        })?
        .port();
    drop(listener);
    Ok(port)
}

fn controller_source(stop_sentinel: &Path) -> Result<String> {
    let stop_lit = serde_json::to_string(&stop_sentinel.to_string_lossy().as_ref())?;
    Ok(format!(
        "import asyncio\nimport os\nfrom mitmproxy import ctx\n\nclass UmbraStopController:\n    def __init__(self, stop_file):\n        self.stop_file = stop_file\n        self._task = None\n\n    async def _watch(self):\n        while True:\n            if os.path.exists(self.stop_file):\n                ctx.master.shutdown()\n                return\n            await asyncio.sleep(0.1)\n\n    def running(self):\n        if self._task is None:\n            self._task = asyncio.create_task(self._watch())\n\naddons = [UmbraStopController({stop_lit})]\n"
    ))
}

fn read_output_tail(buf: &Arc<StdMutex<Vec<u8>>>) -> String {
    match buf.lock() {
        Ok(guard) => String::from_utf8_lossy(&guard).into_owned(),
        Err(_) => String::new(),
    }
}

async fn terminate_session(mut session: ActiveMitmSession, timeout: Duration) -> Value {
    let _ = std::fs::write(&session.stop_sentinel, b"stop\n");
    let mut graceful = false;
    let exit_code = match time::timeout(timeout, session.child.wait()).await {
        Ok(Ok(status)) => {
            graceful = true;
            status.code()
        }
        Ok(Err(_)) => None,
        Err(_) => {
            let _ = session.child.kill().await;
            match session.child.wait().await {
                Ok(status) => status.code(),
                Err(_) => None,
            }
        }
    };
    let _ = std::fs::remove_file(&session.ctrl_script);
    let _ = std::fs::remove_file(&session.stop_sentinel);
    let file_size_bytes = std::fs::metadata(&session.save_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let elapsed_ms = session.started_instant.elapsed().as_millis() as u64;
    let output_tail = read_output_tail(&session.output_buf);
    json!({
        "session_id": session.session_id,
        "pid": session.pid,
        "listen_host": session.listen_host,
        "listen_port": session.listen_port,
        "mode": session.mode,
        "save_path": session.save_path,
        "file_size_bytes": file_size_bytes,
        "elapsed_ms": elapsed_ms,
        "exit_code": exit_code,
        "graceful": graceful,
        "output_tail": output_tail.trim(),
    })
}

async fn run_mitmdump_version(exe: &Path, timeout: Duration) -> Result<String> {
    let mut cmd = Command::new(exe);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("failed to launch mitmdump ('{}'): {e}", exe.display()),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Com {
        message: "missing stdout from mitmdump".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Com {
        message: "missing stderr from mitmdump".to_string(),
    })?;
    let out_task = tokio::spawn(read_capped_bytes(stdout, MAX_ERR_BYTES));
    let err_task = tokio::spawn(read_capped_bytes(stderr, MAX_ERR_BYTES));
    let status = time::timeout(timeout, child.wait())
        .await
        .map_err(|_| DebugError::Timeout)?
        .map_err(|e| DebugError::Com {
            message: format!("failed waiting for mitmdump --version: {e}"),
        })?;
    let out_bytes = out_task.await.map_err(|e| DebugError::Com {
        message: format!("mitmdump stdout task failed: {e}"),
    })??;
    let err_bytes = err_task.await.map_err(|e| DebugError::Com {
        message: format!("mitmdump stderr task failed: {e}"),
    })??;
    if !status.success() {
        return Err(DebugError::Com {
            message: format!(
                "mitmdump --version exited {:?}: {}",
                status.code(),
                String::from_utf8_lossy(&err_bytes).trim()
            ),
        });
    }
    Ok(String::from_utf8_lossy(&out_bytes).trim().to_string())
}

async fn handle_info(manager: &NetworkManager, arguments: Value) -> Result<Value> {
    let args: MitmproxyInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let mitmdump_res = match args.mitmdump_path.as_deref() {
        Some(explicit) if !explicit.trim().is_empty() => Ok(resolve_mitmdump(Some(explicit))?),
        _ => resolve_mitmdump(None),
    };
    let python_res = match args.python_path.as_deref() {
        Some(explicit) if !explicit.trim().is_empty() => {
            Ok(resolve_mitmproxy_python(Some(explicit))?)
        }
        _ => resolve_mitmproxy_python(None),
    };
    let mut mitmdump_info = Value::Null;
    let mut mitmdump_error: Option<String> = None;
    if let Ok(ref exe) = mitmdump_res {
        match run_mitmdump_version(exe, timeout).await {
            Ok(ver) => {
                mitmdump_info = json!({
                    "path": exe,
                    "version": ver,
                });
            }
            Err(err) => {
                mitmdump_error = Some(err.to_string());
            }
        }
    } else if let Err(err) = mitmdump_res {
        mitmdump_error = Some(err.to_string());
    }

    let mut python_info = Value::Null;
    let mut python_error: Option<String> = None;
    if let Ok(ref py) = python_res {
        match run_python_worker(py, json!({"op": "info"}), timeout).await {
            Ok(res) => {
                python_info = json!({
                    "path": py,
                    "mitmproxy_version": res["mitmproxy_version"],
                    "python_version": res["python_version"],
                });
            }
            Err(err) => {
                python_error = Some(err.to_string());
            }
        }
    } else if let Err(err) = python_res {
        python_error = Some(err.to_string());
    }

    if mitmdump_info.is_null() && python_info.is_null() {
        return Err(DebugError::NotSupported {
            message: format!(
                "mitmproxy runtime unavailable (mitmdump: {}; python: {})",
                mitmdump_error.as_deref().unwrap_or("none"),
                python_error.as_deref().unwrap_or("none"),
            ),
        });
    }
    let active_sessions = manager.sessions.lock().await.len();
    Ok(json!({
        "mitmdump": mitmdump_info,
        "mitmdump_error": mitmdump_error,
        "python": python_info,
        "python_error": python_error,
        "active_sessions": active_sessions,
    }))
}

async fn handle_sessions(manager: &NetworkManager, arguments: Value) -> Result<Value> {
    let _args: MitmproxySessionsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.sessions arguments: {e}"),
        })?;
    let mut guard = manager.sessions.lock().await;
    let mut list = Vec::with_capacity(guard.len());
    for (id, session) in guard.iter_mut() {
        let mut exit_code: Option<i32> = None;
        let running = match session.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                exit_code = status.code();
                false
            }
            Err(_) => false,
        };
        let file_size_bytes = std::fs::metadata(&session.save_path)
            .map(|m| m.len())
            .unwrap_or(0);
        list.push(json!({
            "session_id": id,
            "pid": session.pid,
            "running": running,
            "exit_code": exit_code,
            "listen_host": session.listen_host,
            "listen_port": session.listen_port,
            "mode": session.mode,
            "save_path": session.save_path,
            "file_size_bytes": file_size_bytes,
            "started_at_ms": session.started_at_ms,
        }));
    }
    Ok(json!({
        "count": list.len(),
        "sessions": list,
    }))
}

async fn handle_inspect_flows(arguments: Value) -> Result<Value> {
    let args: MitmproxyInspectFlowsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.inspect_flows arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let flow_path = validate_existing_file(&args.flow_path, "flow_path")?;
    let flow_type = args.flow_type.trim();
    if !ALLOWED_FLOW_TYPES.contains(&flow_type) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported flow_type '{}' (expected one of: {})",
                args.flow_type,
                ALLOWED_FLOW_TYPES.join(", ")
            ),
        });
    }
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let filter = match args.filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_non_empty_no_ctrl(f, "filter")?),
        _ => None,
    };
    let python = resolve_mitmproxy_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "inspect_flows",
            "flow_path": flow_path,
            "filter": filter,
            "flow_type": flow_type,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
    )
    .await
}

async fn handle_flow_detail(arguments: Value) -> Result<Value> {
    let args: MitmproxyFlowDetailArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.flow_detail arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let flow_path = validate_existing_file(&args.flow_path, "flow_path")?;
    let flow_id = args
        .flow_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if flow_id.is_some() == args.index.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "specify exactly one of flow_id or index".to_string(),
        });
    }
    if args.max_body_bytes == 0 || args.max_body_bytes > MAX_BODY_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_body_bytes must be within 1..={MAX_BODY_BYTES}, got {}",
                args.max_body_bytes
            ),
        });
    }
    let python = resolve_mitmproxy_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "flow_detail",
            "flow_path": flow_path,
            "flow_id": flow_id,
            "index": args.index,
            "max_body_bytes": args.max_body_bytes,
            "include_hex": args.include_hex,
        }),
        timeout,
    )
    .await
}

async fn handle_start(manager: &NetworkManager, arguments: Value) -> Result<Value> {
    let args: MitmproxyStartArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.start arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let save_str = validate_non_empty_no_ctrl(&args.save_path, "save_path")?;
    let save_path = PathBuf::from(&save_str);
    if save_path.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("save_path '{}' is a directory", save_path.display()),
        });
    }
    if save_path.exists() {
        if !args.overwrite {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "save_path '{}' already exists (pass overwrite=true)",
                    save_path.display()
                ),
            });
        }
        std::fs::remove_file(&save_path).map_err(|e| DebugError::Com {
            message: format!(
                "failed removing existing save_path '{}': {e}",
                save_path.display()
            ),
        })?;
    }
    if let Some(parent) = save_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| DebugError::Com {
            message: format!(
                "failed creating save_path parent '{}': {e}",
                parent.display()
            ),
        })?;
    }
    let listen_host = validate_non_empty_no_ctrl(&args.listen_host, "listen_host")?;
    if listen_host.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(DebugError::InvalidParameter {
            message: "listen_host cannot contain whitespace".to_string(),
        });
    }
    let mode = validate_mode(&args.mode)?;
    let user_script = match args.script_path.as_deref() {
        Some(p) if !p.trim().is_empty() => Some(validate_existing_file(p, "script_path")?),
        _ => None,
    };
    let confdir = match args.confdir.as_deref() {
        Some(c) if !c.trim().is_empty() => Some(validate_non_empty_no_ctrl(c, "confdir")?),
        _ => None,
    };
    let extra_options = match args.extra_options.as_deref() {
        Some(list) if !list.is_empty() => validate_extra_options(list)?,
        _ => Vec::new(),
    };
    {
        let guard = manager.sessions.lock().await;
        if guard.len() >= MAX_MITMPROXY_SESSIONS {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "at most {MAX_MITMPROXY_SESSIONS} concurrent mitmproxy sessions are allowed"
                ),
            });
        }
    }
    let mitmdump = resolve_mitmdump(args.mitmdump_path.as_deref())?;
    let probe_host = probe_host_for(&listen_host).to_string();
    let listen_port = match args.listen_port {
        Some(0) | None => reserve_ephemeral_port(&probe_host)?,
        Some(p) => p,
    };

    let seq = manager.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let session_id = format!("mitm-{}-{seq}", std::process::id());
    let temp_dir = std::env::temp_dir();
    let ctrl_script = temp_dir.join(format!("umbra_mitm_ctrl_{session_id}.py"));
    let stop_sentinel = temp_dir.join(format!("umbra_mitm_ctrl_{session_id}.stop"));
    let _ = std::fs::remove_file(&stop_sentinel);
    std::fs::write(&ctrl_script, controller_source(&stop_sentinel)?).map_err(|e| {
        DebugError::Com {
            message: format!(
                "failed writing mitmproxy controller script '{}': {e}",
                ctrl_script.display()
            ),
        }
    })?;

    let mut cmd = Command::new(&mitmdump);
    cmd.arg("--listen-host")
        .arg(&listen_host)
        .arg("--listen-port")
        .arg(listen_port.to_string())
        .arg("--mode")
        .arg(&mode)
        .arg("-w")
        .arg(&save_path)
        .arg("-s")
        .arg(&ctrl_script);
    if args.ssl_insecure {
        cmd.arg("--ssl-insecure");
    }
    if let Some(ref dir) = confdir {
        cmd.arg("--set").arg(format!("confdir={dir}"));
    }
    for opt in &extra_options {
        cmd.arg("--set").arg(opt);
    }
    if let Some(ref script) = user_script {
        cmd.arg("-s").arg(script);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&ctrl_script);
            return Err(DebugError::NotSupported {
                message: format!("failed spawning mitmdump ('{}'): {e}", mitmdump.display()),
            });
        }
    };
    let pid = child.id();
    let output_buf = Arc::new(StdMutex::new(Vec::new()));
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(drain_into_shared(stdout, Arc::clone(&output_buf)));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(drain_into_shared(stderr, Arc::clone(&output_buf)));
    }

    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            time::sleep(Duration::from_millis(50)).await;
            let _ = std::fs::remove_file(&ctrl_script);
            let _ = std::fs::remove_file(&stop_sentinel);
            let tail = read_output_tail(&output_buf);
            return Err(DebugError::Com {
                message: format!(
                    "mitmdump exited during startup ({:?}): {}",
                    status.code(),
                    tail.trim()
                ),
            });
        }
        if TcpStream::connect((probe_host.as_str(), listen_port))
            .await
            .is_ok()
        {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = std::fs::remove_file(&ctrl_script);
            let _ = std::fs::remove_file(&stop_sentinel);
            return Err(DebugError::Timeout);
        }
        time::sleep(Duration::from_millis(100)).await;
    }

    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    {
        let mut guard = manager.sessions.lock().await;
        if guard.len() >= MAX_MITMPROXY_SESSIONS {
            drop(guard);
            let _ = std::fs::write(&stop_sentinel, b"stop\n");
            let _ = time::timeout(Duration::from_secs(2), child.wait()).await;
            let _ = child.kill().await;
            let _ = std::fs::remove_file(&ctrl_script);
            let _ = std::fs::remove_file(&stop_sentinel);
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "at most {MAX_MITMPROXY_SESSIONS} concurrent mitmproxy sessions are allowed"
                ),
            });
        }
        guard.insert(
            session_id.clone(),
            ActiveMitmSession {
                session_id: session_id.clone(),
                child,
                pid,
                listen_host: listen_host.clone(),
                listen_port,
                mode: mode.clone(),
                save_path: save_path.clone(),
                ctrl_script,
                stop_sentinel,
                started_at_ms,
                started_instant: Instant::now(),
                output_buf,
            },
        );
    }

    Ok(json!({
        "session_id": session_id,
        "pid": pid,
        "listen_host": listen_host,
        "listen_port": listen_port,
        "mode": mode,
        "save_path": save_path,
        "started_at_ms": started_at_ms,
    }))
}

async fn handle_stop(manager: &NetworkManager, arguments: Value) -> Result<Value> {
    let args: MitmproxyStopArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.stop arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let sid = validate_non_empty_no_ctrl(&args.session_id, "session_id")?;
    let session = {
        let mut guard = manager.sessions.lock().await;
        guard.remove(&sid)
    }
    .ok_or_else(|| DebugError::InvalidParameter {
        message: format!("unknown mitmproxy session_id '{sid}'"),
    })?;
    Ok(terminate_session(session, timeout).await)
}

async fn handle_export_har(arguments: Value) -> Result<Value> {
    let args: MitmproxyExportHarArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.mitmproxy.export_har arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let flow_path = validate_existing_file(&args.flow_path, "flow_path")?;
    let output_str = validate_non_empty_no_ctrl(&args.output_path, "output_path")?;
    let output_path = PathBuf::from(&output_str);
    if output_path.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("output_path '{}' is a directory", output_path.display()),
        });
    }
    if output_path.exists() && !args.overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "output_path '{}' already exists (pass overwrite=true)",
                output_path.display()
            ),
        });
    }
    let filter = match args.filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_non_empty_no_ctrl(f, "filter")?),
        _ => None,
    };
    let python = resolve_mitmproxy_python(args.python_path.as_deref())?;
    run_python_worker(
        &python,
        json!({
            "op": "export_har",
            "flow_path": flow_path,
            "output_path": output_path,
            "filter": filter,
        }),
        timeout,
    )
    .await
}

pub async fn dispatch(
    manager: &NetworkManager,
    operation: &str,
    arguments: Value,
) -> Result<Value> {
    match operation {
        "info" => handle_info(manager, arguments).await,
        "sessions" => handle_sessions(manager, arguments).await,
        "inspect_flows" => handle_inspect_flows(arguments).await,
        "flow_detail" => handle_flow_detail(arguments).await,
        "start" => handle_start(manager, arguments).await,
        "stop" => handle_stop(manager, arguments).await,
        "export_har" => handle_export_har(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown network.mitmproxy operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validates_missing_runtimes_xor_and_guards() {
        let manager = NetworkManager::default();
        let missing_dump = dispatch(
            &manager,
            "info",
            json!({
                "mitmdump_path": "Z:/does/not/exist/mitmdump.exe",
                "python_path": "Z:/does/not/exist/python.exe"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(missing_dump, DebugError::NotSupported { .. }));

        let temp = std::env::temp_dir().join(format!("umbra_mitm_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp);
        let dummy_flow = temp.join("sample.flow");
        let existing_out = temp.join("out.har");
        std::fs::write(&dummy_flow, b"dummy").unwrap();
        std::fs::write(&existing_out, b"{}").unwrap();

        let bad_flow_type = dispatch(
            &manager,
            "inspect_flows",
            json!({
                "flow_path": dummy_flow.to_string_lossy(),
                "flow_type": "icmp"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_flow_type, DebugError::InvalidParameter { .. }));

        let xor_none = dispatch(
            &manager,
            "flow_detail",
            json!({
                "flow_path": dummy_flow.to_string_lossy()
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(xor_none, DebugError::InvalidParameter { .. }));

        let xor_both = dispatch(
            &manager,
            "flow_detail",
            json!({
                "flow_path": dummy_flow.to_string_lossy(),
                "flow_id": "abc",
                "index": 0
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(xor_both, DebugError::InvalidParameter { .. }));

        let har_guard = dispatch(
            &manager,
            "export_har",
            json!({
                "flow_path": dummy_flow.to_string_lossy(),
                "output_path": existing_out.to_string_lossy(),
                "overwrite": false
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(har_guard, DebugError::InvalidParameter { .. }));

        let bad_mode = dispatch(
            &manager,
            "start",
            json!({
                "save_path": temp.join("new.flow").to_string_lossy(),
                "mode": "transparent"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_mode, DebugError::InvalidParameter { .. }));

        let bad_opt = dispatch(
            &manager,
            "start",
            json!({
                "save_path": temp.join("new.flow").to_string_lossy(),
                "extra_options": ["no_equals_sign"]
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_opt, DebugError::InvalidParameter { .. }));

        let bad_stop = dispatch(
            &manager,
            "stop",
            json!({
                "session_id": "mitm-missing-999"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_stop, DebugError::InvalidParameter { .. }));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
