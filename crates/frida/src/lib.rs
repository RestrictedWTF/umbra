pub mod catalogue;

use catalogue::{
    FridaAttachArgs, FridaDetachArgs, FridaEmptyArgs, FridaEventsArgs, FridaLoadScriptArgs,
    FridaModuleQueryArgs, FridaModuleSymbolsArgs, FridaProcessesArgs, FridaRangesArgs,
    FridaReadBytesArgs, FridaRpcCallArgs, FridaSpawnArgs, DEFAULT_TIMEOUT_MS, MAX_EVENT_LIMIT,
    MAX_PAGE_LIMIT, MAX_READ_BYTES, MAX_SCRIPT_BYTES, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Mutex, OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::time::{self, Instant};

const MAX_FRIDA_SESSIONS: usize = 16;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSTICS: usize = 32 * 1024;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_frida_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("worker.py");
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct Request {
    id: u64,
    op: String,
    arguments: Value,
    deadline: Instant,
    response: oneshot::Sender<Result<Value>>,
}

struct CompletionGuard {
    abandoned: mpsc::Sender<()>,
    armed: bool,
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.abandoned.try_send(());
        }
    }
}

struct FridaWorker {
    requests: mpsc::Sender<Request>,
    abandoned: mpsc::Sender<()>,
    serial: Mutex<()>,
    next_id: AtomicU64,
}

struct FridaSession {
    worker: FridaWorker,
    timeout_ms: u32,
    _permit: OwnedSemaphorePermit,
}

pub struct FridaManager {
    sessions: RwLock<HashMap<String, Arc<FridaSession>>>,
    lifecycle: Mutex<()>,
    next_id: AtomicU64,
    closing: AtomicBool,
    permits: Arc<Semaphore>,
}

impl Default for FridaManager {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            permits: Arc::new(Semaphore::new(MAX_FRIDA_SESSIONS)),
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

pub fn resolve_frida_python(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() || !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("Frida Python executable not found at '{}'", path.display()),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_FRIDA_PYTHON") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_FRIDA_PYTHON points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let uv_python = PathBuf::from(appdata)
            .join("uv")
            .join("tools")
            .join("frida-tools")
            .join("Scripts")
            .join("python.exe");
        if uv_python.is_file() {
            return Ok(uv_python);
        }
    }
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME") {
        let uv_python = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("uv")
            .join("tools")
            .join("frida-tools")
            .join("bin")
            .join("python");
        if uv_python.is_file() {
            return Ok(uv_python);
        }
    }
    for name in if cfg!(windows) {
        &["python.exe", "python3.exe"][..]
    } else {
        &["python3", "python"][..]
    } {
        if let Some(candidate) = find_in_path(name) {
            #[cfg(windows)]
            if candidate
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("\\windowsapps\\")
            {
                continue;
            }
            return Ok(candidate);
        }
    }
    Err(DebugError::NotSupported {
        message:
            "Frida Python runtime not found. Install frida/frida-tools or set UMBRA_FRIDA_PYTHON."
                .into(),
    })
}

fn validate_timeout(timeout_ms: u32) -> Result<u32> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"),
        });
    }
    Ok(timeout_ms)
}

fn validate_limit(limit: usize, max: usize) -> Result<usize> {
    if limit == 0 || limit > max {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {max}"),
        });
    }
    Ok(limit)
}

fn validate_non_empty(raw: &str, label: &str, max: usize) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.len() > max || raw.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must contain 1 to {max} non-NUL bytes"),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_optional_filter(raw: Option<&str>) -> Result<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.len() > 512 || value.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "filter must contain at most 512 non-NUL bytes".into(),
        });
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
) -> std::result::Result<bool, String> {
    buf.clear();
    let mut tmp = [0u8; 4096];
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("Failed reading Frida worker stdout: {e}"))?;
        if available.is_empty() {
            return Ok(!buf.is_empty());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > MAX_FRAME {
                return Err("Frida worker response exceeded frame limit".into());
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(true);
        }
        let chunk = available.len().min(tmp.len());
        tmp[..chunk].copy_from_slice(&available[..chunk]);
        if buf.len() + chunk > MAX_FRAME {
            return Err("Frida worker response exceeded frame limit".into());
        }
        buf.extend_from_slice(&tmp[..chunk]);
        reader.consume(chunk);
    }
}

fn map_worker_error(code: Option<&str>, message: String) -> DebugError {
    match code {
        Some("INVALID_ARGUMENT") => DebugError::InvalidParameter { message },
        Some("NOT_SUPPORTED") => DebugError::NotSupported { message },
        _ => DebugError::Target { message },
    }
}

fn format_worker_failure(base: &str, retained: &VecDeque<u8>) -> String {
    if retained.is_empty() {
        base.to_string()
    } else {
        let diag_bytes: Vec<u8> = retained.iter().copied().collect();
        let diag = String::from_utf8_lossy(&diag_bytes);
        let trimmed = diag.trim();
        if trimmed.is_empty() {
            base.to_string()
        } else {
            format!("{base}; worker stderr: {trimmed}")
        }
    }
}

impl FridaWorker {
    async fn spawn_worker(python_path: PathBuf, timeout_ms: u32) -> Result<Self> {
        let mut cmd = Command::new(&python_path);
        cmd.args(["-u", "-c", WORKER_BOOTSTRAP])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child: Child = cmd.spawn().map_err(|e| DebugError::NotSupported {
            message: format!(
                "Failed to spawn Frida Python worker '{}': {e}",
                python_path.display()
            ),
        })?;

        let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
            message: "Frida worker stdin unavailable".into(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
            message: "Frida worker stdout unavailable".into(),
        })?;
        let stderr = child.stderr.take();

        let bootstrap_line =
            serde_json::to_string(WORKER_SCRIPT).map_err(|e| DebugError::Target {
                message: format!("Failed to encode Frida worker script: {e}"),
            })? + "\n";
        stdin
            .write_all(bootstrap_line.as_bytes())
            .await
            .map_err(|e| DebugError::Target {
                message: format!("Failed writing Frida worker bootstrap: {e}"),
            })?;
        stdin.flush().await.map_err(|e| DebugError::Target {
            message: format!("Failed flushing Frida worker bootstrap: {e}"),
        })?;

        let mut stdout_reader = BufReader::new(stdout);
        let mut stderr_reader = stderr.map(BufReader::new);
        let mut line_buf = Vec::new();
        let startup_deadline = Duration::from_millis(u64::from(timeout_ms.min(30_000)));
        let ready = time::timeout(
            startup_deadline,
            read_bounded_line(&mut stdout_reader, &mut line_buf),
        )
        .await
        .map_err(|_| DebugError::Timeout)?
        .map_err(|e| DebugError::Target { message: e })?;
        if !ready {
            return Err(DebugError::NotSupported {
                message: format!(
                    "Frida Python worker '{}' exited before handshake",
                    python_path.display()
                ),
            });
        }
        let handshake: Value =
            serde_json::from_slice(&line_buf).map_err(|e| DebugError::Target {
                message: format!("Invalid Frida handshake: {e}"),
            })?;
        if handshake.get("ready").and_then(Value::as_bool) != Some(true) {
            let err = handshake
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Frida package unavailable");
            return Err(DebugError::NotSupported {
                message: err.to_string(),
            });
        }

        let (req_tx, mut req_rx) = mpsc::channel::<Request>(32);
        let (abandon_tx, mut abandon_rx) = mpsc::channel::<()>(8);

        tokio::spawn(async move {
            let mut retained_diagnostics = VecDeque::new();
            let (err_tx, mut err_rx) = mpsc::channel::<Vec<u8>>(32);
            if let Some(mut sr) = stderr_reader.take() {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match tokio::io::AsyncReadExt::read(&mut sr, &mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = err_tx.send(buf[..n].to_vec()).await;
                            }
                        }
                    }
                });
            }
            let _child_guard = child;
            let mut pending: HashMap<u64, oneshot::Sender<Result<Value>>> = HashMap::new();
            let mut buf = Vec::new();

            loop {
                tokio::select! {
                    maybe_chunk = err_rx.recv() => {
                        if let Some(chunk) = maybe_chunk {
                            retained_diagnostics.extend(chunk);
                            while retained_diagnostics.len() > MAX_DIAGNOSTICS {
                                retained_diagnostics.pop_front();
                            }
                        }
                    }
                    maybe_abandoned = abandon_rx.recv() => {
                        if maybe_abandoned.is_some() {
                            break;
                        }
                    }
                    maybe_req = req_rx.recv() => {
                        let Some(req) = maybe_req else {
                            break;
                        };
                        let payload = match serde_json::to_string(&json!({
                            "id": req.id,
                            "op": req.op,
                            "arguments": req.arguments,
                        })) {
                            Ok(s) => s + "\n",
                            Err(e) => {
                                let _ = req.response.send(Err(DebugError::Target {
                                    message: format!("Failed serializing Frida request: {e}"),
                                }));
                                continue;
                            }
                        };
                        if let Err(e) = stdin.write_all(payload.as_bytes()).await {
                            let _ = req.response.send(Err(DebugError::Target {
                                message: format_worker_failure(&format!("Failed sending Frida request: {e}"), &retained_diagnostics),
                            }));
                            break;
                        }
                        if let Err(e) = stdin.flush().await {
                            let _ = req.response.send(Err(DebugError::Target {
                                message: format_worker_failure(&format!("Failed flushing Frida request: {e}"), &retained_diagnostics),
                            }));
                            break;
                        }
                        let req_id = req.id;
                        pending.insert(req_id, req.response);

                        loop {
                            let wait_res = tokio::select! {
                                maybe_chunk = err_rx.recv() => {
                                    if let Some(chunk) = maybe_chunk {
                                        retained_diagnostics.extend(chunk);
                                        while retained_diagnostics.len() > MAX_DIAGNOSTICS {
                                            retained_diagnostics.pop_front();
                                        }
                                    }
                                    continue;
                                }
                                maybe_abandoned = abandon_rx.recv() => {
                                    if maybe_abandoned.is_some() {
                                        if let Some(tx) = pending.remove(&req_id) {
                                            let _ = tx.send(Err(DebugError::Timeout));
                                        }
                                        return;
                                    }
                                    continue;
                                }
                                line_res = time::timeout_at(req.deadline, read_bounded_line(&mut stdout_reader, &mut buf)) => line_res
                            };
                            match wait_res {
                                Err(_) => {
                                    if let Some(tx) = pending.remove(&req_id) {
                                        let _ = tx.send(Err(DebugError::Timeout));
                                    }
                                    return;
                                }
                                Ok(Err(err_msg)) => {
                                    if let Some(tx) = pending.remove(&req_id) {
                                        let _ = tx.send(Err(DebugError::Target {
                                            message: format_worker_failure(&err_msg, &retained_diagnostics),
                                        }));
                                    }
                                    return;
                                }
                                Ok(Ok(false)) => {
                                    if let Some(tx) = pending.remove(&req_id) {
                                        let _ = tx.send(Err(DebugError::Target {
                                            message: format_worker_failure("Frida worker closed unexpectedly", &retained_diagnostics),
                                        }));
                                    }
                                    return;
                                }
                                Ok(Ok(true)) => {
                                    let parsed: Value = match serde_json::from_slice(&buf) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            if let Some(tx) = pending.remove(&req_id) {
                                                let _ = tx.send(Err(DebugError::Target {
                                                    message: format_worker_failure(&format!("Invalid Frida JSON response: {e}"), &retained_diagnostics),
                                                }));
                                            }
                                            return;
                                        }
                                    };
                                    if parsed.get("id").and_then(Value::as_u64) != Some(req_id) {
                                        continue;
                                    }
                                    if let Some(tx) = pending.remove(&req_id) {
                                        let outcome = if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
                                            Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
                                        } else {
                                            let code = parsed.get("code").and_then(Value::as_str);
                                            let msg = parsed
                                                .get("message")
                                                .and_then(Value::as_str)
                                                .unwrap_or("Frida operation failed")
                                                .to_string();
                                            Err(map_worker_error(code, msg))
                                        };
                                        let _ = tx.send(outcome);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            requests: req_tx,
            abandoned: abandon_tx,
            serial: Mutex::new(()),
            next_id: AtomicU64::new(1),
        })
    }

    async fn request(&self, op: &str, arguments: Value, timeout_ms: u32) -> Result<Value> {
        let _guard = self.serial.lock().await;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let (tx, rx) = oneshot::channel();
        let mut completion_guard = CompletionGuard {
            abandoned: self.abandoned.clone(),
            armed: true,
        };
        self.requests
            .send(Request {
                id,
                op: op.to_string(),
                arguments,
                deadline,
                response: tx,
            })
            .await
            .map_err(|_| DebugError::Target {
                message: "Frida worker exited".into(),
            })?;
        let response = rx.await.map_err(|_| DebugError::Target {
            message: "Frida worker closed without responding".into(),
        })?;
        completion_guard.armed = false;
        response
    }
}

impl FridaManager {
    pub async fn call(
        &self,
        operation: &str,
        session_id: Option<&str>,
        arguments: Value,
    ) -> Result<Value> {
        match operation {
            "processes" => {
                if session_id.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: "processes does not accept session_id".into(),
                    });
                }
                let args: FridaProcessesArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit, MAX_PAGE_LIMIT)?;
                let timeout_ms = validate_timeout(args.timeout_ms)?;
                let filter = validate_optional_filter(args.filter.as_deref())?;
                let py = resolve_frida_python(args.python_executable)?;
                let worker = FridaWorker::spawn_worker(py, timeout_ms).await?;
                worker
                    .request(
                        "processes",
                        json!({
                            "filter": filter,
                            "offset": args.offset,
                            "limit": limit,
                        }),
                        timeout_ms,
                    )
                    .await
            }
            "spawn" => {
                if session_id.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message:
                            "spawn creates a new session_id and does not accept an input session_id"
                                .into(),
                    });
                }
                let args: FridaSpawnArgs = serde_json::from_value(arguments)?;
                let timeout_ms = validate_timeout(args.timeout_ms)?;
                let program = validate_non_empty(&args.program, "program", 32_768)?;
                if args.args.len() > 256 || args.args.iter().any(|a| a.contains('\0')) {
                    return Err(DebugError::InvalidParameter {
                        message: "args must contain at most 256 non-NUL strings".into(),
                    });
                }
                if let Some(ref cwd) = args.cwd {
                    validate_non_empty(cwd, "cwd", 32_768)?;
                }
                let py = resolve_frida_python(args.python_executable)?;
                self.open_session(
                    py,
                    timeout_ms,
                    "spawn",
                    json!({
                        "program": program,
                        "args": args.args,
                        "cwd": args.cwd,
                        "env": args.env,
                        "paused": args.paused,
                    }),
                )
                .await
            }
            "attach" => {
                if session_id.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: "attach creates a new session_id and does not accept an input session_id".into(),
                    });
                }
                let args: FridaAttachArgs = serde_json::from_value(arguments)?;
                let timeout_ms = validate_timeout(args.timeout_ms)?;
                if args.pid.is_some() == args.process_name.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: "Provide exactly one of pid or process_name".into(),
                    });
                }
                if args.pid == Some(0) {
                    return Err(DebugError::InvalidParameter {
                        message: "pid must be positive".into(),
                    });
                }
                let proc_name = match args.process_name {
                    Some(ref name) => Some(validate_non_empty(name, "process_name", 1024)?),
                    None => None,
                };
                let py = resolve_frida_python(args.python_executable)?;
                self.open_session(
                    py,
                    timeout_ms,
                    "attach",
                    json!({
                        "pid": args.pid,
                        "process_name": proc_name,
                    }),
                )
                .await
            }
            "resume" => {
                let _: FridaEmptyArgs = serde_json::from_value(arguments)?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request("resume", json!({}), sess.timeout_ms)
                    .await
            }
            "detach" => {
                let args: FridaDetachArgs = serde_json::from_value(arguments)?;
                let sid = require_session_id(session_id)?;
                let sess = {
                    let mut map = self.sessions.write().await;
                    map.remove(sid).ok_or_else(|| DebugError::SessionNotFound {
                        id: sid.to_string(),
                    })?
                };
                let mut res = sess
                    .worker
                    .request("detach", json!({ "kill": args.kill }), DEFAULT_TIMEOUT_MS)
                    .await?;
                if let Value::Object(ref mut map) = res {
                    map.insert("session_id".into(), json!(sid));
                }
                Ok(res)
            }
            "modules" => {
                let args: FridaModuleQueryArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit, MAX_PAGE_LIMIT)?;
                let filter = validate_optional_filter(args.filter.as_deref())?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        "modules",
                        json!({ "filter": filter, "offset": args.offset, "limit": limit }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "exports" | "imports" => {
                let args: FridaModuleSymbolsArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit, MAX_PAGE_LIMIT)?;
                let module_name = validate_non_empty(&args.module_name, "module_name", 1024)?;
                let filter = validate_optional_filter(args.filter.as_deref())?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        operation,
                        json!({
                            "module_name": module_name,
                            "filter": filter,
                            "offset": args.offset,
                            "limit": limit,
                        }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "ranges" => {
                let args: FridaRangesArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit, MAX_PAGE_LIMIT)?;
                let protection = validate_non_empty(&args.protection, "protection", 16)?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        "ranges",
                        json!({ "protection": protection, "offset": args.offset, "limit": limit }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "read_bytes" => {
                let args: FridaReadBytesArgs = serde_json::from_value(arguments)?;
                if args.size == 0 || args.size > MAX_READ_BYTES {
                    return Err(DebugError::InvalidParameter {
                        message: format!("size must be between 1 and {MAX_READ_BYTES}"),
                    });
                }
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        "read_bytes",
                        json!({ "address": format!("0x{:x}", args.address.0), "size": args.size }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "load_script" => {
                let args: FridaLoadScriptArgs = serde_json::from_value(arguments)?;
                if args.source.trim().is_empty()
                    || args.source.len() > MAX_SCRIPT_BYTES
                    || args.source.contains('\0')
                {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "source must contain 1 to {MAX_SCRIPT_BYTES} non-NUL bytes"
                        ),
                    });
                }
                let name = match args.name {
                    Some(ref n) => Some(validate_non_empty(n, "name", 128)?),
                    None => None,
                };
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        "load_script",
                        json!({ "source": args.source, "name": name }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "unload_script" => {
                let _: FridaEmptyArgs = serde_json::from_value(arguments)?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request("unload_script", json!({}), sess.timeout_ms)
                    .await
            }
            "rpc_call" => {
                let args: FridaRpcCallArgs = serde_json::from_value(arguments)?;
                let method = validate_non_empty(&args.method, "method", 128)?;
                if args.args.len() > 64 {
                    return Err(DebugError::InvalidParameter {
                        message: "args supports at most 64 arguments".into(),
                    });
                }
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request(
                        "rpc_call",
                        json!({ "method": method, "args": args.args }),
                        sess.timeout_ms,
                    )
                    .await
            }
            "events" => {
                let args: FridaEventsArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit, MAX_EVENT_LIMIT)?;
                let sess = self.get_session(session_id).await?;
                sess.worker
                    .request("events", json!({ "limit": limit }), sess.timeout_ms)
                    .await
            }
            _ => Err(DebugError::NotSupported {
                message: format!("Unknown instrumentation.frida operation '{operation}'"),
            }),
        }
    }

    async fn open_session(
        &self,
        python_path: PathBuf,
        timeout_ms: u32,
        op: &str,
        args: Value,
    ) -> Result<Value> {
        if self.closing.load(Ordering::Acquire) {
            return Err(DebugError::InvalidParameter {
                message: "Server is shutting down".into(),
            });
        }
        let _guard = self.lifecycle.lock().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(DebugError::InvalidParameter {
                message: "Server is shutting down".into(),
            });
        }
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            DebugError::InvalidParameter {
                message: format!(
                    "Maximum number of Frida instrumentation sessions ({MAX_FRIDA_SESSIONS}) reached"
                ),
            }
        })?;
        let worker = FridaWorker::spawn_worker(python_path, timeout_ms).await?;
        let mut res = match worker.request(op, args, timeout_ms).await {
            Ok(v) => v,
            Err(err) => {
                let _ = worker
                    .request("detach", json!({ "kill": op == "spawn" }), 2000)
                    .await;
                return Err(err);
            }
        };
        let sid = format!("frida-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        if let Value::Object(ref mut map) = res {
            map.insert("session_id".into(), json!(sid));
        }
        self.sessions.write().await.insert(
            sid,
            Arc::new(FridaSession {
                worker,
                timeout_ms,
                _permit: permit,
            }),
        );
        Ok(res)
    }

    async fn get_session(&self, session_id: Option<&str>) -> Result<Arc<FridaSession>> {
        let sid = require_session_id(session_id)?;
        let guard = self.sessions.read().await;
        guard
            .get(sid)
            .cloned()
            .ok_or_else(|| DebugError::SessionNotFound {
                id: sid.to_string(),
            })
    }

    pub async fn close_all(&self) {
        self.closing.store(true, Ordering::Release);
        let _guard = self.lifecycle.lock().await;
        let drained: Vec<Arc<FridaSession>> = {
            let mut map = self.sessions.write().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for sess in drained {
            let _ = time::timeout(
                CLEANUP_TIMEOUT,
                sess.worker
                    .request("detach", json!({ "kill": false }), DEFAULT_TIMEOUT_MS),
            )
            .await;
        }
    }
}

fn require_session_id(session_id: Option<&str>) -> Result<&str> {
    match session_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sid) => Ok(sid),
        None => Err(DebugError::InvalidParameter {
            message: "session_id is required".into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn resolves_explicit_python_errors_and_catalogue_invariants() {
        assert!(resolve_frida_python(Some(PathBuf::from("Z:\\missing\\python.exe"))).is_err());
        let ops = catalogue::entries();
        let names: BTreeSet<_> = ops.iter().map(|e| e.operation).collect();
        assert_eq!(names.len(), ops.len());
        for entry in &ops {
            if entry.mutates_state {
                assert_eq!(entry.dispatcher, catalogue::Dispatcher::Call);
            } else {
                assert_eq!(entry.dispatcher, catalogue::Dispatcher::Read);
            }
        }
        assert!(names.contains("processes"));
        assert!(names.contains("spawn"));
        assert!(names.contains("attach"));
        assert!(names.contains("read_bytes"));
        assert!(names.contains("load_script"));
        assert!(names.contains("events"));
    }

    #[tokio::test]
    async fn validates_frida_arguments_before_worker_spawn() {
        let mgr = FridaManager::default();
        assert!(mgr.call("attach", None, json!({})).await.is_err());
        assert!(mgr
            .call("attach", None, json!({"pid": 123, "process_name": "a.exe"}))
            .await
            .is_err());
        assert!(mgr
            .call("processes", None, json!({"limit": 0}))
            .await
            .is_err());
        assert!(mgr
            .call(
                "read_bytes",
                Some("missing"),
                json!({"address": "0x1000", "size": 0})
            )
            .await
            .is_err());
        assert!(mgr
            .call(
                "read_bytes",
                Some("missing"),
                json!({"address": "0x1000", "size": 65_537})
            )
            .await
            .is_err());
        assert!(matches!(
            mgr.call("modules", Some("frida-999"), json!({})).await,
            Err(DebugError::SessionNotFound { .. })
        ));
    }
}
