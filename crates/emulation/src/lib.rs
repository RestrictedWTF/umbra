pub mod catalogue;

use catalogue::{
    AngrCfgArgs, AngrDisassembleBlockArgs, AngrSolvePathArgs, QilingBinaryArgs,
    QilingShellcodeArgs, SpeakeasyPeArgs, SpeakeasyShellcodeArgs, TritonSolveConstraintsArgs,
    TritonTaintTraceArgs, UnicornCreateArgs, UnicornEmptyArgs, UnicornGetRegistersArgs,
    UnicornLoadBinaryArgs, UnicornMapMemoryArgs, UnicornReadMemoryArgs, UnicornRunArgs,
    UnicornSetRegistersArgs, UnicornSnapshotArgs, UnicornStepArgs, UnicornUnmapMemoryArgs,
    UnicornWriteMemoryArgs, MAX_ANGR_ACTIVE, MAX_ANGR_STEPS, MAX_API_COUNT_LIMIT,
    MAX_EXPORTS_LIMIT, MAX_INSTRUCTIONS_LIMIT, MAX_QILING_INSTRUCTIONS, MAX_READ_BYTES,
    MAX_REGION_BYTES, MAX_RUN_TIMEOUT_MS, MAX_SPEAKEASY_RUN_SECS, MAX_SPEAKEASY_TRACE,
    MAX_TIMEOUT_MS, MAX_TRACE_LIMIT, MAX_TRITON_INSTRUCTIONS, MAX_WRITE_BYTES,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use static_backends::binary::BinaryImageLayout;
use static_backends::identity::extract_file_identity;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Mutex, OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::time::{self, Instant};

const MAX_UNICORN_SESSIONS: usize = 16;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSTICS: usize = 32 * 1024;
const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SHELLCODE_FILE_BYTES: u64 = 1024 * 1024;
const PAGE_SIZE: u64 = 4096;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_emulation_worker.py', 'exec'))";
const UNICORN_WORKER_SCRIPT: &str = include_str!("unicorn_worker.py");
const SPEAKEASY_WORKER_SCRIPT: &str = include_str!("speakeasy_worker.py");
const ANGR_WORKER_SCRIPT: &str = include_str!("angr_worker.py");
const TRITON_WORKER_SCRIPT: &str = include_str!("triton_worker.py");
const QILING_WORKER_SCRIPT: &str = include_str!("qiling_worker.py");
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

struct UnicornWorker {
    requests: mpsc::Sender<Request>,
    abandoned: mpsc::Sender<()>,
    serial: Mutex<()>,
    next_id: AtomicU64,
}

struct UnicornSession {
    worker: UnicornWorker,
    timeout_ms: u32,
    _permit: OwnedSemaphorePermit,
}

pub struct EmulationManager {
    sessions: RwLock<HashMap<String, Arc<UnicornSession>>>,
    lifecycle: Mutex<()>,
    next_id: AtomicU64,
    closing: AtomicBool,
    permits: Arc<Semaphore>,
}

impl Default for EmulationManager {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            permits: Arc::new(Semaphore::new(MAX_UNICORN_SESSIONS)),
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

pub fn resolve_emulation_python_with_tools(
    tool_env: &str,
    uv_tools: &[&str],
    explicit: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() || !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "Emulation Python executable not found at '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    for env_key in [tool_env, "UMBRA_EMULATION_PYTHON"] {
        if let Some(raw) = std::env::var_os(env_key) {
            let path = PathBuf::from(raw);
            if !path.is_file() {
                return Err(DebugError::NotSupported {
                    message: format!("{env_key} points to missing file '{}'", path.display()),
                });
            }
            return Ok(path);
        }
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        for tool in uv_tools {
            let uv_python = PathBuf::from(&appdata)
                .join("uv")
                .join("tools")
                .join(tool)
                .join("Scripts")
                .join("python.exe");
            if uv_python.is_file() {
                return Ok(uv_python);
            }
        }
    }
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME") {
        for tool in uv_tools {
            let uv_python = PathBuf::from(&home)
                .join(".local")
                .join("share")
                .join("uv")
                .join("tools")
                .join(tool)
                .join("bin")
                .join("python");
            if uv_python.is_file() {
                return Ok(uv_python);
            }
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
        message: format!(
            "Emulation Python runtime not found. Install {} or set {tool_env} / UMBRA_EMULATION_PYTHON.",
            uv_tools.join("/")
        ),
    })
}

fn resolve_bytes_or_path(
    bytes: &Option<Vec<u8>>,
    path: &Option<String>,
    op_label: &str,
    max_file_bytes: u64,
) -> Result<Option<String>> {
    if bytes.is_some() == path.is_some() {
        return Err(DebugError::InvalidParameter {
            message: format!("Provide exactly one of 'bytes' or 'path' for {op_label}"),
        });
    }
    if let Some(raw) = bytes {
        if raw.is_empty() || raw.len() > MAX_WRITE_BYTES {
            return Err(DebugError::InvalidParameter {
                message: format!("bytes must be between 1 and {MAX_WRITE_BYTES} bytes"),
            });
        }
    }
    if let Some(p) = path {
        Ok(Some(
            validate_existing_file(p, "path", max_file_bytes)?
                .to_string_lossy()
                .into_owned(),
        ))
    } else {
        Ok(None)
    }
}

fn validate_timeout(timeout_ms: u32, max: u32) -> Result<u32> {
    if timeout_ms == 0 || timeout_ms > max {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be between 1 and {max}"),
        });
    }
    Ok(timeout_ms)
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

fn validate_existing_file(path: &str, label: &str, max_bytes: u64) -> Result<PathBuf> {
    let clean = validate_non_empty(path, label, 32_768)?;
    let resolved = Path::new(&clean).to_path_buf();
    if !resolved.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found or is not a file: {clean}"),
        });
    }
    let meta = std::fs::metadata(&resolved).map_err(|e| DebugError::InvalidParameter {
        message: format!("Failed to stat '{}': {e}", resolved.display()),
    })?;
    if meta.len() > max_bytes {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "{label} '{}' exceeds {max_bytes} byte limit ({} bytes)",
                resolved.display(),
                meta.len()
            ),
        });
    }
    Ok(resolved)
}

fn validate_aligned_range(address: u64, size: u64) -> Result<()> {
    if size == 0 || size > MAX_REGION_BYTES || !size.is_multiple_of(PAGE_SIZE) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "size must be a non-zero multiple of {PAGE_SIZE} up to {MAX_REGION_BYTES}"
            ),
        });
    }
    if !address.is_multiple_of(PAGE_SIZE) {
        return Err(DebugError::InvalidParameter {
            message: format!("address 0x{address:x} must be {PAGE_SIZE}-byte aligned"),
        });
    }
    if address.checked_add(size).is_none() {
        return Err(DebugError::InvalidParameter {
            message: "Memory range overflow".into(),
        });
    }
    Ok(())
}

fn validate_permissions(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.len() != 3
        || !lower
            .bytes()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b'-'))
    {
        return Err(DebugError::InvalidParameter {
            message: "permissions must be 3 chars from [r, w, x, -] (e.g. 'rwx', 'r-x')".into(),
        });
    }
    Ok(lower)
}

fn append_bounded(buf: &mut Vec<u8>, chunk: &[u8]) {
    if buf.len() >= MAX_DIAGNOSTICS {
        return;
    }
    let remaining = MAX_DIAGNOSTICS - buf.len();
    buf.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
}

async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::result::Result<usize, String> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if available.is_empty() {
            return Ok(buf.len());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > MAX_FRAME {
                return Err(format!("Emulation worker frame exceeded {MAX_FRAME} bytes"));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(buf.len().max(1));
        }
        if buf.len() + available.len() > MAX_FRAME {
            return Err(format!("Emulation worker frame exceeded {MAX_FRAME} bytes"));
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }
}

fn spawn_stderr_drain<R: AsyncRead + Unpin + Send + 'static>(
    stderr: R,
    diagnostics: Arc<std::sync::Mutex<Vec<u8>>>,
) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Ok(mut guard) = diagnostics.lock() {
                        append_bounded(&mut guard, &line);
                    }
                }
            }
        }
    });
}

fn format_diagnostics(diagnostics: &Arc<std::sync::Mutex<Vec<u8>>>) -> String {
    let raw = diagnostics
        .lock()
        .map(|guard| String::from_utf8_lossy(&guard).trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        String::new()
    } else {
        format!("; stderr: {raw}")
    }
}

fn map_worker_error(err: &Value) -> DebugError {
    let code = err.get("code").and_then(Value::as_str).unwrap_or("target");
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Emulation worker error")
        .to_string();
    match code {
        "invalid" => DebugError::InvalidParameter { message },
        "not_supported" => DebugError::NotSupported { message },
        "timeout" => DebugError::Timeout,
        _ => DebugError::Target { message },
    }
}

fn configure_python_command(python: &Path) -> Command {
    let mut cmd = Command::new(python);
    cmd.arg("-u")
        .arg("-c")
        .arg(WORKER_BOOTSTRAP)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

async fn write_worker_bootstrap(
    stdin: &mut tokio::process::ChildStdin,
    script: &str,
) -> Result<()> {
    let encoded = serde_json::to_string(script)?;
    stdin
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| DebugError::Target {
            message: format!("Failed sending worker bootstrap script: {e}"),
        })?;
    stdin
        .write_all(b"\n")
        .await
        .map_err(|e| DebugError::Target {
            message: format!("Failed terminating worker bootstrap line: {e}"),
        })?;
    stdin.flush().await.map_err(|e| DebugError::Target {
        message: format!("Failed flushing worker bootstrap script: {e}"),
    })
}

async fn reap_child(mut child: Child) {
    let _ = child.kill().await;
    let _ = time::timeout(Duration::from_secs(3), child.wait()).await;
}

impl UnicornWorker {
    async fn spawn(python: PathBuf, startup_timeout: Duration) -> Result<(Self, Value)> {
        let mut child =
            configure_python_command(&python)
                .spawn()
                .map_err(|e| DebugError::NotSupported {
                    message: format!(
                        "Failed starting Unicorn Python worker '{}': {e}",
                        python.display()
                    ),
                })?;
        let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
            message: "Unicorn worker missing stdin handle".into(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
            message: "Unicorn worker missing stdout handle".into(),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
            message: "Unicorn worker missing stderr handle".into(),
        })?;
        let diagnostics = Arc::new(std::sync::Mutex::new(Vec::new()));
        spawn_stderr_drain(stderr, Arc::clone(&diagnostics));

        if let Err(err) = write_worker_bootstrap(&mut stdin, UNICORN_WORKER_SCRIPT).await {
            reap_child(child).await;
            return Err(err);
        }

        let mut reader = BufReader::new(stdout);
        let mut buf = Vec::new();
        let ready =
            match time::timeout(startup_timeout, read_line_bounded(&mut reader, &mut buf)).await {
                Ok(Ok(n)) if n > 0 => match serde_json::from_slice::<Value>(&buf) {
                    Ok(v) => v,
                    Err(e) => {
                        reap_child(child).await;
                        return Err(DebugError::Target {
                            message: format!(
                                "Invalid Unicorn worker handshake JSON: {e}{}",
                                format_diagnostics(&diagnostics)
                            ),
                        });
                    }
                },
                Ok(Ok(_)) => {
                    reap_child(child).await;
                    return Err(DebugError::NotSupported {
                        message: format!(
                            "Unicorn worker closed before handshake{}",
                            format_diagnostics(&diagnostics)
                        ),
                    });
                }
                Ok(Err(e)) => {
                    reap_child(child).await;
                    return Err(DebugError::Target {
                        message: format!("Unicorn worker read failed: {e}"),
                    });
                }
                Err(_) => {
                    reap_child(child).await;
                    return Err(DebugError::Timeout);
                }
            };

        if !ready.get("ready").and_then(Value::as_bool).unwrap_or(false) {
            reap_child(child).await;
            return Err(DebugError::NotSupported {
                message: format!(
                    "{}{}",
                    ready
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("Unicorn Python package unavailable"),
                    format_diagnostics(&diagnostics)
                ),
            });
        }

        let (req_tx, mut req_rx) = mpsc::channel::<Request>(8);
        let (aban_tx, mut aban_rx) = mpsc::channel::<()>(8);

        tokio::spawn(async move {
            while let Some(req) = req_rx.recv().await {
                let op = req.op;
                let id = req.id;
                let payload = json!({
                    "id": id,
                    "op": op,
                    "arguments": req.arguments,
                });
                let encoded = match serde_json::to_string(&payload) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = req.response.send(Err(e.into()));
                        continue;
                    }
                };
                if stdin.write_all(encoded.as_bytes()).await.is_err()
                    || stdin.write_all(b"\n").await.is_err()
                    || stdin.flush().await.is_err()
                {
                    let _ = req.response.send(Err(DebugError::Target {
                        message: format!(
                            "Failed writing to Unicorn worker{}",
                            format_diagnostics(&diagnostics)
                        ),
                    }));
                    break;
                }

                let read_fut = read_line_bounded(&mut reader, &mut buf);
                tokio::select! {
                    biased;
                    res = time::timeout_at(req.deadline, read_fut) => {
                        match res {
                            Ok(Ok(0)) => {
                                let _ = req.response.send(Err(DebugError::Target {
                                    message: format!(
                                        "Unicorn worker exited unexpectedly{}",
                                        format_diagnostics(&diagnostics)
                                    ),
                                }));
                                break;
                            }
                            Ok(Ok(_)) => {
                                let parsed = serde_json::from_slice::<Value>(&buf)
                                    .map_err(|e| DebugError::Target {
                                        message: format!("Invalid Unicorn worker JSON: {e}"),
                                    })
                                    .and_then(|val| {
                                        if let Some(err) = val.get("error") {
                                            Err(map_worker_error(err))
                                        } else {
                                            Ok(val.get("result").cloned().unwrap_or(Value::Null))
                                        }
                                    });
                                let _ = req.response.send(parsed);
                            }
                            Ok(Err(e)) => {
                                let _ = req.response.send(Err(DebugError::Target {
                                    message: format!("Unicorn worker read failed: {e}"),
                                }));
                                break;
                            }
                            Err(_) => {
                                let _ = req.response.send(Err(DebugError::Timeout));
                                break;
                            }
                        }
                    }
                    Some(_) = aban_rx.recv() => break,
                }
                if op == "shutdown" {
                    break;
                }
            }
            reap_child(child).await;
        });

        Ok((
            Self {
                requests: req_tx,
                abandoned: aban_tx,
                serial: Mutex::new(()),
                next_id: AtomicU64::new(1),
            },
            ready,
        ))
    }

    async fn request(&self, op: &str, arguments: Value, timeout: Duration) -> Result<Value> {
        let _lock = self.serial.lock().await;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.requests
            .send(Request {
                id,
                op: op.to_string(),
                arguments,
                deadline: Instant::now() + timeout,
                response: tx,
            })
            .await
            .map_err(|_| DebugError::Target {
                message: "Unicorn worker has closed".into(),
            })?;
        let mut guard = CompletionGuard {
            abandoned: self.abandoned.clone(),
            armed: true,
        };
        let res = rx.await.map_err(|_| DebugError::Target {
            message: "Unicorn worker closed before answering".into(),
        })?;
        guard.armed = false;
        res
    }

    async fn shutdown(&self) {
        let _ = self.request("shutdown", json!({}), CLEANUP_TIMEOUT).await;
    }
}

fn prepare_load_binary_payload(args: &UnicornLoadBinaryArgs) -> Result<Value> {
    let resolved = validate_existing_file(&args.path, "path", MAX_BINARY_BYTES)?;
    let resolved_str = resolved.to_string_lossy().into_owned();
    let (file_id, layout): (_, BinaryImageLayout) = extract_file_identity(&resolved_str)?;
    let entry_rva = if let Some(ref pe) = file_id.pe {
        u64::from(pe.entry_point_rva)
    } else if let Some(ref elf) = file_id.elf {
        elf.e_entry.saturating_sub(file_id.image_base)
    } else if let Some(ref macho) = file_id.macho {
        macho.entry_point.saturating_sub(file_id.image_base)
    } else {
        0
    };
    let module_base = args.module_base.map(|a| a.0).unwrap_or(layout.image_base);
    let mut segments = Vec::new();
    if layout.header_bytes > 0 {
        segments.push(json!({
            "name": "headers",
            "rva": 0u64,
            "virtual_size": layout.header_bytes,
            "file_offset": 0u64,
            "raw_size": layout.header_bytes,
            "permissions": "r--",
        }));
    }
    for sec in &layout.sections {
        let perms = format!(
            "{}{}{}",
            if sec.readable { 'r' } else { '-' },
            if sec.writable { 'w' } else { '-' },
            if sec.executable { 'x' } else { '-' }
        );
        segments.push(json!({
            "name": sec.name,
            "rva": sec.virtual_address,
            "virtual_size": sec.virtual_size,
            "file_offset": sec.file_offset,
            "raw_size": if sec.uninitialized { 0 } else { sec.raw_size },
            "permissions": perms,
        }));
    }
    Ok(json!({
        "path": file_id.path,
        "module_base": format!("0x{module_base:x}"),
        "entry_rva": entry_rva,
        "set_pc": args.set_pc,
        "segments": segments,
    }))
}

impl EmulationManager {
    pub async fn call_unicorn(
        &self,
        operation: &str,
        session_id: Option<&str>,
        arguments: Value,
    ) -> Result<Value> {
        match operation {
            "create" => {
                let args: UnicornCreateArgs = serde_json::from_value(arguments)?;
                let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
                if let Some(sz) = args.stack_size {
                    validate_aligned_range(args.stack_address.map(|a| a.0).unwrap_or(0x1000), sz)?;
                } else if let Some(addr) = args.stack_address {
                    validate_aligned_range(addr.0, 256 * 1024)?;
                }
                if self.closing.load(Ordering::Acquire) {
                    return Err(DebugError::Target {
                        message: "Server is shutting down".into(),
                    });
                }
                let python = resolve_emulation_python_with_tools(
                    "UMBRA_UNICORN_PYTHON",
                    &["speakeasy-emulator", "unicorn", "qiling"],
                    args.python_executable,
                )?;
                let _lifecycle = self.lifecycle.lock().await;
                if self.closing.load(Ordering::Acquire) {
                    return Err(DebugError::Target {
                        message: "Server is shutting down".into(),
                    });
                }
                let permit =
                    Arc::clone(&self.permits)
                        .try_acquire_owned()
                        .map_err(|_| DebugError::InvalidParameter {
                            message: format!(
                                "Maximum concurrent Unicorn session limit ({MAX_UNICORN_SESSIONS}) reached"
                            ),
                        })?;
                let timeout = Duration::from_millis(u64::from(timeout_ms));
                let (worker, ready) = UnicornWorker::spawn(python, timeout).await?;
                let init_payload = json!({
                    "arch": serde_json::to_value(args.arch)?,
                    "endianness": serde_json::to_value(args.endianness)?,
                    "map_stack": args.map_stack,
                    "stack_address": args.stack_address,
                    "stack_size": args.stack_size,
                });
                let init_res = match worker.request("init", init_payload, timeout).await {
                    Ok(v) => v,
                    Err(e) => {
                        worker.shutdown().await;
                        return Err(e);
                    }
                };
                let sid = format!("emu-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
                let session = Arc::new(UnicornSession {
                    worker,
                    timeout_ms,
                    _permit: permit,
                });
                self.sessions.write().await.insert(sid.clone(), session);
                Ok(json!({
                    "session_id": sid,
                    "unicorn_version": ready.get("unicorn_version").cloned().unwrap_or(Value::Null),
                    "arch": init_res.get("arch"),
                    "endianness": init_res.get("endianness"),
                    "stack": init_res.get("stack"),
                    "registers": init_res.get("registers"),
                }))
            }
            "close" => {
                let _: UnicornEmptyArgs = serde_json::from_value(arguments)?;
                let sid = require_session_id(session_id)?;
                let _lifecycle = self.lifecycle.lock().await;
                let session = self.get_session(sid).await?;
                session.worker.shutdown().await;
                self.sessions.write().await.remove(sid);
                Ok(json!({"session_id": sid, "closed": true}))
            }
            other => {
                let sid = require_session_id(session_id)?;
                let session = self.get_session(sid).await?;
                let timeout = Duration::from_millis(u64::from(session.timeout_ms));
                match other {
                    "map_memory" => {
                        let args: UnicornMapMemoryArgs = serde_json::from_value(arguments)?;
                        validate_aligned_range(args.address.0, args.size)?;
                        let perms = validate_permissions(&args.permissions)?;
                        session
                            .worker
                            .request(
                                "map_memory",
                                json!({
                                    "address": args.address,
                                    "size": args.size,
                                    "permissions": perms,
                                }),
                                timeout,
                            )
                            .await
                    }
                    "unmap_memory" => {
                        let args: UnicornUnmapMemoryArgs = serde_json::from_value(arguments)?;
                        validate_aligned_range(args.address.0, args.size)?;
                        session
                            .worker
                            .request(
                                "unmap_memory",
                                json!({
                                    "address": args.address,
                                    "size": args.size,
                                }),
                                timeout,
                            )
                            .await
                    }
                    "load_binary" => {
                        let args: UnicornLoadBinaryArgs = serde_json::from_value(arguments)?;
                        let payload =
                            tokio::task::spawn_blocking(move || prepare_load_binary_payload(&args))
                                .await
                                .map_err(|e| DebugError::Com {
                                    message: format!("Binary preparation panicked: {e}"),
                                })??;
                        session
                            .worker
                            .request("load_binary", payload, timeout)
                            .await
                    }
                    "write_memory" => {
                        let args: UnicornWriteMemoryArgs = serde_json::from_value(arguments)?;
                        if args.data.is_empty() || args.data.len() > MAX_WRITE_BYTES {
                            return Err(DebugError::InvalidParameter {
                                message: format!(
                                    "data must be between 1 and {MAX_WRITE_BYTES} bytes"
                                ),
                            });
                        }
                        session
                            .worker
                            .request(
                                "write_memory",
                                json!({
                                    "address": args.address,
                                    "data": args.data,
                                }),
                                timeout,
                            )
                            .await
                    }
                    "read_memory" => {
                        let args: UnicornReadMemoryArgs = serde_json::from_value(arguments)?;
                        if args.size == 0 || args.size > MAX_READ_BYTES {
                            return Err(DebugError::InvalidParameter {
                                message: format!("size must be between 1 and {MAX_READ_BYTES}"),
                            });
                        }
                        session
                            .worker
                            .request(
                                "read_memory",
                                json!({
                                    "address": args.address,
                                    "size": args.size,
                                }),
                                timeout,
                            )
                            .await
                    }
                    "regions" => {
                        let _: UnicornEmptyArgs = serde_json::from_value(arguments)?;
                        session.worker.request("regions", json!({}), timeout).await
                    }
                    "get_registers" => {
                        let args: UnicornGetRegistersArgs = serde_json::from_value(arguments)?;
                        session
                            .worker
                            .request("get_registers", json!({"names": args.names}), timeout)
                            .await
                    }
                    "set_registers" => {
                        let args: UnicornSetRegistersArgs = serde_json::from_value(arguments)?;
                        if args.registers.is_empty() {
                            return Err(DebugError::InvalidParameter {
                                message: "registers must not be empty".into(),
                            });
                        }
                        session
                            .worker
                            .request(
                                "set_registers",
                                json!({"registers": args.registers}),
                                timeout,
                            )
                            .await
                    }
                    "run" => {
                        let args: UnicornRunArgs = serde_json::from_value(arguments)?;
                        if args.max_instructions == 0
                            || args.max_instructions > MAX_INSTRUCTIONS_LIMIT
                        {
                            return Err(DebugError::InvalidParameter {
                                message: format!(
                                    "max_instructions must be between 1 and {MAX_INSTRUCTIONS_LIMIT}"
                                ),
                            });
                        }
                        let run_ms = validate_timeout(args.timeout_ms, MAX_RUN_TIMEOUT_MS)?;
                        if args.max_trace == 0 || args.max_trace > MAX_TRACE_LIMIT {
                            return Err(DebugError::InvalidParameter {
                                message: format!(
                                    "max_trace must be between 1 and {MAX_TRACE_LIMIT}"
                                ),
                            });
                        }
                        let worker_timeout = Duration::from_millis(u64::from(run_ms) + 5_000);
                        session
                            .worker
                            .request(
                                "run",
                                json!({
                                    "start_address": args.start_address,
                                    "until_address": args.until_address,
                                    "stop_addresses": args.stop_addresses,
                                    "max_instructions": args.max_instructions,
                                    "timeout_ms": run_ms,
                                    "trace_instructions": args.trace_instructions,
                                    "trace_memory": args.trace_memory,
                                    "max_trace": args.max_trace,
                                }),
                                worker_timeout,
                            )
                            .await
                    }
                    "step" => {
                        let args: UnicornStepArgs = serde_json::from_value(arguments)?;
                        if args.count == 0 || args.count > 1000 {
                            return Err(DebugError::InvalidParameter {
                                message: "count must be between 1 and 1000".into(),
                            });
                        }
                        if args.max_trace == 0 || args.max_trace > MAX_TRACE_LIMIT {
                            return Err(DebugError::InvalidParameter {
                                message: format!(
                                    "max_trace must be between 1 and {MAX_TRACE_LIMIT}"
                                ),
                            });
                        }
                        session
                            .worker
                            .request(
                                "step",
                                json!({
                                    "count": args.count,
                                    "trace_memory": args.trace_memory,
                                    "max_trace": args.max_trace,
                                }),
                                timeout,
                            )
                            .await
                    }
                    "snapshot" => {
                        let args: UnicornSnapshotArgs = serde_json::from_value(arguments)?;
                        if args.action != catalogue::SnapshotAction::List {
                            let name = args.name.as_deref().unwrap_or("");
                            validate_non_empty(name, "name", 128)?;
                        }
                        session
                            .worker
                            .request(
                                "snapshot",
                                json!({
                                    "action": serde_json::to_value(args.action)?,
                                    "name": args.name,
                                }),
                                timeout,
                            )
                            .await
                    }
                    _ => Err(DebugError::NotSupported {
                        message: format!("Unknown Unicorn operation '{other}'"),
                    }),
                }
            }
        }
    }

    async fn get_session(&self, session_id: &str) -> Result<Arc<UnicornSession>> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| DebugError::SessionNotFound {
                id: session_id.to_string(),
            })
    }

    pub async fn close_all(&self) {
        self.closing.store(true, Ordering::Release);
        let _lifecycle = self.lifecycle.lock().await;
        let entries: Vec<(String, Arc<UnicornSession>)> = {
            let mut guard = self.sessions.write().await;
            guard.drain().collect()
        };
        for (_, session) in entries {
            session.worker.shutdown().await;
        }
    }
}

fn require_session_id(session_id: Option<&str>) -> Result<&str> {
    let sid = session_id.map(str::trim).unwrap_or_default();
    if sid.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "session_id is required for this Unicorn operation".into(),
        });
    }
    Ok(sid)
}

async fn run_one_shot_worker(
    python: PathBuf,
    script: &str,
    payload: Value,
    timeout: Duration,
) -> Result<Value> {
    let mut child =
        configure_python_command(&python)
            .spawn()
            .map_err(|e| DebugError::NotSupported {
                message: format!(
                    "Failed starting Speakeasy Python worker '{}': {e}",
                    python.display()
                ),
            })?;
    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
        message: "Speakeasy worker missing stdin handle".into(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "Speakeasy worker missing stdout handle".into(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "Speakeasy worker missing stderr handle".into(),
    })?;
    let diagnostics = Arc::new(std::sync::Mutex::new(Vec::new()));
    spawn_stderr_drain(stderr, Arc::clone(&diagnostics));

    if let Err(err) = write_worker_bootstrap(&mut stdin, script).await {
        reap_child(child).await;
        return Err(err);
    }

    let request_line = serde_json::to_string(&payload)?;
    if let Err(err) = async {
        stdin
            .write_all(request_line.as_bytes())
            .await
            .map_err(|e| DebugError::Target {
                message: format!("Failed writing Speakeasy request: {e}"),
            })?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|e| DebugError::Target {
                message: format!("Failed terminating Speakeasy request: {e}"),
            })?;
        stdin.flush().await.map_err(|e| DebugError::Target {
            message: format!("Failed flushing Speakeasy request: {e}"),
        })?;
        drop(stdin);
        Ok::<(), DebugError>(())
    }
    .await
    {
        reap_child(child).await;
        return Err(err);
    }

    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    let res = time::timeout(timeout, read_line_bounded(&mut reader, &mut buf)).await;
    let out = match res {
        Ok(Ok(n)) if n > 0 => match serde_json::from_slice::<Value>(&buf) {
            Ok(val) => {
                if val.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                    Ok(val.get("result").cloned().unwrap_or(Value::Null))
                } else if let Some(err) = val.get("error") {
                    Err(map_worker_error(err))
                } else {
                    Err(DebugError::Target {
                        message: format!(
                            "Speakeasy worker returned malformed response{}",
                            format_diagnostics(&diagnostics)
                        ),
                    })
                }
            }
            Err(e) => Err(DebugError::Target {
                message: format!(
                    "Invalid Speakeasy worker JSON: {e}{}",
                    format_diagnostics(&diagnostics)
                ),
            }),
        },
        Ok(Ok(_)) => Err(DebugError::NotSupported {
            message: format!(
                "Speakeasy worker exited without output{}",
                format_diagnostics(&diagnostics)
            ),
        }),
        Ok(Err(e)) => Err(DebugError::Target {
            message: format!(
                "Speakeasy worker read failed: {e}{}",
                format_diagnostics(&diagnostics)
            ),
        }),
        Err(_) => Err(DebugError::Timeout),
    };
    reap_child(child).await;
    out
}

pub async fn call_speakeasy(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "emulate_pe" => {
            let args: SpeakeasyPeArgs = serde_json::from_value(arguments)?;
            if args.max_api_count == 0 || args.max_api_count > MAX_API_COUNT_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_api_count must be between 1 and {MAX_API_COUNT_LIMIT}"),
                });
            }
            if args.emulation_timeout_secs == 0
                || args.emulation_timeout_secs > MAX_SPEAKEASY_RUN_SECS
            {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "emulation_timeout_secs must be between 1 and {MAX_SPEAKEASY_RUN_SECS}"
                    ),
                });
            }
            if args.max_trace_entries == 0 || args.max_trace_entries > MAX_SPEAKEASY_TRACE {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_trace_entries must be between 1 and {MAX_SPEAKEASY_TRACE}"
                    ),
                });
            }
            if args.export_names.len() > MAX_EXPORTS_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!("export_names may contain at most {MAX_EXPORTS_LIMIT} names"),
                });
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let resolved = validate_existing_file(&args.path, "path", MAX_BINARY_BYTES)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_SPEAKEASY_PYTHON",
                &["speakeasy-emulator"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "emulate_pe",
                "arguments": {
                    "path": resolved.to_string_lossy(),
                    "run_exports": args.run_exports,
                    "export_names": args.export_names,
                    "command_line": args.command_line,
                    "max_api_count": args.max_api_count,
                    "emulation_timeout_secs": args.emulation_timeout_secs,
                    "max_trace_entries": args.max_trace_entries,
                }
            });
            run_one_shot_worker(
                python,
                SPEAKEASY_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        "emulate_shellcode" => {
            let args: SpeakeasyShellcodeArgs = serde_json::from_value(arguments)?;
            let resolved_path = resolve_bytes_or_path(
                &args.bytes,
                &args.path,
                "emulate_shellcode",
                MAX_SHELLCODE_FILE_BYTES,
            )?;
            if args.max_api_count == 0 || args.max_api_count > MAX_API_COUNT_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_api_count must be between 1 and {MAX_API_COUNT_LIMIT}"),
                });
            }
            if args.emulation_timeout_secs == 0
                || args.emulation_timeout_secs > MAX_SPEAKEASY_RUN_SECS
            {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "emulation_timeout_secs must be between 1 and {MAX_SPEAKEASY_RUN_SECS}"
                    ),
                });
            }
            if args.max_trace_entries == 0 || args.max_trace_entries > MAX_SPEAKEASY_TRACE {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_trace_entries must be between 1 and {MAX_SPEAKEASY_TRACE}"
                    ),
                });
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_SPEAKEASY_PYTHON",
                &["speakeasy-emulator"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "emulate_shellcode",
                "arguments": {
                    "bytes": args.bytes,
                    "path": resolved_path,
                    "arch": serde_json::to_value(args.arch)?,
                    "offset": args.offset,
                    "max_api_count": args.max_api_count,
                    "emulation_timeout_secs": args.emulation_timeout_secs,
                    "max_trace_entries": args.max_trace_entries,
                }
            });
            run_one_shot_worker(
                python,
                SPEAKEASY_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        other => Err(DebugError::NotSupported {
            message: format!("Unknown Speakeasy operation '{other}'"),
        }),
    }
}

pub async fn call_angr(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "cfg" => {
            let args: AngrCfgArgs = serde_json::from_value(arguments)?;
            if args.limit == 0 || args.limit > 500 {
                return Err(DebugError::InvalidParameter {
                    message: "limit must be between 1 and 500".into(),
                });
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let resolved = validate_existing_file(&args.path, "path", MAX_BINARY_BYTES)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_ANGR_PYTHON",
                &["angr"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "cfg",
                "arguments": {
                    "path": resolved.to_string_lossy(),
                    "base_address": args.base_address,
                    "filter": args.filter,
                    "offset": args.offset,
                    "limit": args.limit,
                    "function_address": args.function_address,
                    "include_edges": args.include_edges,
                }
            });
            run_one_shot_worker(
                python,
                ANGR_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        "solve_path" => {
            let args: AngrSolvePathArgs = serde_json::from_value(arguments)?;
            let resolved_path =
                resolve_bytes_or_path(&args.bytes, &args.path, "solve_path", MAX_BINARY_BYTES)?;
            if args.bytes.is_some() && args.arch.as_deref().map(str::trim).unwrap_or("").is_empty()
            {
                return Err(DebugError::InvalidParameter {
                    message: "arch is required when solving raw bytes in angr.solve_path".into(),
                });
            }
            if args.find_addresses.is_empty() || args.find_addresses.len() > 64 {
                return Err(DebugError::InvalidParameter {
                    message: "find_addresses must contain 1 to 64 addresses".into(),
                });
            }
            if args.avoid_addresses.len() > 128 {
                return Err(DebugError::InvalidParameter {
                    message: "avoid_addresses may contain at most 128 addresses".into(),
                });
            }
            if let Some(len) = args.stdin_len {
                if len == 0 || len > 1024 {
                    return Err(DebugError::InvalidParameter {
                        message: "stdin_len must be between 1 and 1024".into(),
                    });
                }
            }
            if args.argv_lens.len() > 8 || args.argv_lens.iter().any(|&l| l == 0 || l > 256) {
                return Err(DebugError::InvalidParameter {
                    message: "argv_lens allows up to 8 arguments, each 1..=256 bytes".into(),
                });
            }
            for spec in &args.symbolic_memory {
                if spec.size == 0 || spec.size > 1024 {
                    return Err(DebugError::InvalidParameter {
                        message: "symbolic_memory size must be between 1 and 1024".into(),
                    });
                }
            }
            if args.max_steps == 0 || args.max_steps > MAX_ANGR_STEPS {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_steps must be between 1 and {MAX_ANGR_STEPS}"),
                });
            }
            if args.max_active == 0 || args.max_active > MAX_ANGR_ACTIVE {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_active must be between 1 and {MAX_ANGR_ACTIVE}"),
                });
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_ANGR_PYTHON",
                &["angr"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "solve_path",
                "arguments": {
                    "path": resolved_path,
                    "bytes": args.bytes,
                    "arch": args.arch,
                    "base_address": args.base_address,
                    "start_address": args.start_address,
                    "find_addresses": args.find_addresses,
                    "avoid_addresses": args.avoid_addresses,
                    "stdin_len": args.stdin_len,
                    "argv_lens": args.argv_lens,
                    "symbolic_registers": args.symbolic_registers,
                    "symbolic_memory": args.symbolic_memory,
                    "initial_registers": args.initial_registers,
                    "printable_ascii": args.printable_ascii,
                    "max_steps": args.max_steps,
                    "max_active": args.max_active,
                }
            });
            run_one_shot_worker(
                python,
                ANGR_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        "disassemble_block" => {
            let args: AngrDisassembleBlockArgs = serde_json::from_value(arguments)?;
            let resolved_path = resolve_bytes_or_path(
                &args.bytes,
                &args.path,
                "disassemble_block",
                MAX_BINARY_BYTES,
            )?;
            if args.bytes.is_some() && args.arch.as_deref().map(str::trim).unwrap_or("").is_empty()
            {
                return Err(DebugError::InvalidParameter {
                    message: "arch is required when lifting raw bytes in angr.disassemble_block"
                        .into(),
                });
            }
            if let Some(n) = args.num_inst {
                if n == 0 || n > 256 {
                    return Err(DebugError::InvalidParameter {
                        message: "num_inst must be between 1 and 256".into(),
                    });
                }
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_ANGR_PYTHON",
                &["angr"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "disassemble_block",
                "arguments": {
                    "path": resolved_path,
                    "bytes": args.bytes,
                    "arch": args.arch,
                    "base_address": args.base_address,
                    "address": args.address,
                    "num_inst": args.num_inst,
                }
            });
            run_one_shot_worker(
                python,
                ANGR_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        other => Err(DebugError::NotSupported {
            message: format!("Unknown angr operation '{other}'"),
        }),
    }
}

pub async fn call_triton(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "taint_trace" => {
            let args: TritonTaintTraceArgs = serde_json::from_value(arguments)?;
            let resolved_path = resolve_bytes_or_path(
                &args.bytes,
                &args.path,
                "taint_trace",
                MAX_SHELLCODE_FILE_BYTES,
            )?;
            if args.max_instructions == 0 || args.max_instructions > MAX_TRITON_INSTRUCTIONS {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_instructions must be between 1 and {MAX_TRITON_INSTRUCTIONS}"
                    ),
                });
            }
            for spec in &args.tainted_memory {
                if spec.size == 0 || spec.size > 1024 {
                    return Err(DebugError::InvalidParameter {
                        message: "tainted_memory size must be between 1 and 1024".into(),
                    });
                }
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_TRITON_PYTHON",
                &["triton"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "taint_trace",
                "arguments": {
                    "bytes": args.bytes,
                    "path": resolved_path,
                    "arch": serde_json::to_value(args.arch)?,
                    "base_address": args.base_address,
                    "start_address": args.start_address,
                    "until_address": args.until_address,
                    "max_instructions": args.max_instructions,
                    "tainted_registers": args.tainted_registers,
                    "tainted_memory": args.tainted_memory,
                    "initial_registers": args.initial_registers,
                    "initial_memory": args.initial_memory,
                }
            });
            run_one_shot_worker(
                python,
                TRITON_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        "solve_constraints" => {
            let args: TritonSolveConstraintsArgs = serde_json::from_value(arguments)?;
            let resolved_path = resolve_bytes_or_path(
                &args.bytes,
                &args.path,
                "solve_constraints",
                MAX_SHELLCODE_FILE_BYTES,
            )?;
            if args.max_instructions == 0 || args.max_instructions > MAX_TRITON_INSTRUCTIONS {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_instructions must be between 1 and {MAX_TRITON_INSTRUCTIONS}"
                    ),
                });
            }
            if args.target_register.is_none() && args.target_memory.is_none() {
                return Err(DebugError::InvalidParameter {
                    message: "Provide target_register or target_memory to solve_constraints".into(),
                });
            }
            for spec in &args.symbolic_memory {
                if spec.size == 0 || spec.size > 1024 {
                    return Err(DebugError::InvalidParameter {
                        message: "symbolic_memory size must be between 1 and 1024".into(),
                    });
                }
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_TRITON_PYTHON",
                &["triton"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "solve_constraints",
                "arguments": {
                    "bytes": args.bytes,
                    "path": resolved_path,
                    "arch": serde_json::to_value(args.arch)?,
                    "base_address": args.base_address,
                    "start_address": args.start_address,
                    "until_address": args.until_address,
                    "max_instructions": args.max_instructions,
                    "symbolic_registers": args.symbolic_registers,
                    "symbolic_memory": args.symbolic_memory,
                    "initial_registers": args.initial_registers,
                    "initial_memory": args.initial_memory,
                    "target_register": args.target_register,
                    "target_memory": args.target_memory,
                    "printable_ascii": args.printable_ascii,
                }
            });
            run_one_shot_worker(
                python,
                TRITON_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        other => Err(DebugError::NotSupported {
            message: format!("Unknown Triton operation '{other}'"),
        }),
    }
}

pub async fn call_qiling(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "emulate_shellcode" => {
            let args: QilingShellcodeArgs = serde_json::from_value(arguments)?;
            let resolved_path = resolve_bytes_or_path(
                &args.bytes,
                &args.path,
                "emulate_shellcode",
                MAX_SHELLCODE_FILE_BYTES,
            )?;
            if args.max_instructions == 0 || args.max_instructions > 1_000_000 {
                return Err(DebugError::InvalidParameter {
                    message: "max_instructions must be between 1 and 1000000".into(),
                });
            }
            if args.emulation_timeout_secs == 0
                || args.emulation_timeout_secs > MAX_SPEAKEASY_RUN_SECS
            {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "emulation_timeout_secs must be between 1 and {MAX_SPEAKEASY_RUN_SECS}"
                    ),
                });
            }
            if args.max_trace_entries == 0 || args.max_trace_entries > MAX_SPEAKEASY_TRACE {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_trace_entries must be between 1 and {MAX_SPEAKEASY_TRACE}"
                    ),
                });
            }
            if let Some(ref rf) = args.rootfs {
                let p = Path::new(rf.trim());
                if rf.trim().is_empty() || !p.is_dir() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("rootfs directory not found: {rf}"),
                    });
                }
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_QILING_PYTHON",
                &["qiling"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "emulate_shellcode",
                "arguments": {
                    "bytes": args.bytes,
                    "path": resolved_path,
                    "arch": serde_json::to_value(args.arch)?,
                    "ostype": serde_json::to_value(args.ostype)?,
                    "rootfs": args.rootfs,
                    "max_instructions": args.max_instructions,
                    "emulation_timeout_secs": args.emulation_timeout_secs,
                    "max_trace_entries": args.max_trace_entries,
                }
            });
            run_one_shot_worker(
                python,
                QILING_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        "emulate_binary" => {
            let args: QilingBinaryArgs = serde_json::from_value(arguments)?;
            if args.max_instructions == 0 || args.max_instructions > MAX_QILING_INSTRUCTIONS {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_instructions must be between 1 and {MAX_QILING_INSTRUCTIONS}"
                    ),
                });
            }
            if args.emulation_timeout_secs == 0
                || args.emulation_timeout_secs > MAX_SPEAKEASY_RUN_SECS
            {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "emulation_timeout_secs must be between 1 and {MAX_SPEAKEASY_RUN_SECS}"
                    ),
                });
            }
            if args.max_trace_entries == 0 || args.max_trace_entries > MAX_SPEAKEASY_TRACE {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "max_trace_entries must be between 1 and {MAX_SPEAKEASY_TRACE}"
                    ),
                });
            }
            let resolved = validate_existing_file(&args.path, "path", MAX_BINARY_BYTES)?;
            if let Some(ref rf) = args.rootfs {
                let p = Path::new(rf.trim());
                if rf.trim().is_empty() || !p.is_dir() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("rootfs directory not found: {rf}"),
                    });
                }
            }
            let timeout_ms = validate_timeout(args.timeout_ms, MAX_TIMEOUT_MS)?;
            let python = resolve_emulation_python_with_tools(
                "UMBRA_QILING_PYTHON",
                &["qiling"],
                args.python_executable,
            )?;
            let payload = json!({
                "op": "emulate_binary",
                "arguments": {
                    "path": resolved.to_string_lossy(),
                    "rootfs": args.rootfs,
                    "argv": args.argv,
                    "env": args.env,
                    "max_instructions": args.max_instructions,
                    "emulation_timeout_secs": args.emulation_timeout_secs,
                    "max_trace_entries": args.max_trace_entries,
                }
            });
            run_one_shot_worker(
                python,
                QILING_WORKER_SCRIPT,
                payload,
                Duration::from_millis(u64::from(timeout_ms)),
            )
            .await
        }
        other => Err(DebugError::NotSupported {
            message: format!("Unknown Qiling operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{
        angr_entries, qiling_entries, speakeasy_entries, triton_entries, unicorn_entries,
        Dispatcher,
    };

    #[tokio::test]
    async fn emulation_rejects_missing_explicit_python_and_validates_bounds() {
        let mgr = EmulationManager::default();
        let err = mgr
            .call_unicorn(
                "create",
                None,
                json!({"arch": "x64", "python_executable": "C:/nope/missing-emu-python.exe"}),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        for bad_call in [
            call_angr(
                "disassemble_block",
                json!({"bytes": "4831c0c3", "arch": "x64", "address": "0x10000", "python_executable": "C:/nope/missing-emu-python.exe"}),
            )
            .await,
            call_triton(
                "taint_trace",
                json!({"bytes": "4831c0c3", "arch": "x64", "python_executable": "C:/nope/missing-emu-python.exe"}),
            )
            .await,
            call_qiling(
                "emulate_shellcode",
                json!({"bytes": "4831c0c3", "arch": "x64", "ostype": "linux", "python_executable": "C:/nope/missing-emu-python.exe"}),
            )
            .await,
        ] {
            assert!(matches!(bad_call.unwrap_err(), DebugError::NotSupported { .. }));
        }

        let xor_err = call_speakeasy("emulate_shellcode", json!({"arch": "x64"}))
            .await
            .unwrap_err();
        assert!(matches!(xor_err, DebugError::InvalidParameter { .. }));

        let both_err = call_speakeasy(
            "emulate_shellcode",
            json!({"arch": "x64", "bytes": "90c3", "path": "missing.bin"}),
        )
        .await
        .unwrap_err();
        assert!(matches!(both_err, DebugError::InvalidParameter { .. }));

        let empty_find = call_angr(
            "solve_path",
            json!({"bytes": "90c3", "arch": "x64", "find_addresses": []}),
        )
        .await
        .unwrap_err();
        assert!(matches!(empty_find, DebugError::InvalidParameter { .. }));

        let no_target = call_triton(
            "solve_constraints",
            json!({"bytes": "90c3", "arch": "x64", "symbolic_registers": ["rdi"]}),
        )
        .await
        .unwrap_err();
        assert!(matches!(no_target, DebugError::InvalidParameter { .. }));

        assert!(validate_aligned_range(0x1001, 0x1000).is_err());
        assert!(validate_aligned_range(0x1000, 0x1001).is_err());
        assert!(validate_aligned_range(0x1000, 0x1000).is_ok());
    }

    #[test]
    fn emulation_catalogue_dispatchers_match_mutability() {
        let u = unicorn_entries();
        assert_eq!(u.len(), 13);
        for item in &u {
            let expected = if matches!(item.operation, "read_memory" | "regions" | "get_registers")
            {
                (false, Dispatcher::Read)
            } else {
                (true, Dispatcher::Call)
            };
            assert_eq!(
                (item.mutates_state, item.dispatcher),
                expected,
                "unicorn.{}",
                item.operation
            );
        }
        for (group, count) in [
            (speakeasy_entries(), 2usize),
            (angr_entries(), 3usize),
            (triton_entries(), 2usize),
            (qiling_entries(), 2usize),
        ] {
            assert_eq!(group.len(), count);
            for item in &group {
                assert!(!item.mutates_state);
                assert!(!item.session_required);
                assert_eq!(item.dispatcher, Dispatcher::Read);
            }
        }
    }
}
