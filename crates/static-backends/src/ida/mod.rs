use crate::{BackendFuture, RuntimeConfig, Session};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::{self, Instant};

const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSTICS: usize = 32 * 1024;
static IDAUSR_SEQ: AtomicU64 = AtomicU64::new(1);

struct Request {
    id: u64,
    operation: String,
    arguments: Value,
    deadline: Instant,
    response: oneshot::Sender<Result<Value>>,
}

struct Client {
    requests: mpsc::Sender<Request>,
    abandoned: mpsc::Sender<()>,
    serial: Mutex<()>,
    next_id: AtomicU64,
    timeout_ms: u32,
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

struct IsolatedIdaUsr {
    path: PathBuf,
}

impl IsolatedIdaUsr {
    fn create() -> std::io::Result<Self> {
        let seq = IDAUSR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "umbra-idausr-{}-{}-{}",
            std::process::id(),
            seq,
            nonce
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for IsolatedIdaUsr {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn failure(message: impl Into<String>) -> DebugError {
    DebugError::Target {
        message: message.into(),
    }
}

fn host_binary_name() -> &'static str {
    if cfg!(windows) {
        "umbra-ida-host.exe"
    } else {
        "umbra-ida-host"
    }
}

fn ida_lib_name() -> &'static str {
    if cfg!(windows) {
        "idalib.dll"
    } else if cfg!(target_os = "macos") {
        "libidalib.dylib"
    } else {
        "libidalib.so"
    }
}

fn is_valid_ida_dir(dir: &std::path::Path) -> bool {
    dir.is_dir() && dir.join(ida_lib_name()).is_file()
}

pub(crate) fn find_ida_install_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("IDADIR") {
        let path = PathBuf::from(dir);
        if is_valid_ida_dir(&path) {
            return Some(path);
        }
    }
    let config_path = if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|dir| dir.join("Hex-Rays").join("IDA Pro").join("ida-config.json"))
    } else {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|dir| dir.join(".idapro").join("ida-config.json"))
    };
    if let Some(config_path) = config_path {
        if let Ok(text) = std::fs::read_to_string(&config_path) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                if let Some(raw) = parsed
                    .pointer("/Paths/ida-install-dir")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let candidate = PathBuf::from(raw);
                    if is_valid_ida_dir(&candidate) {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\IDA Professional 9.4",
            r"C:\Program Files\IDA Pro 9.4",
            r"C:\Program Files\IDA Professional 9.5",
        ]
    } else {
        &[]
    };
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if is_valid_ida_dir(&path) {
            return Some(path);
        }
    }
    None
}

fn resolve_host_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = std::env::var_os("UMBRA_IDA_HOST") {
        let path = PathBuf::from(path);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_IDA_HOST points to missing IDA host '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(host_binary_name());
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    if cfg!(windows) {
        let default_host = PathBuf::from(r"C:\Dev\umbra-ida-runtime\umbra-ida-host.exe");
        if default_host.is_file() {
            return Ok(default_host);
        }
    }
    Err(DebugError::NotSupported {
        message: "Set UMBRA_IDA_HOST to the owned umbra-ida-host executable".into(),
    })
}

async fn frame<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Result<Option<Vec<u8>>> {
    let mut result = Vec::new();
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return if result.is_empty() {
                Ok(None)
            } else {
                Err(failure("Truncated IDA host frame"))
            };
        }
        let take = bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |n| n + 1);
        if result.len() + take > MAX_FRAME {
            return Err(failure("IDA host frame exceeds 16 MiB"));
        }
        let complete = bytes[take - 1] == b'\n';
        result.extend_from_slice(&bytes[..take]);
        reader.consume(take);
        if complete {
            return Ok(Some(result));
        }
    }
}

fn drain_diagnostics(
    mut stream: tokio::process::ChildStderr,
) -> (mpsc::Receiver<Vec<u8>>, tokio::task::JoinHandle<()>) {
    let (sender, receiver) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut bytes = [0; 4096];
        loop {
            match stream.read(&mut bytes).await {
                Ok(0) | Err(_) => break,
                Ok(size) => {
                    let _ = sender.try_send(bytes[..size].to_vec());
                }
            }
        }
    });
    (receiver, task)
}

fn read_frames(
    mut output: BufReader<tokio::process::ChildStdout>,
) -> (
    mpsc::Receiver<Result<Option<Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    let (sender, receiver) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        loop {
            match frame(&mut output).await {
                Ok(Some(bytes)) => {
                    if sender.send(Ok(Some(bytes))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = sender.send(Ok(None)).await;
                    break;
                }
                Err(err) => {
                    let _ = sender.send(Err(err)).await;
                    break;
                }
            }
        }
    });
    (receiver, task)
}

pub(crate) async fn create(config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    let executable = resolve_host_executable(config.executable)?;
    let name = executable
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    if !name.eq_ignore_ascii_case(host_binary_name()) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "IDA executable must be the owned {} worker; GUI executables are forbidden",
                host_binary_name()
            ),
        });
    }
    let idausr = IsolatedIdaUsr::create()
        .map_err(|e| failure(format!("Cannot create isolated IDAUSR directory: {e}")))?;
    let mut command = Command::new(&executable);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("IDAUSR", &idausr.path)
        .kill_on_drop(true);
    if let Some(ida_dir) = find_ida_install_dir() {
        command.env("IDADIR", &ida_dir);
        let mut paths = vec![ida_dir];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            command.env("PATH", joined);
        }
    }
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DebugError::NotSupported {
                message: format!("Owned IDA host is unavailable: {e}"),
            }
        } else {
            failure(format!("Cannot start owned IDA host: {e}"))
        }
    })?;
    let input = child
        .stdin
        .take()
        .ok_or_else(|| failure("Missing IDA host stdin"))?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| failure("Missing IDA host stdout"))?,
    );
    let diagnostics = child
        .stderr
        .take()
        .ok_or_else(|| failure("Missing IDA host stderr"))?;
    let (diagnostic_receiver, diagnostic_reader) = drain_diagnostics(diagnostics);
    let timeout_ms = config.timeout_ms.clamp(100, 600_000);
    let hello = time::timeout(
        Duration::from_millis(u64::from(timeout_ms.min(30_000))),
        frame(&mut output),
    )
    .await
    .map_err(|_| DebugError::Timeout)??
    .ok_or_else(|| failure("IDA host exited before handshake"))?;
    let hello: Value = serde_json::from_slice(&hello)
        .map_err(|e| failure(format!("Invalid IDA handshake: {e}")))?;
    if hello["hello"] != "umbra-ida-headless"
        || hello["protocol"] != 1
        || hello["headless"] != true
        || hello["runtime_contract"] != 1
    {
        return Err(failure(
            "IDA host did not prove the owned headless runtime contract",
        ));
    }
    let (incoming, output_reader) = read_frames(output);
    let (requests, receiver) = mpsc::channel(32);
    let (abandoned, abandoned_receiver) = mpsc::channel(1);
    tokio::spawn(async move {
        supervise(
            child,
            input,
            incoming,
            output_reader,
            diagnostic_receiver,
            diagnostic_reader,
            receiver,
            abandoned_receiver,
            idausr,
        )
        .await;
    });
    Ok(Arc::new(Client {
        requests,
        abandoned,
        serial: Mutex::new(()),
        next_id: AtomicU64::new(1),
        timeout_ms,
    }))
}

impl Session for Client {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a> {
        Box::pin(async move {
            let duration = arguments
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(self.timeout_ms))
                .clamp(1, 600_000);
            let deadline = Instant::now() + Duration::from_millis(duration + 5_000);
            let _serial = if operation != "shutdown" {
                Some(
                    time::timeout_at(deadline, self.serial.lock())
                        .await
                        .map_err(|_| DebugError::Timeout)?,
                )
            } else {
                None
            };
            let (response, receiver) = oneshot::channel();
            let request = Request {
                id: self.next_id.fetch_add(1, Ordering::Relaxed),
                operation: operation.into(),
                arguments,
                deadline,
                response,
            };
            let mut guard = CompletionGuard {
                abandoned: self.abandoned.clone(),
                armed: true,
            };
            self.requests
                .send(request)
                .await
                .map_err(|_| failure("IDA host worker has exited"))?;
            let result = time::timeout_at(deadline, receiver).await;
            guard.armed = false;
            match result {
                Ok(Ok(value)) => value,
                Ok(Err(_)) => Err(failure("IDA host worker closed before answering")),
                Err(_) => {
                    let _ = self.abandoned.try_send(());
                    Err(DebugError::Timeout)
                }
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    mut child: Child,
    mut input: tokio::process::ChildStdin,
    mut incoming: mpsc::Receiver<Result<Option<Vec<u8>>>>,
    output_reader: tokio::task::JoinHandle<()>,
    mut diagnostic_receiver: mpsc::Receiver<Vec<u8>>,
    diagnostic_reader: tokio::task::JoinHandle<()>,
    mut requests: mpsc::Receiver<Request>,
    mut abandoned: mpsc::Receiver<()>,
    idausr: IsolatedIdaUsr,
) {
    let mut pending: HashMap<u64, oneshot::Sender<Result<Value>>> = HashMap::new();
    let mut retained_diagnostics = VecDeque::new();
    let mut shutdown_response: Option<(oneshot::Sender<Result<Value>>, Result<Value>)> = None;
    let reason = loop {
        tokio::select! {
            _ = abandoned.recv() => {
                break "IDA host operation cancelled or timed out; terminating worker".into();
            }
            request = requests.recv() => {
                let Some(request) = request else {
                    break "IDA host client closed".into();
                };
                if Instant::now() >= request.deadline {
                    let _ = request.response.send(Err(DebugError::Timeout));
                    continue;
                }
                let closing = matches!(request.operation.as_str(), "close_database" | "shutdown");
                let payload = json!({
                    "id": request.id,
                    "op": request.operation,
                    "arguments": request.arguments,
                });
                let mut encoded = match serde_json::to_vec(&payload) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let _ = request.response.send(Err(DebugError::InvalidParameter { message: error.to_string() }));
                        continue;
                    }
                };
                if encoded.len() + 1 > MAX_FRAME {
                    let _ = request.response.send(Err(DebugError::InvalidParameter { message: "Request exceeds IDA host frame limit".into() }));
                    continue;
                }
                encoded.push(b'\n');
                let written = time::timeout_at(request.deadline, input.write_all(&encoded)).await;
                if !matches!(written, Ok(Ok(()))) {
                    let _ = request.response.send(Err(failure("IDA host transport write failed")));
                    break "IDA host transport write failed".into();
                }
                pending.insert(request.id, request.response);
                if closing {
                    let reply = time::timeout(Duration::from_secs(15), incoming.recv()).await;
                    if let Some(sender) = pending.remove(&request.id) {
                        match reply {
                            Ok(Some(Ok(Some(bytes)))) => {
                                if let Ok(record) = serde_json::from_slice::<Value>(&bytes) {
                                    let mapped = map_host_record(&record);
                                    shutdown_response = Some((sender, mapped));
                                } else {
                                    let _ = sender.send(Err(failure("Invalid IDA host close response")));
                                }
                            }
                            Ok(Some(Ok(None))) | Ok(None) => {
                                let _ = sender.send(Err(failure("IDA host exited before close acknowledgement")));
                            }
                            Ok(Some(Err(error))) => {
                                let _ = sender.send(Err(error));
                            }
                            Err(_) => {
                                let _ = sender.send(Err(DebugError::Timeout));
                            }
                        }
                    }
                    break "IDA host closed".into();
                }
            }
            record = incoming.recv() => {
                let record = match record {
                    Some(Ok(Some(bytes))) => bytes,
                    Some(Ok(None)) | None => break "IDA host closed stdout".into(),
                    Some(Err(error)) => break error.to_string(),
                };
                let record: Value = match serde_json::from_slice(&record) {
                    Ok(value) => value,
                    Err(error) => break format!("Invalid IDA host JSON: {error}"),
                };
                let Some(id) = record.get("id").and_then(Value::as_u64) else {
                    break "IDA host record omitted id".into();
                };
                let Some(sender) = pending.remove(&id) else {
                    break format!("Uncorrelated IDA host response {id}");
                };
                let _ = sender.send(map_host_record(&record));
            }
            Some(bytes) = diagnostic_receiver.recv() => {
                retained_diagnostics.extend(bytes);
                while retained_diagnostics.len() > MAX_DIAGNOSTICS {
                    retained_diagnostics.pop_front();
                }
            }
        }
    };
    drop(input);
    let cleanup = time::timeout(Duration::from_secs(5), async {
        child.wait().await.and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "IDA host exited with {status}"
                )))
            }
        })
    })
    .await;
    if !matches!(cleanup, Ok(Ok(()))) {
        let _ = child.start_kill();
        let _ = time::timeout(Duration::from_secs(1), child.wait()).await;
    }
    if let Some((sender, result)) = shutdown_response {
        let result = if matches!(cleanup, Ok(Ok(()))) {
            result
        } else {
            Err(failure(format!(
                "IDA close acknowledged but worker cleanup failed: {cleanup:?}"
            )))
        };
        let _ = sender.send(result);
    }
    let diag = if retained_diagnostics.is_empty() {
        String::new()
    } else {
        let slice: Vec<u8> = retained_diagnostics.into_iter().collect();
        format!(
            "; stderr: {}",
            String::from_utf8_lossy(&slice)
                .trim()
                .chars()
                .take(512)
                .collect::<String>()
        )
    };
    for (_, sender) in pending {
        let _ = sender.send(Err(failure(format!(
            "{reason}; worker exited; cleanup: {cleanup:?}{diag}"
        ))));
    }
    output_reader.abort();
    diagnostic_reader.abort();
    drop(idausr);
}

fn map_host_record(record: &Value) -> Result<Value> {
    if let Some(error) = record.get("error") {
        let msg = error["message"]
            .as_str()
            .unwrap_or("IDA host operation failed")
            .to_string();
        return Err(match error["code"].as_str() {
            Some("timeout") => DebugError::Timeout,
            Some("invalid_parameter") => DebugError::InvalidParameter { message: msg },
            Some("not_supported") => DebugError::NotSupported { message: msg },
            _ => failure(msg),
        });
    }
    record
        .get("result")
        .cloned()
        .ok_or_else(|| failure("IDA host response omitted result and error"))
}
