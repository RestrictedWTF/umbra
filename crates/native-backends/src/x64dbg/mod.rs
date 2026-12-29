use crate::{BackendFuture, RuntimeConfig, Session};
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
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::{self, Instant};

pub(crate) const OPERATIONS: &[&str] = &[
    "launch",
    "attach",
    "detach",
    "status",
    "resume",
    "break",
    "cancel",
    "wait",
    "step",
    "run_until",
    "read_memory",
    "write_memory",
    "get_registers",
    "register_write",
    "stack_trace",
    "list_threads",
    "thread_select",
    "list_modules",
    "breakpoint_create",
    "breakpoint_update",
    "remove_breakpoint",
    "list_breakpoints",
    "lookup_symbol",
    "symbol_at",
    "resolve_type",
    "evaluate",
    "disassemble",
    "poll_events",
    "terminate",
    "restart",
    "memory_query",
    "memory_search",
    "memory_export",
    "dump_write",
];

const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_EVENTS: usize = 128;
const MAX_EVENT_BYTES: usize = 512 * 1024;
const MAX_DIAGNOSTICS: usize = 32 * 1024;

struct Request {
    id: u64,
    operation: String,
    arguments: Value,
    deadline: Instant,
    response: oneshot::Sender<Result<Value>>,
}

struct PendingRequest {
    deadline: Instant,
    response: oneshot::Sender<Result<Value>>,
    closing: bool,
    must_ack: bool,
}

struct Client {
    requests: mpsc::Sender<Request>,
    abandoned: mpsc::Sender<()>,
    closed: Arc<AtomicBool>,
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

fn failure(message: impl Into<String>) -> DebugError {
    DebugError::Target {
        message: message.into(),
    }
}

async fn frame<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Result<Option<Vec<u8>>> {
    let mut result = Vec::new();
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return if result.is_empty() {
                Ok(None)
            } else {
                Err(failure("Truncated x64dbg frame"))
            };
        }
        let take = bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |n| n + 1);
        if result.len() + take > MAX_FRAME {
            return Err(failure("x64dbg frame exceeds 8 MiB"));
        }
        let complete = bytes[take - 1] == b'\n';
        result.extend_from_slice(&bytes[..take]);
        reader.consume(take);
        if complete {
            return Ok(Some(result));
        }
    }
}

struct DiagnosticReader {
    receiver: mpsc::Receiver<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
}

fn drain_diagnostics(mut stream: tokio::process::ChildStderr) -> DiagnosticReader {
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
    DiagnosticReader { receiver, task }
}

pub(crate) async fn create(config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    if !cfg!(windows) {
        return Err(DebugError::NotSupported {
            message: "x64dbg requires Windows".into(),
        });
    }
    let executable = config
        .executable
        .or_else(|| std::env::var_os("UMBRA_X64DBG_HOST").map(PathBuf::from))
        .ok_or_else(|| DebugError::NotSupported {
            message: "Set UMBRA_X64DBG_HOST to the owned umbra-x64dbg-host.exe".into(),
        })?;
    let name = executable
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    if !name.eq_ignore_ascii_case("umbra-x64dbg-host.exe") {
        return Err(DebugError::InvalidParameter { message: "x64dbg executable must be the owned umbra-x64dbg-host.exe; GUI executables are forbidden".into() });
    }
    let mut command = Command::new(&executable);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DebugError::NotSupported {
                message: format!("Owned x64dbg host is unavailable: {e}"),
            }
        } else {
            failure(format!("Cannot start owned x64dbg host: {e}"))
        }
    })?;
    let input = child
        .stdin
        .take()
        .ok_or_else(|| failure("Missing host stdin"))?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| failure("Missing host stdout"))?,
    );
    let diagnostics = child
        .stderr
        .take()
        .ok_or_else(|| failure("Missing host stderr"))?;
    let diagnostic_reader = drain_diagnostics(diagnostics);
    let hello = time::timeout(
        Duration::from_millis(u64::from(config.timeout_ms.clamp(100, 60_000))),
        frame(&mut output),
    )
    .await
    .map_err(|_| DebugError::Timeout)??
    .ok_or_else(|| failure("x64dbg host exited before handshake"))?;
    let hello: Value = serde_json::from_slice(&hello)
        .map_err(|e| failure(format!("Invalid x64dbg handshake: {e}")))?;
    if hello["hello"] != "umbra-x64dbg-headless"
        || hello["protocol"] != 1
        || hello["headless"] != true
        || hello["runtime_contract"] != 1
        || hello["revision"] != "d85dcf730d2008371777bd85c4005125f5b9545b"
    {
        return Err(failure(
            "x64dbg host did not prove the owned headless runtime contract",
        ));
    }
    let (requests, receiver) = mpsc::channel(32);
    let (abandoned, abandoned_receiver) = mpsc::channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let worker_closed = closed.clone();
    tokio::spawn(async move {
        supervise(
            child,
            input,
            output,
            diagnostic_reader,
            receiver,
            abandoned_receiver,
            worker_closed,
        )
        .await;
    });
    Ok(Arc::new(Client {
        requests,
        abandoned,
        closed,
        serial: Mutex::new(()),
        next_id: AtomicU64::new(1),
        timeout_ms: config.timeout_ms.clamp(100, 60_000),
    }))
}

impl Session for Client {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a> {
        Box::pin(async move {
            if !OPERATIONS.contains(&operation) && operation != "shutdown" {
                return Err(DebugError::NotSupported {
                    message: format!("Unsupported x64dbg operation '{operation}'"),
                });
            }
            let duration = arguments
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(self.timeout_ms))
                .clamp(1, 60_000);
            let deadline = Instant::now() + Duration::from_millis(duration + 5000);
            let serialized = !matches!(
                operation,
                "break" | "cancel" | "detach" | "shutdown" | "status" | "poll_events"
            );
            let _serial = if serialized {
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
            time::timeout_at(deadline, self.requests.send(request))
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| failure("x64dbg worker is closed"))?;
            let mut completion = CompletionGuard {
                abandoned: self.abandoned.clone(),
                armed: serialized || matches!(operation, "detach" | "shutdown"),
            };
            let result = time::timeout_at(deadline, receiver)
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| failure("x64dbg worker stopped before responding"))?;
            completion.armed = false;
            result
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.requests.is_closed()
    }
}

async fn supervise(
    mut child: Child,
    mut input: tokio::process::ChildStdin,
    mut output: BufReader<tokio::process::ChildStdout>,
    mut diagnostic_reader: DiagnosticReader,
    mut requests: mpsc::Receiver<Request>,
    mut abandoned: mpsc::Receiver<()>,
    closed: Arc<AtomicBool>,
) {
    let (records, mut incoming) = mpsc::channel(32);
    let reader = tokio::spawn(async move {
        loop {
            let record = frame(&mut output).await;
            let done = !matches!(&record, Ok(Some(_)));
            if records.send(record).await.is_err() || done {
                break;
            }
        }
    });
    let mut pending: HashMap<u64, PendingRequest> = HashMap::new();
    let mut shutdown_response = None;
    let mut events = VecDeque::new();
    let mut event_sizes = VecDeque::new();
    let mut event_bytes = 0;
    let mut lost_events = 0u64;
    let mut retained_diagnostics = VecDeque::new();
    let mut cached_status =
        json!({"state":"detached","attached":false,"running":false,"source":"host_protocol_cache"});
    let mut timer = time::interval(Duration::from_millis(25));
    let reason = loop {
        tokio::select! {
            biased;
            Some(()) = abandoned.recv() => { break "x64dbg call result was abandoned; target cleanup required".into(); }
            _ = timer.tick() => {
                if pending.values().any(|request| {
                    Instant::now() >= request.deadline || (request.must_ack && request.response.is_closed())
                }) {
                    break "x64dbg request expired or its caller was released; worker cleanup required".into();
                }
            }
            request = requests.recv() => {
                let Some(request) = request else { break "Session released".to_string(); };
                if request.response.is_closed() { continue; }
                if request.operation == "status" {
                    let _ = request.response.send(Ok(cached_status.clone()));
                    continue;
                }
                if request.operation == "poll_events" {
                    let diagnostics = String::from_utf8_lossy(&retained_diagnostics.drain(..).collect::<Vec<_>>()).into_owned();
                    let _ = request.response.send(Ok(json!({"events": events.drain(..).collect::<Vec<Value>>(), "lost_events": lost_events, "diagnostics": diagnostics})));
                    lost_events = 0;
                    event_sizes.clear();
                    event_bytes = 0;
                    continue;
                }
                if pending.len() >= 32 {
                    let _ = request.response.send(Err(failure("x64dbg has 32 pending requests")));
                    continue;
                }
                let closing = request.operation == "detach" || request.operation == "shutdown";
                let must_ack = !matches!(request.operation.as_str(), "break" | "cancel");
                if matches!(request.operation.as_str(), "launch" | "attach" | "restart") { cached_status = json!({"state":"initializing","source":"host_protocol_cache"}); }
                else if matches!(request.operation.as_str(), "resume" | "step" | "run_until" | "terminate") { cached_status = json!({"state":"transitioning","source":"host_protocol_cache"}); }
                else if closing { cached_status = json!({"state":"detaching","source":"host_protocol_cache"}); }
                let wire_operation = if closing { "shutdown" } else { request.operation.as_str() };
                let encoded = serde_json::to_vec(&json!({"id": request.id, "op": wire_operation, "arguments": request.arguments}));
                let mut encoded = match encoded { Ok(v) => v, Err(e) => { let _ = request.response.send(Err(failure(e.to_string()))); continue; } };
                if encoded.len() + 1 > MAX_FRAME { let _ = request.response.send(Err(failure("x64dbg request exceeds 8 MiB"))); continue; }
                encoded.push(b'\n');
                let written = time::timeout_at(request.deadline, input.write_all(&encoded)).await;
                if !matches!(written, Ok(Ok(()))) { let _ = request.response.send(Err(failure("x64dbg transport write failed"))); break "Transport write failed".into(); }
                pending.insert(request.id, PendingRequest {
                    deadline: request.deadline,
                    response: request.response,
                    closing,
                    must_ack,
                });
            }
            record = incoming.recv() => {
                let record = match record { Some(Ok(Some(record))) => record, Some(Err(e)) => break e.to_string(), _ => break "x64dbg host closed stdout".into() };
                let record_size = record.len();
                let record: Value = match serde_json::from_slice(&record) { Ok(value) => value, Err(e) => break format!("Invalid host JSON: {e}") };
                if record.get("event").is_some() {
                    if record["event"] == "state" {
                        cached_status = match record["state"].as_str() {
                            Some("running") => json!({"state":"running","attached":true,"running":true,"source":"host_protocol_cache"}),
                            Some("stopped") if record["stop_confirmed"] == true => json!({"state":"stopped","attached":true,"running":false,"stop_confirmed":true,"source":"host_protocol_cache"}),
                            Some("detached") => json!({"state":"detached","attached":false,"running":false,"source":"host_protocol_cache"}),
                            Some(state) => json!({"state": if state == "stopped" { "stopping" } else { state },"source":"host_protocol_cache"}),
                            None => cached_status,
                        };
                    }
                    if record_size > MAX_EVENT_BYTES { lost_events += 1; }
                    else {
                        while events.len() == MAX_EVENTS || event_bytes + record_size > MAX_EVENT_BYTES {
                            events.pop_front();
                            event_bytes -= event_sizes.pop_front().unwrap_or(0);
                            lost_events += 1;
                        }
                        event_bytes += record_size;
                        event_sizes.push_back(record_size);
                        events.push_back(record);
                    }
                } else if let Some(id) = record.get("id").and_then(Value::as_u64) {
                    let observed = record.get("status").or_else(|| record.get("result").filter(|value| value.get("state").is_some()));
                    if let Some(observed) = observed.filter(|value| value.is_object()) { cached_status = observed.clone(); cached_status["source"] = json!("host_protocol_cache"); }
                    if let Some(request) = pending.remove(&id) {
                        let result = if let Some(error) = record.get("error") {
                            match error["code"].as_str() {
                                Some("timeout") => Err(DebugError::Timeout),
                                Some("invalid_parameter") => Err(DebugError::InvalidParameter { message: error["message"].as_str().unwrap_or("Invalid parameter").into() }),
                                Some("not_supported") => Err(DebugError::NotSupported { message: error["message"].as_str().unwrap_or("Not supported").into() }),
                                _ => Err(failure(error["message"].as_str().unwrap_or("x64dbg operation failed"))),
                            }
                        } else if let Some(result) = record.get("result") { Ok(result.clone()) } else { Err(failure("Host response omitted result and error")) };
                        if request.closing && result.is_ok() {
                            shutdown_response = Some((request.response, result));
                            break "x64dbg detached and requested shutdown".into();
                        }
                        if request.response.send(result).is_err() && request.must_ack { break "x64dbg result delivery failed; target cleanup required".into(); }
                    } else { break format!("Uncorrelated x64dbg response {id}"); }
                } else { break "Host record omitted id and event".into(); }
            }
            Some(bytes) = diagnostic_reader.receiver.recv() => {
                retained_diagnostics.extend(bytes);
                while retained_diagnostics.len() > MAX_DIAGNOSTICS { retained_diagnostics.pop_front(); }
            }
        }
    };
    drop(input);
    let cleanup = time::timeout(Duration::from_secs(4), async {
        child.wait().await.and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "x64dbg host exited with {status}"
                )))
            }
        })
    })
    .await;
    if !matches!(cleanup, Ok(Ok(()))) {
        let _ = child.start_kill();
        let _ = time::timeout(Duration::from_secs(1), child.wait()).await;
    }
    closed.store(true, Ordering::Release);
    drop(requests);
    if let Some((response, result)) = shutdown_response {
        let result = if matches!(cleanup, Ok(Ok(()))) {
            result
        } else {
            Err(failure(format!(
                "x64dbg detach was acknowledged but worker cleanup failed: {cleanup:?}"
            )))
        };
        let _ = response.send(result);
    }
    for request in pending.into_values() {
        let _ = request.response.send(Err(failure(format!(
            "{reason}; worker exited; cleanup: {cleanup:?}"
        ))));
    }
    reader.abort();
    diagnostic_reader.task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_x64dbg_client_reports_closed_and_fails_detach() {
        let (requests, receiver) = mpsc::channel(1);
        let (abandoned, _abandoned_rx) = mpsc::channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let client = Client {
            requests,
            abandoned,
            closed: closed.clone(),
            serial: Mutex::new(()),
            next_id: AtomicU64::new(1),
            timeout_ms: 5000,
        };
        assert!(!client.is_closed());
        closed.store(true, Ordering::Release);
        drop(receiver);
        assert!(client.is_closed());
        let err = client.call("detach", json!({})).await.unwrap_err();
        assert!(err.to_string().contains("x64dbg worker is closed"));
    }
}
