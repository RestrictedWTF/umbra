use super::{invalid, target, unsupported};
use crate::RuntimeConfig;
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{timeout, Duration};

pub(super) const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_EVENTS: usize = 256;
const MAX_EVENT_BYTES: usize = 16 * 1024;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(8);

type Response = oneshot::Sender<Result<Value>>;

struct Pending {
    command: String,
    response: Response,
}

pub(super) struct State {
    pub phase: String,
    pub target: bool,
    pub initialized: bool,
    pub thread: Option<u64>,
    pub stop_generation: u64,
    pub execution_generation: u64,
    pub capabilities: Value,
    pub interrupt_generation: u64,
    pub last_stop: Value,
    alive: bool,
    sequence: u32,
    pending: BTreeMap<u32, Pending>,
    abandoned_requests: u64,
    events: VecDeque<Value>,
    dropped_events: u64,
    diagnostics: String,
    failure: Option<String>,
    closing: bool,
    cleanup: Option<Result<Value>>,
}

pub(super) struct Transport {
    state: Mutex<State>,
    write: mpsc::Sender<Value>,
    shutdown: mpsc::Sender<bool>,
    changes: watch::Sender<u64>,
}

pub(super) struct Ticket {
    sequence: u32,
    receive: oneshot::Receiver<Result<Value>>,
    owner: Weak<Transport>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut state = owner.lock();
            if state.pending.remove(&self.sequence).is_some() {
                state.abandoned_requests = state.abandoned_requests.saturating_add(1);
            }
        }
    }
}

impl Ticket {
    pub async fn finish(&mut self, duration: Duration) -> Result<Value> {
        timeout(duration, &mut self.receive)
            .await
            .map_err(|_| DebugError::Timeout)?
            .map_err(|_| target("LLDB response channel closed"))?
    }
}

impl Transport {
    pub async fn spawn(config: &RuntimeConfig) -> Result<Arc<Self>> {
        let executable = config
            .executable
            .clone()
            .or_else(|| std::env::var_os("UMBRA_LLDB_DAP").map(Into::into))
            .unwrap_or_else(|| "lldb-dap".into());
        let mut command = Command::new(executable);
        command
            .arg("--no-lldbinit")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                unsupported(format!("LLDB DAP runtime is unavailable: {error}"))
            } else {
                target(format!("LLDB DAP runtime could not start: {error}"))
            }
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| target("Missing LLDB stdin pipe"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| target("Missing LLDB stdout pipe"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| target("Missing LLDB stderr pipe"))?;
        let (write, mut writes) = mpsc::channel::<Value>(64);
        let (shutdown, shutdowns) = mpsc::channel(1);
        let (changes, _) = watch::channel(0);
        let wire = Arc::new(Self {
            state: Mutex::new(State {
                phase: "empty".into(),
                target: false,
                initialized: false,
                thread: None,
                stop_generation: 0,
                execution_generation: 0,
                capabilities: json!({}),
                interrupt_generation: 0,
                last_stop: Value::Null,
                alive: true,
                sequence: 0,
                pending: BTreeMap::new(),
                abandoned_requests: 0,
                events: VecDeque::new(),
                dropped_events: 0,
                diagnostics: String::new(),
                failure: None,
                closing: false,
                cleanup: None,
            }),
            write,
            shutdown,
            changes,
        });
        let writer_wire = wire.clone();
        let writer = tokio::spawn(async move {
            let mut stdin = stdin;
            while let Some(message) = writes.recv().await {
                let result = async {
                    let bytes = serde_json::to_vec(&message)?;
                    if bytes.len() > MAX_FRAME {
                        return Err(invalid("Outgoing LLDB frame exceeds size limit"));
                    }
                    stdin
                        .write_all(format!("Content-Length: {}\r\n\r\n", bytes.len()).as_bytes())
                        .await?;
                    stdin.write_all(&bytes).await?;
                    stdin.flush().await?;
                    Ok::<_, DebugError>(())
                }
                .await;
                if let Err(error) = result {
                    writer_wire.fail(format!("LLDB write failed: {error}"));
                    writer_wire.request_close();
                    break;
                }
            }
        });
        let reader_wire = wire.clone();
        let reader = tokio::spawn(async move {
            let mut stdout = stdout;
            loop {
                match read_frame(&mut stdout).await {
                    Ok(message) => {
                        if let Err(error) = reader_wire.receive(message) {
                            reader_wire.fail(error.to_string());
                            reader_wire.request_close();
                            break;
                        }
                    }
                    Err(error) => {
                        reader_wire.fail(format!("LLDB protocol ended: {error}"));
                        reader_wire.request_close();
                        break;
                    }
                }
            }
        });
        let diagnostic_wire = wire.clone();
        let diagnostics = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                match stderr.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(length) => {
                        let mut state = diagnostic_wire.lock();
                        state
                            .diagnostics
                            .push_str(&String::from_utf8_lossy(&buffer[..length]));
                        if state.diagnostics.len() > MAX_EVENT_BYTES {
                            let mut start = state.diagnostics.len() - MAX_EVENT_BYTES;
                            while !state.diagnostics.is_char_boundary(start) {
                                start += 1;
                            }
                            state.diagnostics.drain(..start);
                        }
                    }
                }
            }
        });
        let supervisor_wire = wire.clone();
        tokio::spawn(async move {
            supervise(supervisor_wire, child, shutdowns).await;
            reader.abort();
            writer.abort();
            diagnostics.abort();
        });
        Ok(wire)
    }

    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn changed(&self) {
        self.changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn set_capabilities(&self, capabilities: Value) {
        self.lock().capabilities = capabilities;
        self.changed();
    }

    pub fn capability(&self, name: &str) -> bool {
        self.lock().capabilities.get(name).and_then(Value::as_bool) == Some(true)
    }

    pub fn require(&self, name: &str) -> Result<()> {
        if self.capability(name) {
            Ok(())
        } else {
            Err(unsupported(format!(
                "LLDB adapter does not advertise {name}"
            )))
        }
    }

    pub fn begin(self: &Arc<Self>, command: &str, arguments: Value) -> Result<Ticket> {
        let mut state = self.lock();
        self.begin_locked(&mut state, command, arguments)
    }

    fn begin_locked(
        self: &Arc<Self>,
        state: &mut State,
        command: &str,
        arguments: Value,
    ) -> Result<Ticket> {
        let (response, receive) = oneshot::channel();
        if !state.alive {
            return Err(target(
                state
                    .failure
                    .clone()
                    .unwrap_or_else(|| "LLDB worker closed".into()),
            ));
        }
        if state.closing && command != "disconnect" {
            return Err(target("LLDB session is closing"));
        }
        if state.pending.len() >= 64 {
            return Err(target("Too many pending LLDB requests"));
        }
        let sequence = next_sequence(state)?;
        let message =
            json!({"seq": sequence, "type": "request", "command": command, "arguments": arguments});
        if serde_json::to_vec(&message)?.len() > MAX_FRAME {
            return Err(invalid("Outgoing LLDB request exceeds size limit"));
        }
        self.write
            .try_send(message)
            .map_err(|_| target("LLDB writer queue is unavailable"))?;
        state.pending.insert(
            sequence,
            Pending {
                command: command.into(),
                response,
            },
        );
        Ok(Ticket {
            sequence,
            receive,
            owner: Arc::downgrade(self),
        })
    }

    pub fn begin_run_until(
        self: &Arc<Self>,
        thread: u64,
        interrupt_generation: u64,
    ) -> Result<(Ticket, u64)> {
        let mut state = self.lock();
        if state.interrupt_generation != interrupt_generation {
            return Err(target("LLDB run_until was interrupted"));
        }
        if !state.target || state.phase != "stopped" {
            return Err(target("LLDB target must remain stopped before run_until"));
        }
        let ticket = self.begin_locked(
            &mut state,
            "continue",
            json!({"threadId": thread, "singleThread": false}),
        )?;
        state.phase = "running".into();
        state.execution_generation = state.execution_generation.wrapping_add(1);
        let generation = state.stop_generation;
        drop(state);
        self.changed();
        Ok((ticket, generation))
    }

    pub async fn request(
        self: &Arc<Self>,
        command: &str,
        arguments: Value,
        duration: Duration,
    ) -> Result<Value> {
        self.begin(command, arguments)?.finish(duration).await
    }

    fn receive(&self, message: Value) -> Result<()> {
        match message.get("type").and_then(Value::as_str) {
            Some("response") => {
                let sequence = message
                    .get("request_seq")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| target("Invalid DAP request_seq"))?;
                let pending = self.lock().pending.remove(&sequence);
                if let Some(pending) = pending {
                    if message.get("command").and_then(Value::as_str)
                        != Some(pending.command.as_str())
                    {
                        let _ = pending
                            .response
                            .send(Err(target("Mismatched DAP response command")));
                        return Err(target("Mismatched DAP response command"));
                    }
                    let result = match message.get("success").and_then(Value::as_bool) {
                        Some(true) => Ok(message.get("body").cloned().unwrap_or_else(|| json!({}))),
                        Some(false) => Err(target(format!(
                            "LLDB {}: {}",
                            pending.command,
                            message
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("request failed")
                        ))),
                        None => Err(target("DAP response has no success flag")),
                    };
                    let _ = pending.response.send(result);
                }
            }
            Some("event") => {
                let event = message
                    .get("event")
                    .and_then(Value::as_str)
                    .ok_or_else(|| target("DAP event has no name"))?;
                let mut state = self.lock();
                match event {
                    "initialized" => state.initialized = true,
                    "stopped" => {
                        state.phase = "stopped".into();
                        state.stop_generation = state.stop_generation.wrapping_add(1);
                        state.last_stop = json!({
                            "reason": message.pointer("/body/reason").and_then(Value::as_str)
                                .map(|value| value.chars().take(128).collect::<String>()),
                            "threadId": message.pointer("/body/threadId").and_then(Value::as_u64),
                            "hitBreakpointIds": message.pointer("/body/hitBreakpointIds")
                                .and_then(Value::as_array)
                                .map(|ids| ids.iter().take(1025).filter_map(Value::as_u64).collect::<Vec<_>>())
                        });
                        if let Some(thread) =
                            message.pointer("/body/threadId").and_then(Value::as_u64)
                        {
                            state.thread = Some(thread);
                        }
                    }
                    "continued" => state.phase = "running".into(),
                    "exited" => state.phase = "exited".into(),
                    "terminated" => {
                        state.phase = "terminated".into();
                        state.target = false;
                    }
                    "thread" => {
                        if message.pointer("/body/reason").and_then(Value::as_str) == Some("exited")
                            && message.pointer("/body/threadId").and_then(Value::as_u64)
                                == state.thread
                        {
                            state.thread = None;
                        }
                    }
                    "capabilities" => {
                        if let Some(capabilities) = message
                            .pointer("/body/capabilities")
                            .and_then(Value::as_object)
                        {
                            if let Some(current) = state.capabilities.as_object_mut() {
                                current.extend(capabilities.clone());
                            }
                        }
                    }
                    _ => {}
                }
                let event = if serde_json::to_vec(&message)?.len() > MAX_EVENT_BYTES {
                    json!({"type": "event", "event": event, "truncated": true,
                        "category": message.pointer("/body/category"),
                        "output": message.pointer("/body/output").and_then(Value::as_str)
                            .map(|output| output.chars().take(2048).collect::<String>())})
                } else {
                    message
                };
                if state.events.len() == MAX_EVENTS {
                    state.events.pop_front();
                    state.dropped_events = state.dropped_events.saturating_add(1);
                }
                state.events.push_back(event);
                drop(state);
                self.changed();
            }
            Some("request") => {
                let mut state = self.lock();
                let sequence = next_sequence(&mut state)?;
                self.write.try_send(json!({"seq": sequence, "type": "response",
                    "request_seq": message.get("seq"), "command": message.get("command"),
                    "success": false, "message": "Umbra rejects terminal and reverse debugger requests"}))
                    .map_err(|_| target("Cannot reject LLDB reverse request"))?;
            }
            _ => return Err(target("Invalid DAP message type")),
        }
        Ok(())
    }

    fn fail(&self, reason: String) {
        let mut state = self.lock();
        if state.failure.is_none() {
            state.failure = Some(reason.clone());
        }
        state.alive = false;
        if !state.closing {
            state.phase = "failed".into();
        }
        for (_, pending) in std::mem::take(&mut state.pending) {
            let _ = pending.response.send(Err(target(reason.clone())));
        }
        drop(state);
        self.changed();
    }

    pub fn status(&self) -> Value {
        let state = self.lock();
        json!({"backend": "lldb", "state": state.phase, "worker_alive": state.alive,
            "target_present": state.target, "selected_thread": state.thread,
            "capabilities": state.capabilities, "pending_requests": state.pending.len(),
            "abandoned_requests": state.abandoned_requests,
            "failure": state.failure, "closing": state.closing,
            "cleanup_complete": state.cleanup.is_some(), "diagnostics": state.diagnostics})
    }

    pub fn poll_events(&self) -> Value {
        let mut state = self.lock();
        let mut events = Vec::new();
        let mut size = 0;
        while let Some(event) = state.events.front() {
            let length = serde_json::to_vec(event)
                .map(|bytes| bytes.len())
                .unwrap_or(MAX_EVENT_BYTES);
            if size + length > MAX_FRAME / 2 {
                break;
            }
            size += length;
            if let Some(event) = state.events.pop_front() {
                events.push(event);
            }
        }
        let dropped = std::mem::take(&mut state.dropped_events);
        json!({"events": events, "dropped_events": dropped, "remaining_events": state.events.len()})
    }

    pub fn is_closed(&self) -> bool {
        let state = self.lock();
        !state.alive && state.cleanup.is_some()
    }

    pub fn execution_started(&self) -> u64 {
        let mut state = self.lock();
        state.phase = "running".into();
        state.execution_generation = state.execution_generation.wrapping_add(1);
        let generation = state.stop_generation;
        drop(state);
        self.changed();
        generation
    }

    pub async fn wait_initialized(&self, duration: Duration) -> Result<()> {
        let mut changes = self.changes.subscribe();
        timeout(duration, async {
            loop {
                {
                    let state = self.lock();
                    if state.initialized {
                        return Ok(());
                    }
                    if !state.alive {
                        return Err(target("LLDB closed before initialized event"));
                    }
                }
                changes
                    .changed()
                    .await
                    .map_err(|_| target("LLDB state channel closed"))?;
            }
        })
        .await
        .map_err(|_| DebugError::Timeout)?
    }

    pub async fn wait_stopped(&self, after: Option<u64>, duration: Duration) -> Result<Value> {
        let mut changes = self.changes.subscribe();
        timeout(duration, async {
            loop {
                {
                    let state = self.lock();
                    let fresh = after
                        .map(|generation| state.stop_generation != generation)
                        .unwrap_or(true);
                    if (state.phase == "stopped" && fresh)
                        || matches!(state.phase.as_str(), "exited" | "terminated")
                    {
                        drop(state);
                        return Ok(self.status());
                    }
                    if !state.alive || state.closing {
                        return Err(target("LLDB worker unavailable while waiting"));
                    }
                }
                changes
                    .changed()
                    .await
                    .map_err(|_| target("LLDB state channel closed"))?;
            }
        })
        .await
        .map_err(|_| DebugError::Timeout)?
    }

    pub async fn interrupt(self: &Arc<Self>, cancel: bool, duration: Duration) -> Result<Value> {
        let (thread, pending, phase, present) = {
            let state = self.lock();
            (
                state.thread.unwrap_or(0),
                state.pending.keys().copied().collect::<Vec<_>>(),
                state.phase.clone(),
                state.target,
            )
        };
        if cancel && self.capability("supportsCancelRequest") {
            for request in pending {
                let _ = self
                    .request(
                        "cancel",
                        json!({"requestId": request}),
                        duration.min(Duration::from_secs(1)),
                    )
                    .await;
            }
        }
        if !present {
            return Err(DebugError::NotAttached);
        }
        if phase == "stopped" {
            return Ok(self.status());
        }
        self.request("pause", json!({"threadId": thread}), duration)
            .await?;
        self.wait_stopped(None, duration).await
    }

    pub async fn recover(self: &Arc<Self>) -> Result<Value> {
        let (present, phase, abandoned) = {
            let state = self.lock();
            (
                state.target,
                state.phase.clone(),
                state.abandoned_requests != 0,
            )
        };
        if abandoned || !present || matches!(phase.as_str(), "starting" | "failed") {
            return self.close(false).await;
        }
        match timeout(
            CLEANUP_TIMEOUT,
            self.interrupt(true, Duration::from_secs(1)),
        )
        .await
        {
            Ok(Ok(status)) => Ok(status),
            _ => self.close(false).await,
        }
    }

    pub fn request_close(&self) {
        let _ = self.shutdown.try_send(false);
    }

    pub async fn close(&self, terminate: bool) -> Result<Value> {
        let mut changes = self.changes.subscribe();
        {
            let state = self.lock();
            if let Some(result) = &state.cleanup {
                return result.clone();
            }
            if state.closing && terminate {
                return Err(target(
                    "Target-preserving LLDB close is already in progress",
                ));
            }
        }
        match self.shutdown.try_send(terminate) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) if !terminate => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(target("LLDB cleanup is already queued"))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                if let Some(result) = self.lock().cleanup.clone() {
                    return result;
                }
                return Err(target("LLDB cleanup supervisor is unavailable"));
            }
        }
        timeout(Duration::from_secs(20), async {
            loop {
                if let Some(result) = self.lock().cleanup.clone() {
                    return result;
                }
                changes
                    .changed()
                    .await
                    .map_err(|_| target("LLDB cleanup supervisor stopped"))?;
            }
        })
        .await
        .map_err(|_| target("LLDB cleanup deadline exceeded; target state is unknown"))?
    }
}

fn next_sequence(state: &mut State) -> Result<u32> {
    if state.sequence >= i32::MAX as u32 {
        return Err(target("DAP sequence number exhausted"));
    }
    state.sequence += 1;
    Ok(state.sequence)
}

async fn supervise(wire: Arc<Transport>, mut child: Child, mut shutdown: mpsc::Receiver<bool>) {
    let requested = tokio::select! {
        result = child.wait() => {
            let reason = match result {
                Ok(status) => format!("LLDB worker exited with {status}"),
                Err(error) => format!("LLDB worker wait failed: {error}"),
            };
            wire.fail(reason.clone());
            wire.lock().cleanup = Some(Err(target(format!("{reason}; target preservation was not confirmed"))));
            wire.changed();
            return;
        }
        requested = shutdown.recv() => requested.unwrap_or(false),
    };
    wire.lock().closing = true;
    wire.changed();
    let disconnect = wire
        .request(
            "disconnect",
            json!({"terminateDebuggee": requested,
        "suspendDebuggee": false, "restart": false}),
            CLEANUP_TIMEOUT,
        )
        .await;
    let mut forced = false;
    let mut reap_error = None;
    match timeout(CLEANUP_TIMEOUT, child.wait()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => reap_error = Some(error.to_string()),
        Err(_) => {
            forced = true;
            if let Err(error) = child.start_kill() {
                reap_error = Some(error.to_string());
            }
            match timeout(CLEANUP_TIMEOUT, child.wait()).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => reap_error = Some(error.to_string()),
                Err(_) => reap_error = Some("LLDB worker did not exit after kill".into()),
            }
        }
    }
    let cleanup = match (disconnect, reap_error) {
        (Ok(_), None) => Ok(json!({"closed": true, "target_preserved": !requested,
            "target_termination_requested": requested, "worker_forced_kill": forced})),
        (result, reap) => Err(target(format!(
            "LLDB cleanup: disconnect={}; worker={}; target state is unknown",
            result
                .err()
                .map(|error| error.to_string())
                .unwrap_or_else(|| "acknowledged".into()),
            reap.unwrap_or_else(|| "exited".into())
        ))),
    };
    {
        let mut state = wire.lock();
        state.alive = false;
        state.phase = if cleanup.is_ok() { "closed" } else { "failed" }.into();
        if cleanup.is_ok() {
            state.target = false;
        }
        state.cleanup = Some(cleanup);
        for (_, pending) in std::mem::take(&mut state.pending) {
            let _ = pending.response.send(Err(target("LLDB session closed")));
        }
    }
    wire.changed();
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Value> {
    let mut header = Vec::new();
    loop {
        if header.len() >= 8192 {
            return Err(target("DAP header exceeds 8192 bytes"));
        }
        header.push(reader.read_u8().await?);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header = std::str::from_utf8(&header).map_err(|_| target("DAP header is not UTF-8"))?;
    let mut length = None;
    for line in header.trim_end_matches("\r\n").split("\r\n") {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| target("Malformed DAP header"))?;
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() {
                return Err(target("Duplicate DAP Content-Length"));
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| target("Invalid DAP Content-Length"))?,
            );
        }
    }
    let length = length
        .filter(|length| (1..=MAX_FRAME).contains(length))
        .ok_or_else(|| target("Missing or excessive DAP Content-Length"))?;
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).await?;
    let message: Value = serde_json::from_slice(&payload)
        .map_err(|error| target(format!("Invalid DAP JSON: {error}")))?;
    if !message.is_object() {
        return Err(target("DAP payload must be an object"));
    }
    Ok(message)
}
