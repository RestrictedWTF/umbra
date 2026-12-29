use super::mi_parser::{self, Record, MAX_RECORD_BYTES};
use crate::RuntimeConfig;
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{timeout, timeout_at, Instant};

const QUEUE_ITEMS: usize = 128;
const QUEUE_BYTES: usize = 512 * 1024;
const TEXT_BYTES: usize = 16 * 1024;

pub(super) fn target_error(message: impl Into<String>) -> DebugError {
    DebugError::Target {
        message: message.into(),
    }
}

#[derive(Clone)]
pub(super) struct Snapshot {
    pub alive: bool,
    pub closing: bool,
    pub state: String,
    pub target: bool,
    pub core: bool,
    pub stop_sequence: u64,
    pub run_sequence: u64,
    pub cancel_sequence: u64,
    pub interrupt_sequence: u64,
    pub last_stop: Value,
    pub failure: Option<String>,
    pub cleanup_error: Option<String>,
    events: VecDeque<Value>,
    output: VecDeque<Value>,
    event_bytes: usize,
    output_bytes: usize,
    dropped_events: u64,
    dropped_output: u64,
}

impl Snapshot {
    fn new() -> Self {
        Self {
            alive: true,
            closing: false,
            state: "empty".into(),
            target: false,
            core: false,
            stop_sequence: 0,
            run_sequence: 0,
            cancel_sequence: 0,
            interrupt_sequence: 0,
            last_stop: Value::Null,
            failure: None,
            cleanup_error: None,
            events: VecDeque::new(),
            output: VecDeque::new(),
            event_bytes: 0,
            output_bytes: 0,
            dropped_events: 0,
            dropped_output: 0,
        }
    }

    fn note_interrupt(&mut self, cancel: bool) {
        self.interrupt_sequence = self.interrupt_sequence.wrapping_add(1);
        if cancel {
            self.cancel_sequence = self.cancel_sequence.wrapping_add(1);
        }
    }

    fn begin_branch(&mut self, expected: u64) -> Result<()> {
        if self.interrupt_sequence != expected
            || self.state != "stopped"
            || !self.target
            || self.core
            || self.closing
            || !self.alive
        {
            return Err(target_error("GDB branch step interrupted before execution"));
        }
        self.state = "running".into();
        Ok(())
    }

    fn confirmed_stop_after(&self, sequence: u64) -> bool {
        self.alive
            && !self.closing
            && self.stop_sequence != sequence
            && matches!(self.state.as_str(), "stopped" | "exited")
    }

    fn event(&mut self, event: Value) {
        retain(
            &mut self.events,
            &mut self.event_bytes,
            &mut self.dropped_events,
            event,
        );
    }

    fn output(&mut self, stream: &str, text: String) {
        let mut text = text;
        let truncated = text.len() > TEXT_BYTES;
        if truncated {
            let mut end = TEXT_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            self.dropped_output += 1;
        }
        retain(
            &mut self.output,
            &mut self.output_bytes,
            &mut self.dropped_output,
            json!({"stream": stream, "text": text, "truncated": truncated}),
        );
    }
}

fn retain(queue: &mut VecDeque<Value>, bytes: &mut usize, dropped: &mut u64, value: Value) {
    let size = value.to_string().len();
    if size > QUEUE_BYTES {
        *dropped += 1;
        return;
    }
    while queue.len() >= QUEUE_ITEMS || *bytes + size > QUEUE_BYTES {
        if let Some(old) = queue.pop_front() {
            *bytes -= old.to_string().len();
            *dropped += 1;
        } else {
            break;
        }
    }
    *bytes += size;
    queue.push_back(value);
}

enum Control {
    Shutdown,
    Abandon(u64),
}

struct Request {
    command: String,
    deadline: Instant,
    reply: oneshot::Sender<Result<Value>>,
    owner: Option<u64>,
    expected_owner: Option<u64>,
    expected_interrupt: Option<u64>,
}

struct Pending {
    deadline: Instant,
    reply: oneshot::Sender<Result<Value>>,
    expected_owner: Option<u64>,
    execution_at_submit: u64,
}

enum Input {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Eof,
    Failure(String),
}

pub(super) struct Worker {
    requests: mpsc::Sender<Request>,
    control: mpsc::UnboundedSender<Control>,
    state: Arc<Mutex<Snapshot>>,
    changed: watch::Sender<u64>,
    pub timeout: Duration,
    pub executable: PathBuf,
    next_operation: AtomicU64,
    active_operation: AtomicU64,
    execution_owner: Arc<AtomicU64>,
}

pub(super) struct CancellationGuard {
    control: mpsc::UnboundedSender<Control>,
    complete: bool,
    operation: u64,
}

pub(super) struct WaitGuard {
    worker: Weak<Worker>,
    owner: u64,
    complete: bool,
}

impl WaitGuard {
    pub fn complete(&mut self) {
        self.complete = true;
    }
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        let worker = self.worker.clone();
        let owner = self.owner;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(worker) = worker.upgrade() {
                    let _ = worker.recover_wait(owner).await;
                }
            });
        }
    }
}

impl CancellationGuard {
    pub fn complete(&mut self) {
        self.complete = true;
    }
}

impl Drop for CancellationGuard {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.control.send(Control::Abandon(self.operation));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.control.send(Control::Shutdown);
    }
}

impl Worker {
    pub async fn spawn(config: RuntimeConfig) -> Result<Arc<Self>> {
        if config.timeout_ms == 0 || config.timeout_ms > 120_000 {
            return Err(DebugError::InvalidParameter {
                message: "GDB timeout must be 1..120000 ms".into(),
            });
        }
        let executable = executable(config.executable);
        let mut command = Command::new(&executable);
        command
            .args([
                "--nx",
                "--nh",
                "--quiet",
                "--interpreter=mi2",
                "--iex",
                "set auto-load off",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        let mut child = command.spawn().map_err(|error| {
            let message = format!("Cannot start {}: {error}", executable.display());
            if error.kind() == std::io::ErrorKind::NotFound {
                DebugError::NotSupported { message }
            } else {
                target_error(message)
            }
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| target_error("Missing GDB stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| target_error("Missing GDB stdout"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| target_error("Missing GDB stderr"))?;
        let (requests, request_rx) = mpsc::channel(32);
        let (control, control_rx) = mpsc::unbounded_channel();
        let (input_tx, input_rx) = mpsc::channel(16);
        let stdout_task = tokio::spawn(read_stream(stdout, input_tx.clone(), true));
        let stderr_task = tokio::spawn(read_stream(stderr, input_tx, false));
        let state = Arc::new(Mutex::new(Snapshot::new()));
        let (changed, _) = watch::channel(0u64);
        let startup_timeout = Duration::from_millis(config.timeout_ms as u64);
        let execution_owner = Arc::new(AtomicU64::new(0));
        let worker = Arc::new(Self {
            requests,
            control,
            state: state.clone(),
            changed: changed.clone(),
            timeout: startup_timeout.min(Duration::from_secs(5)),
            executable,
            next_operation: AtomicU64::new(1),
            active_operation: AtomicU64::new(0),
            execution_owner: execution_owner.clone(),
        });
        tokio::spawn(async move {
            supervise(
                child,
                stdin,
                SupervisorChannels {
                    requests: request_rx,
                    control: control_rx,
                    input: input_rx,
                },
                state,
                changed,
                execution_owner,
            )
            .await;
            stdout_task.abort();
            stderr_task.abort();
        });
        for setting in [
            "-gdb-set pagination off",
            "-gdb-set confirm off",
            "-gdb-set mi-async on",
            "-gdb-set may-call-functions off",
        ] {
            worker
                .request_timeout(setting.into(), startup_timeout)
                .await?;
        }
        if worker
            .request_timeout("-gdb-show style enabled".into(), startup_timeout)
            .await
            .is_ok()
        {
            worker
                .request_timeout("-gdb-set style enabled off".into(), startup_timeout)
                .await?;
        }
        #[cfg(unix)]
        {
            worker
                .request_timeout("-gdb-set startup-with-shell off".into(), startup_timeout)
                .await?;
            worker.request("-inferior-tty-set /dev/null".into()).await?;
        }
        #[cfg(windows)]
        {
            if worker
                .request_timeout("-gdb-show startup-with-shell".into(), startup_timeout)
                .await
                .is_ok()
            {
                worker
                    .request_timeout("-gdb-set startup-with-shell off".into(), startup_timeout)
                    .await?;
            }
            worker.request("-gdb-set new-console off".into()).await?;
            worker.request("-inferior-tty-set NUL".into()).await?;
        }
        let mode = worker.request("-gdb-show mi-async".into()).await?;
        if !matches!(mode["value"].as_str(), Some("on" | "1")) {
            return Err(DebugError::NotSupported {
                message: "GDB asynchronous mode is required".into(),
            });
        }
        Ok(worker)
    }

    pub fn guard(&self) -> CancellationGuard {
        let operation = self.next_operation.fetch_add(1, Ordering::SeqCst);
        self.active_operation.store(operation, Ordering::SeqCst);
        CancellationGuard {
            control: self.control.clone(),
            complete: false,
            operation,
        }
    }

    pub fn execution_owner(&self) -> u64 {
        self.execution_owner.load(Ordering::SeqCst)
    }

    pub fn wait_guard(self: &Arc<Self>, owner: u64) -> WaitGuard {
        WaitGuard {
            worker: Arc::downgrade(self),
            owner,
            complete: false,
        }
    }

    pub async fn recover_wait(&self, owner: u64) -> Result<Value> {
        let result = self.interrupt_owner(owner).await;
        if result.is_err() && self.execution_owner() == owner {
            let _ = self.control.send(Control::Abandon(owner));
        }
        result
    }

    async fn interrupt_owner(&self, owner: u64) -> Result<Value> {
        if self.execution_owner() != owner {
            return Ok(self.status());
        }
        let state = self.snapshot();
        if !state.target
            || state.core
            || matches!(state.state.as_str(), "stopped" | "exited" | "closed")
        {
            return Ok(self.status());
        }
        if let Err(error) = self
            .request_owned(
                "-exec-interrupt --all".into(),
                Instant::now() + self.timeout,
                Some(owner),
                None,
            )
            .await
        {
            let after = self.snapshot();
            if matches!(&error, DebugError::Target { .. })
                && self.execution_owner() == owner
                && after.confirmed_stop_after(state.stop_sequence)
            {
                return Ok(self.status());
            }
            return Err(error);
        }
        let mut changed = self.changed.subscribe();
        let deadline = Instant::now() + self.timeout;
        loop {
            let state = self.snapshot();
            if self.execution_owner() != owner {
                return Ok(self.status());
            }
            if !state.alive || state.closing {
                return Err(target_error("GDB worker closed during wait recovery"));
            }
            if matches!(state.state.as_str(), "stopped" | "exited") {
                return Ok(self.status());
            }
            if Instant::now() >= deadline {
                return Err(DebugError::Timeout);
            }
            timeout_at(deadline, changed.changed())
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| target_error("GDB worker closed during wait recovery"))?;
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn update(&self, action: impl FnOnce(&mut Snapshot)) {
        action(&mut self.state.lock().unwrap_or_else(|p| p.into_inner()));
        self.changed
            .send_modify(|sequence| *sequence = sequence.wrapping_add(1));
    }

    pub fn status(&self) -> Value {
        let state = self.snapshot();
        json!({"backend":"gdb", "worker_alive":state.alive, "worker_closing":state.closing, "state":state.state, "target":state.target,
            "core":state.core, "last_stop":state.last_stop, "failure":state.failure, "cleanup_error":state.cleanup_error,
            "pending_events":state.events.len(), "pending_output":state.output.len(),
            "dropped_events":state.dropped_events, "dropped_output":state.dropped_output,
            "executable":self.executable})
    }

    pub fn poll(&self) -> Value {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let events: Vec<_> = state.events.drain(..).collect();
        let output: Vec<_> = state.output.drain(..).collect();
        state.event_bytes = 0;
        state.output_bytes = 0;
        json!({"events":events, "output":output, "dropped_events":state.dropped_events,
            "dropped_output":state.dropped_output, "worker_alive":state.alive, "failure":state.failure})
    }

    pub async fn shutdown(&self) -> Result<Value> {
        let mut changed = self.changed.subscribe();
        let _ = self.control.send(Control::Shutdown);
        let deadline = Instant::now() + Duration::from_millis(7500);
        loop {
            let snapshot = self.snapshot();
            if !snapshot.alive {
                if let Some(error) = snapshot.cleanup_error {
                    return Err(target_error(error));
                }
                return Ok(self.status());
            }
            if Instant::now() >= deadline {
                return Err(DebugError::Timeout);
            }
            timeout_at(deadline, changed.changed())
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| target_error("GDB worker closed before cleanup confirmation"))?;
        }
    }

    pub async fn request(&self, command: String) -> Result<Value> {
        self.request_timeout(command, self.timeout).await
    }

    pub async fn request_timeout(&self, command: String, duration: Duration) -> Result<Value> {
        self.request_owned(command, Instant::now() + duration, None, None)
            .await
    }

    pub async fn branch_instruction(&self, deadline: Instant, interrupt: u64) -> Result<Value> {
        self.request_owned(
            "-exec-step-instruction".into(),
            deadline,
            None,
            Some(interrupt),
        )
        .await
    }

    async fn request_owned(
        &self,
        command: String,
        deadline: Instant,
        expected_owner: Option<u64>,
        expected_interrupt: Option<u64>,
    ) -> Result<Value> {
        if command.len() > 256 * 1024
            || command.contains(['\r', '\n', '\0'])
            || !command.starts_with('-')
        {
            return Err(DebugError::InvalidParameter {
                message: "Invalid or oversized GDB/MI command".into(),
            });
        }
        let snapshot = self.snapshot();
        if !snapshot.alive || snapshot.closing {
            return Err(target_error(
                snapshot
                    .failure
                    .unwrap_or_else(|| "GDB worker closed or closing".into()),
            ));
        }
        let (reply, receiver) = oneshot::channel();
        let owner = if target_effect(&command) {
            Some(self.active_operation.load(Ordering::SeqCst))
        } else {
            None
        };
        timeout_at(
            deadline,
            self.requests.send(Request {
                command,
                deadline,
                reply,
                owner,
                expected_owner,
                expected_interrupt,
            }),
        )
        .await
        .map_err(|_| DebugError::Timeout)?
        .map_err(|_| target_error("GDB worker closed"))?;
        match timeout_at(deadline + Duration::from_millis(100), receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(target_error("GDB worker closed before replying")),
            Err(_) => {
                let _ = self
                    .control
                    .send(expected_owner.map_or(Control::Shutdown, Control::Abandon));
                Err(DebugError::Timeout)
            }
        }
    }

    pub async fn wait_stopped(
        &self,
        after: Option<u64>,
        cancel_sequence: u64,
        duration: Duration,
    ) -> Result<Value> {
        let mut changed = self.changed.subscribe();
        let deadline = Instant::now() + duration;
        loop {
            let state = self.snapshot();
            if !state.alive {
                return Err(target_error(
                    state.failure.unwrap_or_else(|| "GDB worker closed".into()),
                ));
            }
            if state.cancel_sequence != cancel_sequence {
                return Err(target_error("GDB wait cancelled"));
            }
            if matches!(state.state.as_str(), "stopped" | "exited")
                && after.is_none_or(|sequence| state.stop_sequence > sequence)
            {
                return Ok(self.status());
            }
            if Instant::now() >= deadline {
                return Err(DebugError::Timeout);
            }
            timeout_at(deadline, changed.changed())
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| target_error("GDB worker closed"))?;
        }
    }

    pub async fn interrupt(&self, cancel: bool) -> Result<Value> {
        self.update(|state| state.note_interrupt(cancel));
        self.recover_wait(self.execution_owner()).await
    }
}

fn executable(configured: Option<PathBuf>) -> PathBuf {
    if let Some(path) = configured {
        return path;
    }
    if let Some(path) = std::env::var_os("UMBRA_GDB").filter(|path| !path.is_empty()) {
        return path.into();
    }
    #[cfg(windows)]
    for path in [
        r"C:\msys64\ucrt64\bin\gdb.exe",
        r"C:\msys64\mingw64\bin\gdb.exe",
        r"C:\msys64\clang64\bin\gdb.exe",
        r"C:\msys64\usr\bin\gdb.exe",
    ] {
        if std::path::Path::new(path).is_file() {
            return path.into();
        }
    }
    "gdb".into()
}

fn target_effect(command: &str) -> bool {
    command == "-interpreter-exec console \"starti&\""
        || [
            "-exec-run",
            "-exec-continue",
            "-exec-step",
            "-exec-next",
            "-exec-finish",
            "-exec-until",
            "-target-attach",
            "-target-select",
        ]
        .iter()
        .any(|prefix| command.starts_with(prefix))
}

async fn read_stream<R: AsyncRead + Unpin>(
    mut stream: R,
    sender: mpsc::Sender<Input>,
    stdout: bool,
) {
    let mut buffer = [0u8; 4096];
    let mut line = Vec::new();
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => {
                if !line.is_empty() {
                    let input = if stdout {
                        Input::Stdout(line)
                    } else {
                        Input::Stderr(line)
                    };
                    if sender.send(input).await.is_err() {
                        return;
                    }
                }
                if stdout {
                    let _ = sender.send(Input::Eof).await;
                }
                return;
            }
            Ok(count) => {
                for byte in &buffer[..count] {
                    line.push(*byte);
                    if line.len() > MAX_RECORD_BYTES {
                        let _ = sender
                            .send(Input::Failure("GDB record exceeds 1 MiB".into()))
                            .await;
                        return;
                    }
                    if *byte == b'\n' {
                        let record = std::mem::take(&mut line);
                        let input = if stdout {
                            Input::Stdout(record)
                        } else {
                            Input::Stderr(record)
                        };
                        if sender.send(input).await.is_err() {
                            return;
                        }
                    }
                }
            }
            Err(error) => {
                let _ = sender
                    .send(Input::Failure(format!("GDB pipe failed: {error}")))
                    .await;
                return;
            }
        }
    }
}

fn process_input(
    input: Input,
    state: &Arc<Mutex<Snapshot>>,
    changed: &watch::Sender<u64>,
    pending: &mut HashMap<u64, Pending>,
) -> Result<()> {
    let mut snapshot = state.lock().unwrap_or_else(|p| p.into_inner());
    match input {
        Input::Eof => return Err(target_error("GDB stdout reached EOF")),
        Input::Failure(message) => return Err(target_error(message)),
        Input::Stderr(bytes) => {
            snapshot.output("stderr", String::from_utf8_lossy(&bytes).into_owned())
        }
        Input::Stdout(bytes) => match mi_parser::parse(&bytes).map_err(target_error)? {
            Record::Result { token, class, data } => {
                if let Some(request) = token.and_then(|token| pending.remove(&token)) {
                    let result = if class == "error" {
                        Err(target_error(
                            data["msg"].as_str().unwrap_or("GDB/MI command failed"),
                        ))
                    } else {
                        Ok(data)
                    };
                    let _ = request.reply.send(result);
                } else {
                    snapshot.event(json!({"kind":"unmatched-result", "token":token, "class":class, "data":data}));
                }
            }
            Record::Async { kind, class, data } => {
                if kind == '*' && class == "running" {
                    snapshot.state = "running".into();
                    snapshot.target = true;
                    snapshot.run_sequence = snapshot.run_sequence.wrapping_add(1);
                }
                if kind == '*' && class == "stopped" {
                    snapshot.state = if data["reason"]
                        .as_str()
                        .is_some_and(|reason| reason.starts_with("exited"))
                    {
                        snapshot.target = false;
                        "exited".into()
                    } else {
                        "stopped".into()
                    };
                    snapshot.stop_sequence = snapshot.stop_sequence.wrapping_add(1);
                    snapshot.last_stop = data.clone();
                }
                if kind == '=' && class == "thread-group-started" {
                    snapshot.target = true;
                    snapshot.run_sequence = snapshot.run_sequence.wrapping_add(1);
                }
                if kind == '=' && class == "thread-group-exited" {
                    snapshot.target = false;
                    snapshot.state = "exited".into();
                    snapshot.stop_sequence = snapshot.stop_sequence.wrapping_add(1);
                    snapshot.last_stop = data.clone();
                }
                snapshot.event(json!({"kind":kind.to_string(), "class":class, "data":data}));
            }
            Record::Stream { kind, text } => snapshot.output(
                match kind {
                    '~' => "console",
                    '@' => "target",
                    _ => "log",
                },
                text,
            ),
            Record::Raw(text) => {
                if !text.is_empty() {
                    snapshot.output("raw", text);
                }
            }
            Record::Prompt => (),
        },
    }
    drop(snapshot);
    changed.send_modify(|sequence| *sequence = sequence.wrapping_add(1));
    Ok(())
}

struct SupervisorChannels {
    requests: mpsc::Receiver<Request>,
    control: mpsc::UnboundedReceiver<Control>,
    input: mpsc::Receiver<Input>,
}

async fn supervise(
    mut child: Child,
    mut stdin: ChildStdin,
    channels: SupervisorChannels,
    state: Arc<Mutex<Snapshot>>,
    changed: watch::Sender<u64>,
    execution_owner: Arc<AtomicU64>,
) {
    let SupervisorChannels {
        mut requests,
        mut control,
        mut input,
    } = channels;
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut token = 1u64;
    let mut target_owner = None;
    let mut abandoned = VecDeque::new();
    let mut clock = tokio::time::interval(Duration::from_millis(25));
    let failure = loop {
        tokio::select! {
            biased;
            message = control.recv() => match message {
                Some(Control::Abandon(operation)) if target_owner == Some(operation) => break Some("GDB target operation future was cancelled; worker shut down".to_string()),
                Some(Control::Abandon(operation)) => {
                    if abandoned.len() >= 64 { abandoned.pop_front(); }
                    abandoned.push_back(operation);
                }
                _ => break None,
            },
            _ = clock.tick() => {
                let stale_expired: Vec<_> = pending.iter().filter(|(_, request)| request.deadline <= Instant::now()
                    && ((request.expected_owner.is_some() && request.expected_owner != target_owner)
                        || (request.reply.is_closed() && request.execution_at_submit != target_owner.unwrap_or(0))))
                    .map(|(token, _)| *token).collect();
                for token in stale_expired {
                    if let Some(request) = pending.remove(&token) { let _ = request.reply.send(Err(DebugError::Timeout)); }
                }
                if pending.values().any(|request| request.deadline <= Instant::now()) {
                    break Some("GDB command deadline exceeded; worker shut down".into());
                }
                match child.try_wait() {
                    Ok(Some(status)) => break Some(format!("GDB worker exited: {status}")),
                    Err(error) => break Some(format!("Cannot inspect GDB worker: {error}")),
                    _ => (),
                }
            }
            message = input.recv() => {
                match message {
                    Some(message) => if let Err(error) = process_input(message, &state, &changed, &mut pending) { break Some(error.to_string()); },
                    None => break Some("GDB pipes closed".into()),
                }
            }
            request = requests.recv() => {
                let Some(request) = request else { break None; };
                if request.reply.is_closed() { continue; }
                if request.expected_owner.is_some() && request.expected_owner != target_owner {
                    let _ = request.reply.send(Ok(json!({"stale_execution_owner":true})));
                    continue;
                }
                if request.owner.is_some_and(|owner| abandoned.contains(&owner)) {
                    let _ = request.reply.send(Err(target_error("GDB operation cancelled before execution")));
                    continue;
                }
                if pending.len() >= 32 {
                    let _ = request.reply.send(Err(target_error("Too many pending GDB commands")));
                    continue;
                }
                if request.deadline <= Instant::now() { let _ = request.reply.send(Err(DebugError::Timeout)); continue; }
                let current = token;
                token = match token.checked_add(1) { Some(next) => next, None => break Some("GDB token space exhausted".into()) };
                let wire = format!("{current}{}\n", request.command);
                {
                    let mut snapshot = state.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(expected) = request.expected_interrupt {
                        if request.deadline <= Instant::now() {
                            let _ = request.reply.send(Err(DebugError::Timeout));
                            continue;
                        }
                        if let Err(error) = snapshot.begin_branch(expected) {
                            let _ = request.reply.send(Err(error));
                            continue;
                        }
                    }
                    if let Some(owner) = request.owner {
                        target_owner = Some(owner);
                        execution_owner.store(owner, Ordering::SeqCst);
                    }
                }
                if request.expected_interrupt.is_some() {
                    changed.send_modify(|sequence| *sequence = sequence.wrapping_add(1));
                }
                pending.insert(current, Pending { deadline: request.deadline, reply: request.reply,
                    expected_owner: request.expected_owner, execution_at_submit: target_owner.unwrap_or(0) });
                let write_deadline = request.deadline.min(Instant::now() + Duration::from_secs(2));
                match timeout_at(write_deadline, stdin.write_all(wire.as_bytes())).await {
                    Ok(Ok(())) => (),
                    Ok(Err(error)) => break Some(format!("GDB write failed: {error}")),
                    Err(_) => break Some("GDB write timed out".into()),
                }
            }
        }
    };
    requests.close();
    state.lock().unwrap_or_else(|p| p.into_inner()).closing = true;
    for (_, request) in pending.drain() {
        let _ = request.reply.send(Err(target_error(
            failure.as_deref().unwrap_or("GDB worker shutting down"),
        )));
    }
    while let Ok(request) = requests.try_recv() {
        let _ = request
            .reply
            .send(Err(target_error("GDB worker shutting down")));
    }
    let cleanup = timeout(Duration::from_secs(4), async {
        let snapshot = state.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if snapshot.target && !snapshot.core {
            if matches!(
                snapshot.state.as_str(),
                "running" | "attaching" | "connecting"
            ) {
                let interrupt = cleanup_command(
                    &mut stdin,
                    &mut input,
                    &state,
                    &changed,
                    &mut token,
                    "-exec-interrupt --all",
                )
                .await;
                if interrupt.is_err()
                    && state.lock().unwrap_or_else(|p| p.into_inner()).state != "stopped"
                {
                    interrupt?;
                }
                while state.lock().unwrap_or_else(|p| p.into_inner()).state == "running" {
                    let message = input
                        .recv()
                        .await
                        .ok_or_else(|| target_error("GDB closed while stopping target"))?;
                    process_input(message, &state, &changed, &mut HashMap::new())?;
                }
            }
            cleanup_command(
                &mut stdin,
                &mut input,
                &state,
                &changed,
                &mut token,
                "-target-detach",
            )
            .await?;
        }
        cleanup_command(
            &mut stdin,
            &mut input,
            &state,
            &changed,
            &mut token,
            "-gdb-exit",
        )
        .await?;
        child.wait().await.map_err(DebugError::from)?;
        Ok::<(), DebugError>(())
    })
    .await;
    let cleanup_error = match cleanup {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(_) => Some("GDB cleanup timed out".into()),
    };
    if cleanup_error.is_some() {
        let _ = child.start_kill();
        let _ = timeout(Duration::from_secs(1), child.wait()).await;
    }
    let mut snapshot = state.lock().unwrap_or_else(|p| p.into_inner());
    snapshot.alive = false;
    snapshot.state = "closed".into();
    snapshot.failure = failure;
    snapshot.cleanup_error = cleanup_error.clone();
    if let Some(error) = cleanup_error {
        snapshot.event(
            json!({"kind":"cleanup-error", "message":error, "target_detach_confirmed":false}),
        );
        if snapshot.failure.is_none() {
            snapshot.failure = Some(error);
        }
    } else {
        snapshot.target = false;
    }
    drop(snapshot);
    changed.send_modify(|sequence| *sequence = sequence.wrapping_add(1));
}

async fn cleanup_command(
    stdin: &mut ChildStdin,
    input: &mut mpsc::Receiver<Input>,
    state: &Arc<Mutex<Snapshot>>,
    changed: &watch::Sender<u64>,
    token: &mut u64,
    command: &str,
) -> Result<()> {
    let current = *token;
    *token = token.saturating_add(1);
    let (reply, mut receiver) = oneshot::channel();
    let mut pending = HashMap::new();
    pending.insert(
        current,
        Pending {
            deadline: Instant::now() + Duration::from_secs(4),
            reply,
            expected_owner: None,
            execution_at_submit: 0,
        },
    );
    stdin
        .write_all(format!("{current}{command}\n").as_bytes())
        .await?;
    loop {
        tokio::select! {
            biased;
            result = &mut receiver => return result.map_err(|_| target_error("GDB cleanup response lost"))?.map(|_| ()),
            message = input.recv() => process_input(message.ok_or_else(|| target_error("GDB closed during cleanup"))?, state, changed, &mut pending)?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn break_rejects_a_queued_branch_without_cancelling_observers() {
        let mut state = Snapshot::new();
        state.target = true;
        state.state = "stopped".into();
        let branch_generation = state.interrupt_sequence;
        let observer_generation = state.cancel_sequence;
        state.note_interrupt(false);
        assert!(state.begin_branch(branch_generation).is_err());
        assert_eq!(state.state, "stopped");
        assert_eq!(state.cancel_sequence, observer_generation);
        state.begin_branch(state.interrupt_sequence).unwrap();
        assert_eq!(state.state, "running");
    }

    #[test]
    fn cancel_rejects_a_queued_branch_and_cancels_observers() {
        let mut state = Snapshot::new();
        state.target = true;
        state.state = "stopped".into();
        let branch_generation = state.interrupt_sequence;
        let observer_generation = state.cancel_sequence;
        state.note_interrupt(true);
        assert!(state.begin_branch(branch_generation).is_err());
        assert_eq!(state.state, "stopped");
        assert_ne!(state.cancel_sequence, observer_generation);
    }

    #[test]
    fn real_stop_records_confirm_interrupt_races_only_while_worker_is_usable() {
        let state = Arc::new(Mutex::new(Snapshot::new()));
        let (changed, _) = watch::channel(0);
        {
            let mut state = state.lock().unwrap();
            state.target = true;
            state.state = "running".into();
        }
        let before = state.lock().unwrap().stop_sequence;
        assert!(!state.lock().unwrap().confirmed_stop_after(before));
        process_input(
            Input::Stdout(b"*stopped,reason=\"end-stepping-range\"\n".to_vec()),
            &state,
            &changed,
            &mut HashMap::new(),
        )
        .unwrap();
        {
            let mut state = state.lock().unwrap();
            assert!(state.confirmed_stop_after(before));
            assert!(!state.confirmed_stop_after(state.stop_sequence));
            state.closing = true;
            assert!(!state.confirmed_stop_after(before));
            state.closing = false;
            state.alive = false;
            assert!(!state.confirmed_stop_after(before));
            state.alive = true;
        }
        process_input(
            Input::Stdout(b"=thread-group-exited,id=\"i1\"\n".to_vec()),
            &state,
            &changed,
            &mut HashMap::new(),
        )
        .unwrap();
        assert!(state.lock().unwrap().confirmed_stop_after(before));
    }
}
