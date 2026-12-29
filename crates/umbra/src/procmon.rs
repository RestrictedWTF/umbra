use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use static_backends::catalogue::{Dispatcher, OperationEntry};
use static_backends::cli::{
    default_page_limit, default_timeout_ms, default_triage_timeout_ms, find_in_path,
    normalize_filter, resolve_python_executable, run_python_worker, validate_limit,
    validate_timeout, CREATE_NO_WINDOW,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const PROCMON_ENV_VAR: &str = "UMBRA_PROCMON_PATH";
const PROCMON_PYTHON_ENV_VAR: &str = "UMBRA_PROCMON_PYTHON";
const PROCMON_UV_TOOL: &str = "procmon-parser";
const PROCMON_TOOL_LABEL: &str = "Procmon";
const PROCMON_MISSING_MSG: &str =
    "Process Monitor CLI not found. Install Sysinternals Suite / Procmon64.exe or set UMBRA_PROCMON_PATH / procmon_path.";
const PROCMON_PYTHON_MISSING_MSG: &str =
    "Python environment for Procmon parsing not found. Install procmon-parser via `uv tool install procmon-parser` or set UMBRA_PROCMON_PYTHON / python_path.";
const PROCMON_WORKER_SOURCE: &str = include_str!("procmon_worker.py");
const DEFAULT_CAPTURE_DURATION_SECS: u32 = 3;
const MAX_CAPTURE_DURATION_SECS: u32 = 240;

fn default_capture_duration_secs() -> u32 {
    DEFAULT_CAPTURE_DURATION_SECS
}

fn default_parse_timeout_ms() -> u32 {
    60_000
}

struct ActiveCapture {
    child: Child,
    procmon_exe: PathBuf,
    backing_file: PathBuf,
    started_at: Instant,
}

#[derive(Default)]
pub struct ProcmonManager {
    active: Mutex<Option<ActiveCapture>>,
}

impl ProcmonManager {
    pub async fn close_all(&self) {
        let active = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(mut cap) = active {
            let _ = run_procmon_control(
                &cap.procmon_exe,
                &["/AcceptEula".to_string(), "/Terminate".to_string()],
                15_000,
                &[0, 1],
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(10), cap.child.wait()).await;
            let _ = cap.child.kill().await;
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonCaptureArgs {
    output_path: String,
    #[serde(default = "default_capture_duration_secs")]
    duration_seconds: u32,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    procmon_path: Option<PathBuf>,
    #[serde(default = "default_triage_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonStartArgs {
    output_path: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    procmon_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonStopArgs {
    #[serde(default)]
    procmon_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonExportArgs {
    input_path: String,
    output_path: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    procmon_path: Option<PathBuf>,
    #[serde(default = "default_triage_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonInspectArgs {
    path: String,
    #[serde(default)]
    source_format: Option<String>,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_parse_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProcmonEventsArgs {
    path: String,
    #[serde(default)]
    source_format: Option<String>,
    #[serde(default)]
    process_name: Option<String>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    path_contains: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    include_stack: bool,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_parse_timeout_ms")]
    timeout_ms: u32,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "capture",
            description: "Run a bounded headless Process Monitor capture to a `.pml` backing file (`/AcceptEula /Quiet /Minimized /BackingFile <output_path> /Runtime <duration_seconds>`).",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Loads Process Monitor driver telemetry for the bounded capture window and writes a `.pml` file.",
            prerequisites: "Elevated Windows host with Process Monitor (`Procmon.exe`/`Procmon64.exe` via `UMBRA_PROCMON_PATH`, PATH, WindowsApps, or Sysinternals).",
            limitations: Some("`duration_seconds` is bounded to 1..=240s; refuses to overwrite existing files unless `overwrite: true`."),
            schema: schemars::schema_for!(ProcmonCaptureArgs).to_value(),
        },
        OperationEntry {
            operation: "start",
            description: "Start an interactive background Process Monitor capture to `output_path` until `instrumentation.procmon.stop` is called.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Starts a system-wide Process Monitor capture and writes events into `output_path`.",
            prerequisites: "Elevated Windows host with Process Monitor installed and no other active Umbra Procmon capture.",
            limitations: Some("Refuses overwrite unless `overwrite: true`; use `instrumentation.procmon.stop` to flush and finalize the `.pml` log."),
            schema: schemars::schema_for!(ProcmonStartArgs).to_value(),
        },
        OperationEntry {
            operation: "stop",
            description: "Stop an active Umbra-started Process Monitor capture cleanly (`/AcceptEula /Terminate`) and return the finalized `.pml` path and size.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Terminates the active Process Monitor capture instance and flushes the `.pml` backing file.",
            prerequisites: "An active capture started via `instrumentation.procmon.start`.",
            limitations: Some("Wait and flush are bounded by `timeout_ms` (default 30_000 ms)."),
            schema: schemars::schema_for!(ProcmonStopArgs).to_value(),
        },
        OperationEntry {
            operation: "export",
            description: "Convert a captured `.pml` log into `.csv` or `.xml` headlessly via Process Monitor (`/OpenLog ... /SaveAs ...`).",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns headless Process Monitor to read `input_path` and write converted events to `output_path`.",
            prerequisites: "Windows host with Process Monitor CLI installed.",
            limitations: Some("Supports `csv` or `xml` output formats; refuses overwrite unless `overwrite: true`."),
            schema: schemars::schema_for!(ProcmonExportArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Summarize an offline Process Monitor `.pml` or `.csv` log (event counts, time range, top processes, event classes, top operations, and top results).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Parses an existing `.pml` or `.csv` capture offline without modifying the filesystem.",
            prerequisites: "`.pml` logs require `procmon-parser` (`uv tool install procmon-parser` or `UMBRA_PROCMON_PYTHON`); `.csv` logs require any Python 3 interpreter.",
            limitations: Some("Returns the top 100 processes and top 25 operations/results; `.csv` files lack system details."),
            schema: schemars::schema_for!(ProcmonInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "events",
            description: "Query and filter events from an offline Process Monitor `.pml` or `.csv` capture with bounded pagination and optional kernel/user call stacks (`.pml`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Streams and filters events from an existing `.pml` or `.csv` capture without modifying state.",
            prerequisites: "`.pml` logs require `procmon-parser` (`uv tool install procmon-parser` or `UMBRA_PROCMON_PYTHON`); `.csv` logs require any Python 3 interpreter.",
            limitations: Some("Page limit is capped at 500 matched events per call."),
            schema: schemars::schema_for!(ProcmonEventsArgs).to_value(),
        },
    ]
}

fn resolve_procmon_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "{PROCMON_TOOL_LABEL} executable not found at explicit path: {}",
                path.display()
            ),
        });
    }

    if let Some(env_path) = std::env::var_os(PROCMON_ENV_VAR).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "{PROCMON_ENV_VAR} points to missing executable: {}",
                path.display()
            ),
        });
    }

    for name in ["Procmon64.exe", "Procmon.exe"] {
        if let Some(found) = find_in_path(name) {
            return Ok(found);
        }
    }

    let mut candidates = Vec::new();
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(local_app_data);
        candidates.push(
            base.join("Microsoft")
                .join("WindowsApps")
                .join("Procmon.exe"),
        );
        candidates.push(
            base.join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("Procmon64.exe"),
        );
        candidates.push(
            base.join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("Procmon.exe"),
        );
    }
    candidates.push(PathBuf::from(r"C:\Tools\Sysinternals\Procmon64.exe"));
    candidates.push(PathBuf::from(r"C:\Tools\Sysinternals\Procmon.exe"));
    candidates.push(PathBuf::from(r"C:\Sysinternals\Procmon64.exe"));
    candidates.push(PathBuf::from(r"C:\Sysinternals\Procmon.exe"));

    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
        return Ok(found);
    }

    Err(DebugError::NotSupported {
        message: PROCMON_MISSING_MSG.to_string(),
    })
}

fn validate_existing_capture_file(path: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "Procmon log path must not be empty".to_string(),
        });
    }
    let resolved = PathBuf::from(trimmed);
    if !resolved.is_file() {
        return Err(DebugError::Target {
            message: format!("Procmon log file not found: {}", resolved.display()),
        });
    }
    Ok(resolved)
}

fn prepare_output_path(output_path: &str, overwrite: bool) -> Result<PathBuf> {
    let trimmed = output_path.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "output_path must not be empty".to_string(),
        });
    }
    let path = PathBuf::from(trimmed);
    if path.exists() && !overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Refusing to overwrite existing output_path `{}` without overwrite=true",
                path.display()
            ),
        });
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| DebugError::Target {
            message: format!(
                "Failed to create parent directory `{}`: {e}",
                parent.display()
            ),
        })?;
    }
    if path.exists() && overwrite {
        std::fs::remove_file(&path).map_err(|e| DebugError::Target {
            message: format!(
                "Failed to remove existing output_path `{}` for overwrite: {e}",
                path.display()
            ),
        })?;
    }
    Ok(path)
}

fn validate_duration_seconds(duration_seconds: u32) -> Result<u32> {
    if duration_seconds == 0 || duration_seconds > MAX_CAPTURE_DURATION_SECS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "duration_seconds must be between 1 and {MAX_CAPTURE_DURATION_SECS}, got {duration_seconds}"
            ),
        });
    }
    Ok(duration_seconds)
}

fn validate_export_format(format: Option<&str>, output_path: &Path) -> Result<String> {
    let raw = match format {
        Some(f) => f.trim().to_ascii_lowercase(),
        None => output_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    };
    match raw.as_str() {
        "csv" | "xml" => Ok(raw),
        other => Err(DebugError::InvalidParameter {
            message: format!(
                "Unsupported Procmon export format `{other}`; expected `csv` or `xml` (or matching output_path extension)"
            ),
        }),
    }
}

async fn run_procmon_control(
    exe: &Path,
    args: &[String],
    timeout_ms: u32,
    accepted_exit_codes: &[i32],
) -> Result<Option<i32>> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("Failed to spawn Procmon: {e}"),
    })?;

    let output = tokio::time::timeout(
        Duration::from_millis(u64::from(timeout_ms)),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| DebugError::Timeout)?
    .map_err(|e| DebugError::Target {
        message: format!("Procmon execution failed: {e}"),
    })?;

    let code = output.status.code();
    let ok = output.status.success() || code.is_some_and(|c| accepted_exit_codes.contains(&c));
    if !ok {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(DebugError::Target {
            message: format!(
                "Procmon failed with status {}: {}",
                output.status,
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                }
            ),
        });
    }

    Ok(code)
}

impl ProcmonManager {
    pub async fn dispatch(&self, operation: &str, args: Value) -> Result<Value> {
        match operation {
            "capture" => {
                let parsed: ProcmonCaptureArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.capture args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let duration_seconds = validate_duration_seconds(parsed.duration_seconds)?;
                if u64::from(duration_seconds) * 1000 >= u64::from(timeout_ms) {
                    return Err(DebugError::InvalidParameter {
                        message:
                            "timeout_ms must exceed duration_seconds * 1000 to allow capture flush"
                                .to_string(),
                    });
                }
                let exe = resolve_procmon_executable(parsed.procmon_path)?;
                {
                    let guard = self.active.lock().await;
                    if guard.is_some() {
                        return Err(DebugError::InvalidParameter {
                            message: "An active Umbra Procmon capture is already running; call instrumentation.procmon.stop first".to_string(),
                        });
                    }
                }
                let output_path = prepare_output_path(&parsed.output_path, parsed.overwrite)?;
                let started = Instant::now();
                let cli_args = vec![
                    "/AcceptEula".to_string(),
                    "/Quiet".to_string(),
                    "/Minimized".to_string(),
                    "/BackingFile".to_string(),
                    output_path.to_string_lossy().into_owned(),
                    "/Runtime".to_string(),
                    duration_seconds.to_string(),
                ];
                let exit_code = run_procmon_control(&exe, &cli_args, timeout_ms, &[0, 1]).await?;
                let metadata = std::fs::metadata(&output_path).map_err(|e| DebugError::Target {
                    message: format!(
                        "Procmon capture completed but backing file `{}` was not written: {e}",
                        output_path.display()
                    ),
                })?;
                if metadata.len() == 0 {
                    return Err(DebugError::Target {
                        message: format!(
                            "Procmon backing file `{}` is empty; capture may lack elevation rights",
                            output_path.display()
                        ),
                    });
                }

                Ok(json!({
                    "status": "completed",
                    "backing_file": output_path.to_string_lossy(),
                    "file_size_bytes": metadata.len(),
                    "duration_seconds": duration_seconds,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "exit_code": exit_code,
                }))
            }
            "start" => {
                let parsed: ProcmonStartArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.start args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let exe = resolve_procmon_executable(parsed.procmon_path)?;

                let mut guard = self.active.lock().await;
                if guard.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: "An active Umbra Procmon capture is already running; call instrumentation.procmon.stop first".to_string(),
                    });
                }
                let output_path = prepare_output_path(&parsed.output_path, parsed.overwrite)?;

                let mut cmd = Command::new(&exe);
                cmd.args([
                    "/AcceptEula",
                    "/Quiet",
                    "/Minimized",
                    "/BackingFile",
                    &output_path.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

                #[cfg(windows)]
                {
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }

                let mut child = cmd.spawn().map_err(|e| DebugError::Target {
                    message: format!("Failed to launch Procmon capture: {e}"),
                })?;
                let pid = child.id();

                let wait_res = run_procmon_control(
                    &exe,
                    &["/AcceptEula".to_string(), "/WaitForIdle".to_string()],
                    timeout_ms,
                    &[0],
                )
                .await;
                if let Err(err) = wait_res {
                    let _ = run_procmon_control(
                        &exe,
                        &["/AcceptEula".to_string(), "/Terminate".to_string()],
                        10_000,
                        &[0, 1],
                    )
                    .await;
                    let _ = child.kill().await;
                    return Err(err);
                }

                *guard = Some(ActiveCapture {
                    child,
                    procmon_exe: exe,
                    backing_file: output_path.clone(),
                    started_at: Instant::now(),
                });

                Ok(json!({
                    "status": "running",
                    "backing_file": output_path.to_string_lossy(),
                    "pid": pid,
                }))
            }
            "stop" => {
                let parsed: ProcmonStopArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.stop args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let mut active = {
                    let mut guard = self.active.lock().await;
                    guard.take().ok_or_else(|| DebugError::InvalidParameter {
                        message: "No active Umbra Procmon capture is running".to_string(),
                    })?
                };

                let exe = match parsed.procmon_path {
                    Some(explicit) => resolve_procmon_executable(Some(explicit))?,
                    None => active.procmon_exe.clone(),
                };

                let term_res = run_procmon_control(
                    &exe,
                    &["/AcceptEula".to_string(), "/Terminate".to_string()],
                    timeout_ms,
                    &[0, 1],
                )
                .await;
                let wait_res = tokio::time::timeout(
                    Duration::from_millis(u64::from(timeout_ms)),
                    active.child.wait(),
                )
                .await;
                if wait_res.is_err() {
                    let _ = active.child.kill().await;
                    return Err(DebugError::Timeout);
                }
                term_res?;

                let file_size_bytes = std::fs::metadata(&active.backing_file)
                    .map(|m| m.len())
                    .map_err(|e| DebugError::Target {
                        message: format!(
                            "Procmon stopped but backing file `{}` was missing: {e}",
                            active.backing_file.display()
                        ),
                    })?;

                Ok(json!({
                    "status": "stopped",
                    "backing_file": active.backing_file.to_string_lossy(),
                    "file_size_bytes": file_size_bytes,
                    "duration_ms": active.started_at.elapsed().as_millis() as u64,
                }))
            }
            "export" => {
                let parsed: ProcmonExportArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.export args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let input_path = validate_existing_capture_file(&parsed.input_path)?;
                let output_preview = PathBuf::from(parsed.output_path.trim());
                let format = validate_export_format(parsed.format.as_deref(), &output_preview)?;
                let output_path = prepare_output_path(&parsed.output_path, parsed.overwrite)?;
                let exe = resolve_procmon_executable(parsed.procmon_path)?;

                let cli_args = vec![
                    "/AcceptEula".to_string(),
                    "/Quiet".to_string(),
                    "/Minimized".to_string(),
                    "/OpenLog".to_string(),
                    input_path.to_string_lossy().into_owned(),
                    "/SaveAs".to_string(),
                    output_path.to_string_lossy().into_owned(),
                ];
                let _ = run_procmon_control(&exe, &cli_args, timeout_ms, &[0]).await?;
                let metadata = std::fs::metadata(&output_path).map_err(|e| DebugError::Target {
                    message: format!(
                        "Procmon export completed but output file `{}` was missing: {e}",
                        output_path.display()
                    ),
                })?;

                Ok(json!({
                    "status": "exported",
                    "input_path": input_path.to_string_lossy(),
                    "output_path": output_path.to_string_lossy(),
                    "format": format,
                    "file_size_bytes": metadata.len(),
                }))
            }
            "inspect" => {
                let parsed: ProcmonInspectArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.inspect args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let target = validate_existing_capture_file(&parsed.path)?;
                let python = resolve_python_executable(
                    parsed.python_path,
                    PROCMON_PYTHON_ENV_VAR,
                    PROCMON_UV_TOOL,
                    PROCMON_TOOL_LABEL,
                    PROCMON_PYTHON_MISSING_MSG,
                )?;
                let request = json!({
                    "op": "inspect",
                    "path": target.to_string_lossy(),
                    "source_format": parsed.source_format,
                });
                run_python_worker(
                    &python,
                    PROCMON_WORKER_SOURCE,
                    "umbra_procmon_worker.py",
                    &request,
                    timeout_ms,
                    PROCMON_TOOL_LABEL,
                )
                .await
            }
            "events" => {
                let parsed: ProcmonEventsArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid instrumentation.procmon.events args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let limit = validate_limit(parsed.limit)?;
                let target = validate_existing_capture_file(&parsed.path)?;
                let process_name = normalize_filter(parsed.process_name.as_deref())?;
                let category = normalize_filter(parsed.category.as_deref())?;
                let operation = normalize_filter(parsed.operation.as_deref())?;
                let path_contains = normalize_filter(parsed.path_contains.as_deref())?;
                let result = normalize_filter(parsed.result.as_deref())?;
                let python = resolve_python_executable(
                    parsed.python_path,
                    PROCMON_PYTHON_ENV_VAR,
                    PROCMON_UV_TOOL,
                    PROCMON_TOOL_LABEL,
                    PROCMON_PYTHON_MISSING_MSG,
                )?;
                let request = json!({
                    "op": "events",
                    "path": target.to_string_lossy(),
                    "source_format": parsed.source_format,
                    "process_name": process_name,
                    "pid": parsed.pid,
                    "category": category,
                    "operation": operation,
                    "path_contains": path_contains,
                    "result": result,
                    "include_stack": parsed.include_stack,
                    "offset": parsed.offset,
                    "limit": limit,
                });
                run_python_worker(
                    &python,
                    PROCMON_WORKER_SOURCE,
                    "umbra_procmon_worker.py",
                    &request,
                    timeout_ms,
                    PROCMON_TOOL_LABEL,
                )
                .await
            }
            other => Err(DebugError::InvalidParameter {
                message: format!("Unknown instrumentation.procmon operation: {other}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn procmon_validates_bounds_formats_and_missing_runtimes() {
        let manager = ProcmonManager::default();
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");

        let dur_err = manager
            .dispatch(
                "capture",
                json!({
                    "output_path": cargo_toml,
                    "duration_seconds": 0,
                }),
            )
            .await
            .expect_err("duration_seconds == 0 must fail");
        assert!(matches!(dur_err, DebugError::InvalidParameter { .. }));

        let overwrite_err = manager
            .dispatch(
                "capture",
                json!({
                    "output_path": cargo_toml,
                    "duration_seconds": 2,
                    "overwrite": false,
                    "procmon_path": cargo_toml,
                }),
            )
            .await
            .expect_err("existing output without overwrite must fail");
        assert!(matches!(overwrite_err, DebugError::InvalidParameter { .. }));

        let export_err = manager
            .dispatch(
                "export",
                json!({
                    "input_path": cargo_toml,
                    "output_path": Path::new(env!("CARGO_MANIFEST_DIR")).join("out.json"),
                }),
            )
            .await
            .expect_err("unsupported export format must fail");
        assert!(matches!(export_err, DebugError::InvalidParameter { .. }));

        let missing_exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_procmon__.exe");
        let exe_err = manager
            .dispatch(
                "capture",
                json!({
                    "output_path": Path::new(env!("CARGO_MANIFEST_DIR")).join("__nonexistent__.pml"),
                    "duration_seconds": 2,
                    "procmon_path": missing_exe,
                }),
            )
            .await
            .expect_err("missing procmon_path must return NotSupported");
        assert!(matches!(exe_err, DebugError::NotSupported { .. }));

        let missing_py = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_pm_python__.exe");
        let py_err = manager
            .dispatch(
                "events",
                json!({
                    "path": cargo_toml,
                    "python_path": missing_py,
                }),
            )
            .await
            .expect_err("missing python_path must return NotSupported");
        assert!(matches!(py_err, DebugError::NotSupported { .. }));

        let limit_err = manager
            .dispatch(
                "events",
                json!({
                    "path": cargo_toml,
                    "limit": 999,
                }),
            )
            .await
            .expect_err("limit > 500 must fail");
        assert!(matches!(limit_err, DebugError::InvalidParameter { .. }));
    }
}
