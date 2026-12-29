use common::{DebugError, Result};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const DEFAULT_TRIAGE_TIMEOUT_MS: u32 = 120_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const MAX_PAGE_LIMIT: usize = 500;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

pub fn default_triage_timeout_ms() -> u32 {
    DEFAULT_TRIAGE_TIMEOUT_MS
}

pub fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

pub fn validate_limit(limit: usize) -> Result<usize> {
    if limit == 0 || limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
        });
    }
    Ok(limit)
}

pub fn validate_timeout(timeout_ms: u32) -> Result<u32> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"),
        });
    }
    Ok(timeout_ms)
}

pub fn normalize_filter(filter: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = filter else {
        return Ok(None);
    };
    if raw.len() > 512 || raw.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "filter must contain at most 512 non-NUL bytes".into(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_ascii_lowercase()))
    }
}

pub fn paginate<T>(items: Vec<T>, offset: usize, limit: usize) -> (Vec<T>, usize, bool) {
    let total = items.len();
    let page: Vec<T> = items.into_iter().skip(offset).take(limit).collect();
    let truncated = offset.saturating_add(page.len()) < total;
    (page, total, truncated)
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn resolve_tool_executable(
    explicit: Option<PathBuf>,
    env_var: &str,
    exe_names: &[&str],
    extra_paths: &[&str],
    tool_label: &str,
    missing_message: &str,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() || !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("{tool_label} binary not found at '{}'", path.display()),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os(env_var) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("{env_var} points to missing file '{}'", path.display()),
            });
        }
        return Ok(path);
    }
    for name in exe_names {
        if let Some(found) = find_in_path(name) {
            return Ok(found);
        }
    }
    #[cfg(windows)]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let winget_links = PathBuf::from(local_app_data)
            .join("Microsoft")
            .join("WinGet")
            .join("Links");
        for name in exe_names {
            let candidate = winget_links.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for candidate_str in extra_paths {
        let candidate = PathBuf::from(candidate_str);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(DebugError::NotSupported {
        message: missing_message.to_string(),
    })
}

pub async fn run_cli_raw(
    exe_path: &PathBuf,
    args: &[String],
    timeout_ms: u32,
    tool_label: &str,
    accepted_exit_codes: &[i32],
) -> Result<Vec<u8>> {
    let mut cmd = Command::new(exe_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("Failed to start {tool_label} '{}': {e}", exe_path.display()),
    })?;

    let output = tokio::time::timeout(
        Duration::from_millis(u64::from(timeout_ms)),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| DebugError::Timeout)?
    .map_err(|e| DebugError::Target {
        message: format!("{tool_label} execution failed: {e}"),
    })?;

    if output.stdout.len() > DEFAULT_MAX_OUTPUT_BYTES {
        return Err(DebugError::Target {
            message: format!(
                "{tool_label} output exceeded {DEFAULT_MAX_OUTPUT_BYTES} byte limit ({} bytes)",
                output.stdout.len()
            ),
        });
    }

    let ok_status = output.status.success()
        || output
            .status
            .code()
            .is_some_and(|code| accepted_exit_codes.contains(&code));

    if !ok_status {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(DebugError::Target {
            message: format!(
                "{tool_label} failed with status {}: {}",
                output.status,
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                }
            ),
        });
    }

    Ok(output.stdout)
}

pub async fn run_cli_text(
    exe_path: &PathBuf,
    args: &[String],
    timeout_ms: u32,
    tool_label: &str,
    accepted_exit_codes: &[i32],
) -> Result<String> {
    let bytes = run_cli_raw(exe_path, args, timeout_ms, tool_label, accepted_exit_codes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub async fn run_cli_json(
    exe_path: &PathBuf,
    args: &[String],
    timeout_ms: u32,
    tool_label: &str,
    accepted_exit_codes: &[i32],
) -> Result<Value> {
    let bytes = run_cli_raw(exe_path, args, timeout_ms, tool_label, accepted_exit_codes).await?;
    serde_json::from_slice(&bytes).map_err(|e| {
        let preview = String::from_utf8_lossy(&bytes);
        DebugError::Target {
            message: format!(
                "Invalid JSON from {tool_label} ({e}): {}",
                preview.chars().take(400).collect::<String>().trim()
            ),
        }
    })
}

pub fn resolve_python_executable(
    explicit: Option<PathBuf>,
    env_var: &str,
    uv_tool_name: &str,
    tool_label: &str,
    missing_message: &str,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "{tool_label} Python interpreter not found at explicit path: {}",
                path.display()
            ),
        });
    }

    if let Some(env_path) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "{env_var} points to missing Python interpreter: {}",
                path.display()
            ),
        });
    }

    let mut candidates = Vec::new();
    #[cfg(windows)]
    {
        for var in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                candidates.push(
                    PathBuf::from(base)
                        .join("uv")
                        .join("tools")
                        .join(uv_tool_name)
                        .join("Scripts")
                        .join("python.exe"),
                );
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            candidates.push(
                PathBuf::from(home)
                    .join("AppData")
                    .join("Roaming")
                    .join("uv")
                    .join("tools")
                    .join(uv_tool_name)
                    .join("Scripts")
                    .join("python.exe"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            let bin_dir = PathBuf::from(data_home)
                .join("uv")
                .join("tools")
                .join(uv_tool_name)
                .join("bin");
            candidates.push(bin_dir.join("python"));
            candidates.push(bin_dir.join("python3"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let bin_dir = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("uv")
                .join("tools")
                .join(uv_tool_name)
                .join("bin");
            candidates.push(bin_dir.join("python"));
            candidates.push(bin_dir.join("python3"));
        }
    }

    if let Some(found) = candidates.into_iter().find(|path| path.is_file()) {
        return Ok(found);
    }

    let path_names: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };
    for name in path_names {
        if let Some(candidate) = find_in_path(name) {
            if cfg!(windows)
                && candidate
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
        message: missing_message.to_string(),
    })
}

pub async fn run_python_worker(
    python_path: &PathBuf,
    worker_source: &str,
    worker_filename: &str,
    request: &Value,
    timeout_ms: u32,
    tool_label: &str,
) -> Result<Value> {
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let bootstrap = "import json,sys\np=json.loads(sys.stdin.readline())\nns={'__name__':'__main__','__file__':sys.argv[1],'UMBRA_REQUEST':p['request']}\nexec(compile(p['source'],sys.argv[1],'exec'),ns)";
    let mut cmd = Command::new(python_path);
    cmd.args(["-I", "-u", "-c", bootstrap, worker_filename])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("Failed to spawn {tool_label} Python worker: {e}"),
    })?;

    let envelope = serde_json::json!({
        "source": worker_source,
        "request": request,
    });
    let mut line = serde_json::to_vec(&envelope).map_err(|e| DebugError::Target {
        message: format!("Failed to serialize {tool_label} worker request: {e}"),
    })?;
    line.push(b'\n');

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(&line).await {
            return Err(DebugError::Target {
                message: format!("Failed to write request to {tool_label} worker: {e}"),
            });
        }
        let _ = stdin.flush().await;
    }

    let output = tokio::time::timeout(
        Duration::from_millis(u64::from(timeout_ms)),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| DebugError::Timeout)?
    .map_err(|e| DebugError::Target {
        message: format!("{tool_label} worker execution failed: {e}"),
    })?;

    if output.stdout.len() > DEFAULT_MAX_OUTPUT_BYTES {
        return Err(DebugError::Target {
            message: format!(
                "{tool_label} output exceeded {DEFAULT_MAX_OUTPUT_BYTES} byte limit ({} bytes)",
                output.stdout.len()
            ),
        });
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let parsed_stdout = stdout_str
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| serde_json::from_str::<Value>(line).ok());

    if let Some(val) = parsed_stdout {
        if val.get("ok").and_then(Value::as_bool) == Some(false) {
            return map_worker_response(val);
        }
        if output.status.success() {
            return Ok(val);
        }
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(DebugError::Target {
        message: format!(
            "{tool_label} worker failed with status {}: {}",
            output.status,
            if stderr.trim().is_empty() {
                stdout_str.trim()
            } else {
                stderr.trim()
            }
        ),
    })
}

fn map_worker_response(val: Value) -> Result<Value> {
    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let kind = val
            .get("error_kind")
            .and_then(Value::as_str)
            .unwrap_or("target");
        let msg = val
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("Worker reported failure")
            .to_string();
        return Err(match kind {
            "not_supported" => DebugError::NotSupported { message: msg },
            "invalid_argument" => DebugError::InvalidParameter { message: msg },
            _ => DebugError::Target { message: msg },
        });
    }
    Ok(val)
}

pub struct PersistentPythonWorker {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    stderr_buf: std::sync::Arc<tokio::sync::Mutex<String>>,
    healthy: bool,
}

impl PersistentPythonWorker {
    pub fn is_healthy(&self) -> bool {
        self.healthy
    }
    pub async fn spawn(
        python_path: &PathBuf,
        extra_env: &[(&str, String)],
        worker_source: &str,
        worker_filename: &str,
        init_request: &Value,
        timeout_ms: u32,
        tool_label: &str,
    ) -> Result<(Self, Value)> {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::Mutex;

        let bootstrap = "import json,sys\np=json.loads(sys.stdin.readline())\nns={'__name__':'__main__','__file__':sys.argv[1],'UMBRA_INIT':p['init']}\nexec(compile(p['source'],sys.argv[1],'exec'),ns)";
        let mut cmd = Command::new(python_path);
        cmd.args(["-I", "-u", "-c", bootstrap, worker_filename])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| DebugError::Target {
            message: format!("Failed to spawn {tool_label} Python worker: {e}"),
        })?;

        let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
            message: format!("Failed to acquire stdin for {tool_label} worker"),
        })?;
        let stdout_pipe = child.stdout.take().ok_or_else(|| DebugError::Target {
            message: format!("Failed to acquire stdout for {tool_label} worker"),
        })?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| DebugError::Target {
            message: format!("Failed to acquire stderr for {tool_label} worker"),
        })?;

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_clone = Arc::clone(&stderr_buf);
        tokio::spawn(async move {
            let mut reader = stderr_pipe;
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&chunk[..n]);
                        let mut guard = stderr_clone.lock().await;
                        guard.push_str(&text);
                        if guard.len() > 32 * 1024 {
                            let excess = guard.len() - 32 * 1024;
                            let drain_to = guard
                                .char_indices()
                                .find(|&(i, _)| i >= excess)
                                .map(|(i, _)| i)
                                .unwrap_or(guard.len());
                            guard.drain(..drain_to);
                        }
                    }
                }
            }
        });

        let envelope = serde_json::json!({
            "source": worker_source,
            "init": init_request,
        });
        let mut line = serde_json::to_vec(&envelope).map_err(|e| DebugError::Target {
            message: format!("Failed to serialize {tool_label} init request: {e}"),
        })?;
        line.push(b'\n');

        stdin
            .write_all(&line)
            .await
            .map_err(|e| DebugError::Target {
                message: format!("Failed to write init request to {tool_label} worker: {e}"),
            })?;
        stdin.flush().await.map_err(|e| DebugError::Target {
            message: format!("Failed to flush init request to {tool_label} worker: {e}"),
        })?;

        let mut worker = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout_pipe),
            stderr_buf,
            healthy: true,
        };

        match worker.read_response_line(timeout_ms, tool_label).await {
            Ok(val) => {
                let mapped = map_worker_response(val)?;
                Ok((worker, mapped))
            }
            Err(err) => {
                let _ = worker.child.kill().await;
                Err(err)
            }
        }
    }

    async fn read_response_line(&mut self, timeout_ms: u32, tool_label: &str) -> Result<Value> {
        use tokio::io::AsyncBufReadExt;

        let read_fut = async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = self
                    .stdout
                    .read_line(&mut line)
                    .await
                    .map_err(|e| DebugError::Target {
                        message: format!("Failed reading from {tool_label} worker: {e}"),
                    })?;
                if n == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let stderr_tail = self.stderr_buf.lock().await.trim().to_string();
                    return Err(DebugError::Target {
                        message: if stderr_tail.is_empty() {
                            format!("{tool_label} worker exited unexpectedly")
                        } else {
                            format!("{tool_label} worker exited unexpectedly: {stderr_tail}")
                        },
                    });
                }
                if line.len() > DEFAULT_MAX_OUTPUT_BYTES {
                    return Err(DebugError::Target {
                        message: format!(
                            "{tool_label} worker response exceeded {DEFAULT_MAX_OUTPUT_BYTES} byte limit"
                        ),
                    });
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return serde_json::from_str::<Value>(trimmed).map_err(|e| DebugError::Target {
                    message: format!(
                        "Invalid JSON from {tool_label} worker ({e}): {}",
                        trimmed.chars().take(400).collect::<String>()
                    ),
                });
            }
        };

        match tokio::time::timeout(Duration::from_millis(u64::from(timeout_ms)), read_fut).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => {
                self.healthy = false;
                Err(err)
            }
            Err(_) => {
                self.healthy = false;
                Err(DebugError::Timeout)
            }
        }
    }

    pub async fn request(
        &mut self,
        request: &Value,
        timeout_ms: u32,
        tool_label: &str,
    ) -> Result<Value> {
        use tokio::io::AsyncWriteExt;

        let mut payload = serde_json::to_vec(request).map_err(|e| DebugError::Target {
            message: format!("Failed to serialize {tool_label} request: {e}"),
        })?;
        payload.push(b'\n');

        if let Err(e) = self.stdin.write_all(&payload).await {
            self.healthy = false;
            return Err(DebugError::Target {
                message: format!("Failed to write request to {tool_label} worker: {e}"),
            });
        }
        if let Err(e) = self.stdin.flush().await {
            self.healthy = false;
            return Err(DebugError::Target {
                message: format!("Failed to flush request to {tool_label} worker: {e}"),
            });
        }

        let raw = self.read_response_line(timeout_ms, tool_label).await?;
        map_worker_response(raw)
    }

    pub async fn shutdown(mut self, timeout_ms: u32) {
        use tokio::io::AsyncWriteExt;

        let _ = self.stdin.write_all(b"{\"op\":\"__shutdown__\"}\n").await;
        let _ = self.stdin.flush().await;
        drop(self.stdin);
        let wait_ms = u64::from(timeout_ms.min(5_000));
        if tokio::time::timeout(Duration::from_millis(wait_ms), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
        }
    }
}
