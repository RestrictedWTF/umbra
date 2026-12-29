use crate::catalogue::{DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_solver_worker.py', 'exec'))";
const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 32 * 1024;
const CLEANUP_GRACE_MS: u64 = 5_000;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum IntArg {
    Signed(i64),
    Unsigned(u64),
    Text(String),
}

impl IntArg {
    pub fn to_canonical_string(&self, label: &str) -> Result<String> {
        match self {
            Self::Signed(v) => Ok(v.to_string()),
            Self::Unsigned(v) => Ok(v.to_string()),
            Self::Text(raw) => parse_int_string(raw, label),
        }
    }

    pub fn to_i128(&self, label: &str) -> Result<i128> {
        let canonical = self.to_canonical_string(label)?;
        canonical
            .parse::<i128>()
            .map_err(|_| DebugError::InvalidParameter {
                message: format!("{label} '{canonical}' exceeds 128-bit signed integer range"),
            })
    }
}

pub fn parse_int_string(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} integer string must not be empty"),
        });
    }
    let (neg, digits_part) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, trimmed)
    };
    if digits_part.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} integer string '{raw}' is invalid"),
        });
    }
    if let Some(hex_body) = digits_part
        .strip_prefix("0x")
        .or_else(|| digits_part.strip_prefix("0X"))
    {
        if hex_body.is_empty() || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DebugError::InvalidParameter {
                message: format!("{label} hex integer '{raw}' is invalid"),
            });
        }
        let sign = if neg { "-" } else { "" };
        return Ok(format!("{sign}0x{hex_body}"));
    }
    if !digits_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} integer '{raw}' must be decimal or 0x-hex"),
        });
    }
    let normalized = digits_part.trim_start_matches('0');
    if normalized.is_empty() {
        return Ok("0".to_string());
    }
    let sign = if neg { "-" } else { "" };
    Ok(format!("{sign}{normalized}"))
}

pub fn validate_timeout_ms(timeout_ms: Option<u32>) -> Result<u32> {
    let val = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if val == 0 || val > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"),
        });
    }
    Ok(val)
}

pub fn validate_non_empty_no_nul(raw: &str, label: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must not contain NUL bytes"),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must not be empty"),
        });
    }
    Ok(trimmed.to_string())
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

pub fn resolve_solver_python(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "python_path must not contain NUL bytes".to_string(),
            });
        }
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("Solver Python executable not found at '{}'", path.display()),
            });
        }
        return Ok(path);
    }

    if let Some(raw) = std::env::var_os("UMBRA_SOLVER_PYTHON") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            if !path.is_file() {
                return Err(DebugError::NotSupported {
                    message: format!(
                        "UMBRA_SOLVER_PYTHON points to missing file '{}'",
                        path.display()
                    ),
                });
            }
            return Ok(path);
        }
    }

    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let uv_python = PathBuf::from(appdata)
            .join("uv")
            .join("tools")
            .join("umbra-solver")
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
            .join("umbra-solver")
            .join("bin")
            .join("python");
        if uv_python.is_file() {
            return Ok(uv_python);
        }
    }

    let fallback = if cfg!(windows) {
        ["python.exe", "python3.exe"].as_slice()
    } else {
        ["python3", "python"].as_slice()
    };
    for name in fallback {
        if let Some(path) = find_in_path(name) {
            return Ok(path);
        }
    }

    Err(DebugError::NotSupported {
        message: "Solver Python environment not found. Provision the `umbra-solver` uv tool environment or set UMBRA_SOLVER_PYTHON.".to_string(),
    })
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
    Ok(out)
}

pub async fn run_python_worker(
    explicit_python: Option<&str>,
    script_source: &str,
    request: Value,
    timeout_ms: u32,
) -> Result<Value> {
    let python = resolve_solver_python(explicit_python)?;
    let script_line = serde_json::to_string(script_source)?;
    let req_line = serde_json::to_string(&request)?;

    let mut cmd = Command::new(&python);
    cmd.args(["-u", "-c", WORKER_BOOTSTRAP])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("Failed to spawn solver worker '{}': {e}", python.display()),
    })?;

    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
        message: "Solver worker stdin pipe unavailable".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "Solver worker stdout pipe unavailable".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "Solver worker stderr pipe unavailable".to_string(),
    })?;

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
        return Err(DebugError::Target {
            message: format!("Failed to send request to solver worker: {e}"),
        });
    }

    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_STDOUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_STDERR_BYTES));
    let wall = Duration::from_millis(u64::from(timeout_ms).saturating_add(CLEANUP_GRACE_MS));

    let status = match time::timeout(wall, child.wait()).await {
        Ok(res) => res?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DebugError::Timeout);
        }
    };

    let raw_out = stdout_task.await.unwrap_or_else(|_| Ok(Vec::new()))?;
    let raw_err = stderr_task.await.unwrap_or_else(|_| Ok(Vec::new()))?;
    let stdout_str = String::from_utf8_lossy(&raw_out);
    let stderr_str = String::from_utf8_lossy(&raw_err).trim().to_string();

    if let Some(last_line) = stdout_str
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(last_line) {
            if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
            }
            if parsed.get("ok").and_then(Value::as_bool) == Some(false) {
                let code = parsed
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("EXECUTION_FAILED");
                let message = parsed
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Solver worker returned an error")
                    .to_string();
                return Err(match code {
                    "INVALID_PARAMETER" => DebugError::InvalidParameter { message },
                    "NOT_SUPPORTED" => DebugError::NotSupported { message },
                    "TIMEOUT" => DebugError::Timeout,
                    _ => DebugError::Target { message },
                });
            }
        }
    }

    let detail = if !stderr_str.is_empty() {
        stderr_str
    } else if !stdout_str.trim().is_empty() {
        stdout_str.trim().to_string()
    } else {
        format!("exit status {status}")
    };
    Err(DebugError::Target {
        message: format!("Solver worker failed unexpectedly ({detail})"),
    })
}
