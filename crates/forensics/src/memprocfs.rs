use crate::catalogue::{
    MemProcFsInfoArgs, MemProcFsModulesArgs, MemProcFsProcessesArgs, MemProcFsReadMemoryArgs,
    MemProcFsVfsListArgs, MemProcFsVfsReadArgs, MAX_PAGE_LIMIT, MAX_READ_BYTES, MAX_TIMEOUT_MS,
    MAX_VFS_LIMIT,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_memprocfs_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("memprocfs_worker.py");
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERR_BYTES: usize = 32 * 1024;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

pub fn resolve_python_env(
    explicit: Option<&str>,
    env_var: &str,
    uv_tool_dir: &str,
    label: &str,
) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "{label} Python executable not found at '{}'",
                    path.display()
                ),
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
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let uv_py = PathBuf::from(appdata)
            .join("uv")
            .join("tools")
            .join(uv_tool_dir)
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
            .join(uv_tool_dir)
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
        message: format!("No Python runtime found for {label}; set {env_var} or pass python_path"),
    })
}

pub fn validate_timeout_ms(timeout_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={MAX_TIMEOUT_MS}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(u64::from(timeout_ms)))
}

fn validate_extra_args(extra: &[String]) -> Result<()> {
    for arg in extra {
        let lower = arg.trim().to_ascii_lowercase();
        if lower == "-mount"
            || lower.starts_with("-mount=")
            || lower == "-pythonexec"
            || lower == "-remote"
        {
            return Err(DebugError::InvalidParameter {
                message: format!("disallowed MemProcFS flag '{arg}' under read-only MCP operation"),
            });
        }
    }
    Ok(())
}

fn validate_source(
    dump_path: Option<&str>,
    device: Option<&str>,
    require_source: bool,
) -> Result<(Option<String>, Option<String>)> {
    let clean_dump = dump_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_dev = device
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match (&clean_dump, &clean_dev) {
        (Some(_), Some(_)) => {
            return Err(DebugError::InvalidParameter {
                message: "specify either dump_path or device, not both".to_string(),
            });
        }
        (None, None) if require_source => {
            return Err(DebugError::InvalidParameter {
                message: "either dump_path or device must be specified".to_string(),
            });
        }
        _ => {}
    }
    if let Some(ref d) = clean_dump {
        if !Path::new(d).is_file() {
            return Err(DebugError::InvalidParameter {
                message: format!("dump_path does not exist: '{d}'"),
            });
        }
    }
    Ok((clean_dump, clean_dev))
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = n.min(limit - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    buf
}

pub async fn run_python_worker(
    python: &Path,
    script: &str,
    bootstrap: &str,
    payload: Value,
    timeout: Duration,
    label: &str,
) -> Result<Value> {
    let mut cmd = Command::new(python);
    cmd.args(["-u", "-c", bootstrap])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!(
            "failed to spawn {label} Python worker '{}': {e}",
            python.display()
        ),
    })?;
    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
        message: format!("missing {label} worker stdin pipe"),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: format!("missing {label} worker stdout pipe"),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: format!("missing {label} worker stderr pipe"),
    })?;

    let script_line = serde_json::to_string(script).map_err(|e| DebugError::Target {
        message: format!("failed to encode {label} worker script: {e}"),
    })?;
    let req_line = serde_json::to_string(&payload).map_err(|e| DebugError::Target {
        message: format!("failed to encode {label} request: {e}"),
    })?;
    let body = format!("{script_line}\n{req_line}\n");
    stdin
        .write_all(body.as_bytes())
        .await
        .map_err(|e| DebugError::Target {
            message: format!("failed sending request to {label} worker: {e}"),
        })?;
    let _ = stdin.shutdown().await;
    drop(stdin);

    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_ERR_BYTES));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for {label} worker: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DebugError::Timeout);
        }
    };

    let out_bytes = stdout_task.await.unwrap_or_default();
    let err_bytes = stderr_task.await.unwrap_or_default();
    let out_str = String::from_utf8_lossy(&out_bytes);
    let last_line = out_str
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or("");
    if last_line.is_empty() {
        let err_str = String::from_utf8_lossy(&err_bytes);
        return Err(DebugError::Target {
            message: format!(
                "{label} worker exited ({}) with empty output: {}",
                status.code().unwrap_or(-1),
                err_str.trim()
            ),
        });
    }

    let envelope: Value = serde_json::from_str(last_line).map_err(|e| DebugError::Target {
        message: format!("invalid JSON from {label} worker: {e}"),
    })?;
    if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(envelope.get("result").cloned().unwrap_or(Value::Null));
    }
    let code = envelope
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("BACKEND_ERROR");
    let message = envelope
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown worker failure")
        .to_string();
    Err(match code {
        "NOT_SUPPORTED" => DebugError::NotSupported { message },
        "INVALID_ARGUMENT" => DebugError::InvalidParameter { message },
        _ => DebugError::Target { message },
    })
}

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: MemProcFsInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.info arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), false)?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "info",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

async fn handle_processes(arguments: Value) -> Result<Value> {
    let args: MemProcFsProcessesArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.processes arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), true)?;
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "processes",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
            "filter": args.filter,
            "include_terminated": args.include_terminated,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

async fn handle_modules(arguments: Value) -> Result<Value> {
    let args: MemProcFsModulesArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.modules arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), true)?;
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "modules",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
            "pid": args.pid,
            "filter": args.filter,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

async fn handle_read_memory(arguments: Value) -> Result<Value> {
    let args: MemProcFsReadMemoryArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.read_memory arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), true)?;
    if args.size == 0 || args.size > MAX_READ_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "size must be within 1..={MAX_READ_BYTES}, got {}",
                args.size
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "read_memory",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
            "pid": args.pid,
            "address": args.address.0,
            "size": args.size,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

async fn handle_vfs_list(arguments: Value) -> Result<Value> {
    let args: MemProcFsVfsListArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.vfs_list arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), true)?;
    if args.limit == 0 || args.limit > MAX_VFS_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_VFS_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "vfs_list",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
            "path": args.path,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

async fn handle_vfs_read(arguments: Value) -> Result<Value> {
    let args: MemProcFsVfsReadArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.memprocfs.vfs_read arguments: {e}"),
        })?;
    validate_extra_args(&args.extra_args)?;
    let (dump, dev) = validate_source(args.dump_path.as_deref(), args.device.as_deref(), true)?;
    if args.size == 0 || args.size > MAX_READ_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "size must be within 1..={MAX_READ_BYTES}, got {}",
                args.size
            ),
        });
    }
    if args.encoding != "utf8" && args.encoding != "hex" {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported encoding '{}' (expected utf8 or hex)",
                args.encoding
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_MEMPROCFS_PYTHON",
        "memprocfs",
        "forensics.memprocfs",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "vfs_read",
            "dump_path": dump,
            "device": dev,
            "extra_args": args.extra_args,
            "path": args.path,
            "offset": args.offset,
            "size": args.size,
            "encoding": args.encoding,
        }),
        timeout,
        "forensics.memprocfs",
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "processes" => handle_processes(arguments).await,
        "modules" => handle_modules(arguments).await,
        "read_memory" => handle_read_memory(arguments).await,
        "vfs_list" => handle_vfs_list(arguments).await,
        "vfs_read" => handle_vfs_read(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown forensics.memprocfs operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_python_source_xor_and_mount_flag_guard() {
        let err = resolve_python_env(
            Some("Z:\\missing\\python.exe"),
            "UMBRA_MEMPROCFS_PYTHON",
            "memprocfs",
            "forensics.memprocfs",
        )
        .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err_flag = dispatch(
                "info",
                json!({
                    "extra_args": ["-mount", "M:"]
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_flag, DebugError::InvalidParameter { .. }));

            let err_src = dispatch(
                "processes",
                json!({
                    "dump_path": "a.dmp",
                    "device": "pmem"
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_src, DebugError::InvalidParameter { .. }));
        });
    }
}
