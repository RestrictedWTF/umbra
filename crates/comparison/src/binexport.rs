use crate::catalogue::{
    BinExportExportArgs, BinExportFunctionCfgArgs, BinExportInspectArgs, MAX_CFG_BLOCKS,
    MAX_CFG_INSTRUCTIONS, MAX_FUNCTIONS_LIMIT, MAX_PAGE_LIMIT, MAX_TIMEOUT_MS,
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
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_binexport_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("binexport_worker.py");
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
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

pub fn validate_existing_file(path: &str, label: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} cannot be empty"),
        });
    }
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} does not exist: '{}'", p.display()),
        });
    }
    Ok(p)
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

async fn handle_export(arguments: Value) -> Result<Value> {
    let args: BinExportExportArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.binexport.export arguments: {e}"),
        })?;
    let binary = validate_existing_file(&args.binary_path, "binary_path")?;
    let output_trimmed = args.output_path.trim();
    if output_trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "output_path cannot be empty".to_string(),
        });
    }
    let output = PathBuf::from(output_trimmed);
    if output.exists() && !args.overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "output_path '{}' already exists (pass overwrite=true to replace)",
                output.display()
            ),
        });
    }
    if args.max_functions == 0 || args.max_functions > MAX_FUNCTIONS_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_functions must be within 1..={MAX_FUNCTIONS_LIMIT}, got {}",
                args.max_functions
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    match args.backend.as_str() {
        "auto" | "builtin" => {}
        "ida" => {
            if let Some(ref idat) = args.idat_path {
                if !Path::new(idat).is_file() {
                    return Err(DebugError::NotSupported {
                        message: format!("idat executable not found at '{idat}'"),
                    });
                }
            }
            return Err(DebugError::NotSupported {
                message: "headless IDA BinExport plugin invocation requires IDA BinExport plugin setup; use backend='builtin' or 'auto'".to_string(),
            });
        }
        "ghidra" => {
            if let Some(ref gdir) = args.ghidra_dir {
                if !Path::new(gdir).is_dir() {
                    return Err(DebugError::NotSupported {
                        message: format!("ghidra_dir not found at '{gdir}'"),
                    });
                }
            }
            return Err(DebugError::NotSupported {
                message: "headless Ghidra BinExport extension invocation requires BinExport_Ghidra extension; use backend='builtin' or 'auto'".to_string(),
            });
        }
        other => {
            return Err(DebugError::InvalidParameter {
                message: format!("unsupported binexport backend '{other}' (expected auto, builtin, ida, or ghidra)"),
            });
        }
    }

    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.binexport",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "export_builtin",
            "binary_path": binary.display().to_string(),
            "output_path": output.display().to_string(),
            "max_functions": args.max_functions,
        }),
        timeout,
        "comparison.binexport",
    )
    .await
}

async fn handle_inspect(arguments: Value) -> Result<Value> {
    let args: BinExportInspectArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.binexport.inspect arguments: {e}"),
        })?;
    let binexport_path = validate_existing_file(&args.binexport_path, "binexport_path")?;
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
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.binexport",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "inspect",
            "binexport_path": binexport_path.display().to_string(),
            "filter": args.filter,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "comparison.binexport",
    )
    .await
}

async fn handle_function_cfg(arguments: Value) -> Result<Value> {
    let args: BinExportFunctionCfgArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.binexport.function_cfg arguments: {e}"),
        })?;
    let binexport_path = validate_existing_file(&args.binexport_path, "binexport_path")?;
    let clean_name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if args.address.is_some() == clean_name.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "provide exactly one of address or name".to_string(),
        });
    }
    if args.max_blocks == 0 || args.max_blocks > MAX_CFG_BLOCKS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_blocks must be within 1..={MAX_CFG_BLOCKS}, got {}",
                args.max_blocks
            ),
        });
    }
    if args.max_instructions == 0 || args.max_instructions > MAX_CFG_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_instructions must be within 1..={MAX_CFG_INSTRUCTIONS}, got {}",
                args.max_instructions
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.binexport",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "function_cfg",
            "binexport_path": binexport_path.display().to_string(),
            "address": args.address.map(|a| a.0),
            "name": clean_name,
            "max_blocks": args.max_blocks,
            "max_instructions": args.max_instructions,
        }),
        timeout,
        "comparison.binexport",
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "export" => handle_export(arguments).await,
        "inspect" => handle_inspect(arguments).await,
        "function_cfg" => handle_function_cfg(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown comparison.binexport operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_python_overwrite_and_xor_constraints() {
        let err = resolve_python_env(
            Some("Z:\\definitely\\missing\\python.exe"),
            "UMBRA_BINEXPORT_PYTHON",
            "binexport",
            "comparison.binexport",
        )
        .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = std::env::temp_dir()
                .join(format!("umbra-be-guard-{}.BinExport", std::process::id()));
            std::fs::write(&tmp, b"dummy").unwrap();
            let err_ow = dispatch(
                "export",
                json!({
                    "binary_path": tmp.display().to_string(),
                    "output_path": tmp.display().to_string(),
                    "overwrite": false
                }),
            )
            .await
            .unwrap_err();
            let err_xor = dispatch(
                "function_cfg",
                json!({
                    "binexport_path": tmp.display().to_string()
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_ow, DebugError::InvalidParameter { .. }));
            assert!(matches!(err_xor, DebugError::InvalidParameter { .. }));
        });
    }
}
