use crate::catalogue::{
    QbdiCallArg, QbdiCoverageArgs, QbdiInfoArgs, QbdiMemoryRegion, QbdiTraceExportArgs,
    QbdiTraceShellcodeArgs, MAX_QBDI_CALL_ARGS, MAX_QBDI_CODE_BYTES, MAX_QBDI_COVERAGE_BLOCK_LIMIT,
    MAX_QBDI_COVERAGE_MAX_BLOCKS, MAX_QBDI_EXPORT_INSTRUCTIONS, MAX_QBDI_INFO_TIMEOUT_MS,
    MAX_QBDI_MEMORY_LIMIT, MAX_QBDI_MEMORY_REGIONS, MAX_QBDI_MEMORY_REGION_BYTES,
    MAX_QBDI_SHELLCODE_INSTRUCTIONS, MAX_QBDI_STACK, MAX_QBDI_TIMEOUT_MS, MAX_QBDI_TRACE_LIMIT,
    MIN_QBDI_STACK,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_qbdi_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("qbdi_worker.py");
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

pub fn resolve_qbdi_python(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("QBDI Python executable not found at '{}'", path.display()),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_QBDI_PYTHON") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_QBDI_PYTHON points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let uv_py = PathBuf::from(appdata)
            .join("uv")
            .join("tools")
            .join("pyqbdi")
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
            .join("pyqbdi")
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
        message: "No Python runtime found for instrumentation.qbdi; set UMBRA_QBDI_PYTHON or install PyQBDI".to_string(),
    })
}

fn validate_timeout_ms(timeout_ms: u32, max_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > max_ms {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={max_ms}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(u64::from(timeout_ms)))
}

fn validate_stack_size(stack_size: usize) -> Result<()> {
    if !(MIN_QBDI_STACK..=MAX_QBDI_STACK).contains(&stack_size) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "stack_size must be within {MIN_QBDI_STACK}..={MAX_QBDI_STACK}, got {stack_size}"
            ),
        });
    }
    Ok(())
}

fn validate_and_serialize_regions(
    regions: &[QbdiMemoryRegion],
) -> Result<(Vec<Value>, HashSet<String>)> {
    if regions.len() > MAX_QBDI_MEMORY_REGIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "at most {MAX_QBDI_MEMORY_REGIONS} memory regions/buffers are allowed, got {}",
                regions.len()
            ),
        });
    }
    let mut names = HashSet::new();
    let mut serialized = Vec::with_capacity(regions.len());
    for reg in regions {
        let name = reg.name.trim();
        if name.is_empty() {
            return Err(DebugError::InvalidParameter {
                message: "memory region name cannot be empty".to_string(),
            });
        }
        if !names.insert(name.to_string()) {
            return Err(DebugError::InvalidParameter {
                message: format!("duplicate memory region name '{name}'"),
            });
        }
        let data = reg.data.as_deref().unwrap_or(&[]);
        let target_size = reg.size.unwrap_or_else(|| data.len().max(1));
        if target_size == 0 || target_size > MAX_QBDI_MEMORY_REGION_BYTES {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "region '{name}' size must be within 1..={MAX_QBDI_MEMORY_REGION_BYTES}, got {target_size}"
                ),
            });
        }
        if data.len() > target_size {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "region '{name}' data length ({}) exceeds region size ({target_size})",
                    data.len()
                ),
            });
        }
        let data_hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        serialized.push(json!({
            "name": name,
            "data_hex": data_hex,
            "size": target_size,
            "writable": reg.writable,
        }));
    }
    Ok((serialized, names))
}

fn validate_and_serialize_args(
    args: &[QbdiCallArg],
    buffer_names: &HashSet<String>,
) -> Result<Vec<Value>> {
    if args.len() > MAX_QBDI_CALL_ARGS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "at most {MAX_QBDI_CALL_ARGS} call arguments are supported, got {}",
                args.len()
            ),
        });
    }
    let mut serialized = Vec::with_capacity(args.len());
    for (idx, arg) in args.iter().enumerate() {
        match (
            arg.value,
            arg.buffer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(addr), None) => {
                if arg.offset.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("args[{idx}] cannot set offset alongside immediate value"),
                    });
                }
                serialized.push(json!({ "value": addr.0 }));
            }
            (None, Some(buf_name)) => {
                if !buffer_names.contains(buf_name) {
                    return Err(DebugError::InvalidParameter {
                        message: format!("args[{idx}] references unknown buffer '{buf_name}'"),
                    });
                }
                serialized.push(json!({
                    "buffer": buf_name,
                    "offset": arg.offset.unwrap_or(0),
                }));
            }
            (Some(_), Some(_)) => {
                return Err(DebugError::InvalidParameter {
                    message: format!("args[{idx}] must set either value or buffer, not both"),
                });
            }
            (None, None) => {
                return Err(DebugError::InvalidParameter {
                    message: format!("args[{idx}] must provide either value or buffer"),
                });
            }
        }
    }
    Ok(serialized)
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

async fn run_qbdi_worker(python: &Path, payload: Value, timeout: Duration) -> Result<Value> {
    let mut cmd = Command::new(python);
    cmd.args(["-u", "-c", WORKER_BOOTSTRAP])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!(
            "failed to spawn QBDI Python worker '{}': {e}",
            python.display()
        ),
    })?;
    let mut stdin = child.stdin.take().ok_or_else(|| DebugError::Target {
        message: "missing QBDI worker stdin pipe".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "missing QBDI worker stdout pipe".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "missing QBDI worker stderr pipe".to_string(),
    })?;

    let script_line = serde_json::to_string(WORKER_SCRIPT).map_err(|e| DebugError::Target {
        message: format!("failed to encode QBDI worker script: {e}"),
    })?;
    let req_line = serde_json::to_string(&payload).map_err(|e| DebugError::Target {
        message: format!("failed to encode QBDI request: {e}"),
    })?;
    let write_body = format!("{script_line}\n{req_line}\n");
    stdin
        .write_all(write_body.as_bytes())
        .await
        .map_err(|e| DebugError::Target {
            message: format!("failed sending request to QBDI worker: {e}"),
        })?;
    let _ = stdin.shutdown().await;
    drop(stdin);

    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_ERR_BYTES));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for QBDI worker: {e}"),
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
                "QBDI worker exited ({}) with empty output: {}",
                status.code().unwrap_or(-1),
                err_str.trim()
            ),
        });
    }

    let envelope: Value = serde_json::from_str(last_line).map_err(|e| DebugError::Target {
        message: format!("invalid JSON from QBDI worker: {e}"),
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
        .unwrap_or("unknown QBDI worker failure")
        .to_string();
    Err(match code {
        "NOT_SUPPORTED" => DebugError::NotSupported { message },
        "INVALID_ARGUMENT" => DebugError::InvalidParameter { message },
        _ => DebugError::Target { message },
    })
}

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: QbdiInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.qbdi.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms, MAX_QBDI_INFO_TIMEOUT_MS)?;
    let python = resolve_qbdi_python(args.python_path.as_deref())?;
    let mut result = run_qbdi_worker(&python, json!({ "op": "info" }), timeout).await?;
    result["python_path"] = json!(python.display().to_string());
    Ok(result)
}

async fn handle_trace_shellcode(arguments: Value) -> Result<Value> {
    let args: QbdiTraceShellcodeArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.qbdi.trace_shellcode arguments: {e}"),
        })?;
    if args.code.is_empty() || args.code.len() > MAX_QBDI_CODE_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "code must contain 1..={MAX_QBDI_CODE_BYTES} bytes, got {}",
                args.code.len()
            ),
        });
    }
    validate_stack_size(args.stack_size)?;
    if args.max_instructions == 0 || args.max_instructions > MAX_QBDI_SHELLCODE_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_instructions must be within 1..={MAX_QBDI_SHELLCODE_INSTRUCTIONS}, got {}",
                args.max_instructions
            ),
        });
    }
    if args.trace_limit == 0 || args.trace_limit > MAX_QBDI_TRACE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "trace_limit must be within 1..={MAX_QBDI_TRACE_LIMIT}, got {}",
                args.trace_limit
            ),
        });
    }
    if args.memory_limit == 0 || args.memory_limit > MAX_QBDI_MEMORY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "memory_limit must be within 1..={MAX_QBDI_MEMORY_LIMIT}, got {}",
                args.memory_limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms, MAX_QBDI_TIMEOUT_MS)?;
    let (regions_json, buffer_names) = validate_and_serialize_regions(&args.memory_regions)?;
    let args_json = validate_and_serialize_args(&args.args, &buffer_names)?;
    let regs_json: serde_json::Map<String, Value> = args
        .registers
        .into_iter()
        .map(|(k, v)| (k, json!(v.0)))
        .collect();
    let code_hex: String = args.code.iter().map(|b| format!("{b:02x}")).collect();
    let python = resolve_qbdi_python(args.python_path.as_deref())?;

    let payload = json!({
        "op": "trace_shellcode",
        "code_hex": code_hex,
        "args": args_json,
        "registers": Value::Object(regs_json),
        "memory_regions": regions_json,
        "stack_size": args.stack_size,
        "max_instructions": args.max_instructions,
        "trace_limit": args.trace_limit,
        "record_memory": args.record_memory,
        "memory_limit": args.memory_limit,
    });
    run_qbdi_worker(&python, payload, timeout).await
}

fn validate_library_and_target(
    library_path: &str,
    export_name: Option<&str>,
    rva: Option<models::Address>,
) -> Result<(PathBuf, Option<String>, Option<u64>)> {
    let lib = PathBuf::from(library_path.trim());
    if library_path.trim().is_empty() || !lib.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("library_path does not exist: '{}'", lib.display()),
        });
    }
    let export_clean = export_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match (&export_clean, rva) {
        (Some(_), Some(_)) | (None, None) => Err(DebugError::InvalidParameter {
            message: "provide exactly one of export_name or rva".to_string(),
        }),
        _ => Ok((lib, export_clean, rva.map(|a| a.0))),
    }
}

async fn handle_trace_export(arguments: Value) -> Result<Value> {
    let args: QbdiTraceExportArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.qbdi.trace_export arguments: {e}"),
        })?;
    let (lib, export_clean, rva_u64) =
        validate_library_and_target(&args.library_path, args.export_name.as_deref(), args.rva)?;
    validate_stack_size(args.stack_size)?;
    if args.max_instructions == 0 || args.max_instructions > MAX_QBDI_EXPORT_INSTRUCTIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_instructions must be within 1..={MAX_QBDI_EXPORT_INSTRUCTIONS}, got {}",
                args.max_instructions
            ),
        });
    }
    if args.trace_limit == 0 || args.trace_limit > MAX_QBDI_TRACE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "trace_limit must be within 1..={MAX_QBDI_TRACE_LIMIT}, got {}",
                args.trace_limit
            ),
        });
    }
    if args.memory_limit == 0 || args.memory_limit > MAX_QBDI_MEMORY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "memory_limit must be within 1..={MAX_QBDI_MEMORY_LIMIT}, got {}",
                args.memory_limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms, MAX_QBDI_TIMEOUT_MS)?;
    let (buffers_json, buffer_names) = validate_and_serialize_regions(&args.buffers)?;
    let args_json = validate_and_serialize_args(&args.args, &buffer_names)?;
    let python = resolve_qbdi_python(args.python_path.as_deref())?;

    let payload = json!({
        "op": "trace_export",
        "library_path": lib.display().to_string(),
        "export_name": export_clean,
        "rva": rva_u64,
        "args": args_json,
        "buffers": buffers_json,
        "module_only": args.module_only,
        "stack_size": args.stack_size,
        "max_instructions": args.max_instructions,
        "trace_limit": args.trace_limit,
        "record_memory": args.record_memory,
        "memory_limit": args.memory_limit,
    });
    run_qbdi_worker(&python, payload, timeout).await
}

async fn handle_coverage(arguments: Value) -> Result<Value> {
    let args: QbdiCoverageArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.qbdi.coverage arguments: {e}"),
        })?;
    let lib_raw = args
        .library_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_code = args.code.is_some();
    if has_code == lib_raw.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "provide exactly one of code or library_path".to_string(),
        });
    }
    validate_stack_size(args.stack_size)?;
    if args.max_blocks == 0 || args.max_blocks > MAX_QBDI_COVERAGE_MAX_BLOCKS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_blocks must be within 1..={MAX_QBDI_COVERAGE_MAX_BLOCKS}, got {}",
                args.max_blocks
            ),
        });
    }
    if args.block_limit == 0 || args.block_limit > MAX_QBDI_COVERAGE_BLOCK_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "block_limit must be within 1..={MAX_QBDI_COVERAGE_BLOCK_LIMIT}, got {}",
                args.block_limit
            ),
        });
    }
    let output_drcov = args
        .output_drcov_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref out_path) = output_drcov {
        if out_path.exists() && !args.overwrite {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_drcov_path '{}' already exists (pass overwrite=true to replace)",
                    out_path.display()
                ),
            });
        }
    }
    let timeout = validate_timeout_ms(args.timeout_ms, MAX_QBDI_TIMEOUT_MS)?;
    let (buffers_json, buffer_names) = validate_and_serialize_regions(&args.buffers)?;
    let args_json = validate_and_serialize_args(&args.args, &buffer_names)?;

    let mut payload = if let Some(ref code) = args.code {
        if code.is_empty() || code.len() > MAX_QBDI_CODE_BYTES {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "code must contain 1..={MAX_QBDI_CODE_BYTES} bytes, got {}",
                    code.len()
                ),
            });
        }
        let code_hex: String = code.iter().map(|b| format!("{b:02x}")).collect();
        let regs_json: serde_json::Map<String, Value> = args
            .registers
            .into_iter()
            .map(|(k, v)| (k, json!(v.0)))
            .collect();
        json!({
            "op": "coverage",
            "code_hex": code_hex,
            "registers": Value::Object(regs_json),
        })
    } else {
        let (lib, export_clean, rva_u64) = validate_library_and_target(
            lib_raw.expect("checked"),
            args.export_name.as_deref(),
            args.rva,
        )?;
        json!({
            "op": "coverage",
            "library_path": lib.display().to_string(),
            "export_name": export_clean,
            "rva": rva_u64,
        })
    };

    let python = resolve_qbdi_python(args.python_path.as_deref())?;
    let obj = payload.as_object_mut().expect("object payload");
    obj.insert("args".to_string(), Value::Array(args_json));
    obj.insert("buffers".to_string(), Value::Array(buffers_json));
    obj.insert("module_only".to_string(), json!(args.module_only));
    obj.insert("stack_size".to_string(), json!(args.stack_size));
    obj.insert("max_blocks".to_string(), json!(args.max_blocks));
    obj.insert("block_limit".to_string(), json!(args.block_limit));
    if let Some(ref out_path) = output_drcov {
        obj.insert(
            "output_drcov_path".to_string(),
            json!(out_path.display().to_string()),
        );
    }

    run_qbdi_worker(&python, payload, timeout).await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "trace_shellcode" => handle_trace_shellcode(arguments).await,
        "trace_export" => handle_trace_export(arguments).await,
        "coverage" => handle_coverage(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown instrumentation.qbdi operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_python_path_target_xor_and_overwrite_guard() {
        let err = resolve_qbdi_python(Some("Z:\\missing\\python.exe")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err_code = dispatch(
                "trace_shellcode",
                json!({
                    "code": ""
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_code, DebugError::InvalidParameter { .. }));

            let err_cov = dispatch(
                "coverage",
                json!({
                    "code": "c3",
                    "library_path": "kernel32.dll"
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_cov, DebugError::InvalidParameter { .. }));

            let temp_file =
                std::env::temp_dir().join(format!("umbra-qbdi-guard-{}.drcov", std::process::id()));
            std::fs::write(&temp_file, b"existing").unwrap();
            let err_overwrite = dispatch(
                "coverage",
                json!({
                    "code": "c3",
                    "output_drcov_path": temp_file.display().to_string(),
                    "overwrite": false
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&temp_file);
            assert!(matches!(err_overwrite, DebugError::InvalidParameter { .. }));
        });
    }
}
