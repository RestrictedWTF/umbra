use crate::binexport::{
    resolve_python_env, run_python_worker, validate_existing_file, validate_timeout_ms,
};
use crate::catalogue::{
    DiaphoraDiffArgs, DiaphoraExportArgs, DiaphoraInspectArgs, MAX_FUNCTIONS_LIMIT, MAX_PAGE_LIMIT,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_diaphora_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("diaphora_worker.py");
const ALLOWED_MATCH_TYPES: &[&str] = &["all", "best", "partial", "unreliable", "unmatched"];
const MAX_OUTPUT_BYTES: usize = 65_536;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn find_diaphora_script(root: &Path) -> Option<PathBuf> {
    if root.is_file()
        && root
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n == "diaphora.py")
            .unwrap_or(false)
    {
        return Some(root.to_path_buf());
    }
    if !root.is_dir() {
        return None;
    }
    let direct = root.join("diaphora.py");
    if direct.is_file() {
        return Some(direct);
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    subdirs.reverse();
    for sub in subdirs {
        let cand = sub.join("diaphora.py");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_diaphora_script(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if let Some(found) = find_diaphora_script(&p) {
            return Ok(found);
        }
        return Err(DebugError::NotSupported {
            message: format!("Diaphora diaphora.py not found under '{}'", p.display()),
        });
    }
    if let Some(raw) = std::env::var_os("UMBRA_DIAPHORA_DIR") {
        let p = PathBuf::from(raw);
        if let Some(found) = find_diaphora_script(&p) {
            return Ok(found);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "UMBRA_DIAPHORA_DIR '{}' does not contain diaphora.py",
                p.display()
            ),
        });
    }
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        roots.push(PathBuf::from(r"C:\Dev\diaphora"));
        roots.push(PathBuf::from(r"C:\Tools\diaphora"));
    }
    #[cfg(not(windows))]
    {
        roots.push(PathBuf::from("/opt/diaphora"));
        roots.push(PathBuf::from("/usr/local/share/diaphora"));
    }
    for root in roots {
        if let Some(found) = find_diaphora_script(&root) {
            return Ok(found);
        }
    }
    Err(DebugError::NotSupported {
        message:
            "Diaphora script (diaphora.py) not found; set UMBRA_DIAPHORA_DIR or pass diaphora_dir"
                .to_string(),
    })
}

fn validate_match_type(raw: &str) -> Result<()> {
    if !ALLOWED_MATCH_TYPES.contains(&raw) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported match_type '{raw}' (expected one of: {})",
                ALLOWED_MATCH_TYPES.join(", ")
            ),
        });
    }
    Ok(())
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

async fn run_diaphora_cli(
    python: &Path,
    script: &Path,
    primary: &Path,
    secondary: &Path,
    out_db: &Path,
    timeout: Duration,
) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(python);
    cmd.arg(script)
        .arg(primary)
        .arg(secondary)
        .arg("-o")
        .arg(out_db)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(parent) = script.parent() {
        cmd.current_dir(parent);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("failed to spawn diaphora.py '{}': {e}", script.display()),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "missing Diaphora stdout pipe".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "missing Diaphora stderr pipe".to_string(),
    })?;
    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_OUTPUT_BYTES));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for diaphora.py: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DebugError::Timeout);
        }
    };
    let out = String::from_utf8_lossy(&stdout_task.await.unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&stderr_task.await.unwrap_or_default()).into_owned();
    Ok((status.code().unwrap_or(-1), out, err))
}

async fn handle_export(arguments: Value) -> Result<Value> {
    let args: DiaphoraExportArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.diaphora.export arguments: {e}"),
        })?;
    let binary = validate_existing_file(&args.binary_path, "binary_path")?;
    let out_trimmed = args.output_path.trim();
    if out_trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "output_path cannot be empty".to_string(),
        });
    }
    let output = PathBuf::from(out_trimmed);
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
            let _ = args.diaphora_dir;
            return Err(DebugError::NotSupported {
                message: "headless IDA Diaphora export requires IDAPython script runner; use static.ida or backend='builtin'".to_string(),
            });
        }
        other => {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "unsupported diaphora backend '{other}' (expected auto, builtin, or ida)"
                ),
            });
        }
    }

    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.diaphora",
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
        "comparison.diaphora",
    )
    .await
}

async fn handle_diff(arguments: Value) -> Result<Value> {
    let args: DiaphoraDiffArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.diaphora.diff arguments: {e}"),
        })?;
    let primary = validate_existing_file(&args.primary_db, "primary_db")?;
    let secondary = validate_existing_file(&args.secondary_db, "secondary_db")?;
    validate_match_type(&args.match_type)?;
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let script = resolve_diaphora_script(args.diaphora_dir.as_deref())?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.diaphora",
    )?;

    let user_out = args
        .output_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref p) = user_out {
        if p.exists() && !args.overwrite {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_path '{}' already exists (pass overwrite=true to replace)",
                    p.display()
                ),
            });
        }
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| DebugError::Target {
                    message: format!(
                        "failed to create output directory '{}': {e}",
                        parent.display()
                    ),
                })?;
            }
        }
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_db = if user_out.is_none() {
        Some(std::env::temp_dir().join(format!(
            "umbra-diaphora-{}-{stamp}.diaphora",
            std::process::id()
        )))
    } else {
        None
    };
    let out_db = user_out.as_ref().or(temp_db.as_ref()).expect("db path");
    if out_db.exists() {
        let _ = fs::remove_file(out_db);
    }

    let cleanup = !args.keep_db && temp_db.is_some();
    let (exit_code, stdout, stderr) =
        match run_diaphora_cli(&python, &script, &primary, &secondary, out_db, timeout).await {
            Ok(res) => res,
            Err(err) => {
                if cleanup {
                    if let Some(ref p) = temp_db {
                        let _ = fs::remove_file(p);
                    }
                }
                return Err(err);
            }
        };

    if exit_code != 0 || !out_db.is_file() {
        if cleanup {
            if let Some(ref p) = temp_db {
                let _ = fs::remove_file(p);
            }
        }
        return Err(DebugError::Target {
            message: format!(
                "diaphora.py exited ({exit_code}): {}",
                format!("{stdout} {stderr}").trim()
            ),
        });
    }

    let inspected = run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "inspect",
            "diff_db": out_db.display().to_string(),
            "match_type": args.match_type,
            "min_ratio": args.min_ratio,
            "max_ratio": args.max_ratio,
            "name_filter": Value::Null,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "comparison.diaphora",
    )
    .await;

    if cleanup {
        if let Some(ref p) = temp_db {
            let _ = fs::remove_file(p);
        }
    }

    let mut result = inspected?;
    result["diaphora_script"] = json!(script.display().to_string());
    result["exit_code"] = json!(exit_code);
    result["db_retained"] = json!(!cleanup);
    if cleanup {
        result.as_object_mut().map(|m| m.remove("diff_db"));
    }
    Ok(result)
}

async fn handle_inspect(arguments: Value) -> Result<Value> {
    let args: DiaphoraInspectArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.diaphora.inspect arguments: {e}"),
        })?;
    let db = validate_existing_file(&args.diff_db, "diff_db")?;
    validate_match_type(&args.match_type)?;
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
        "comparison.diaphora",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "inspect",
            "diff_db": db.display().to_string(),
            "match_type": args.match_type,
            "min_ratio": args.min_ratio,
            "max_ratio": args.max_ratio,
            "name_filter": args.name_filter,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "comparison.diaphora",
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "export" => handle_export(arguments).await,
        "diff" => handle_diff(arguments).await,
        "inspect" => handle_inspect(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown comparison.diaphora operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_diaphora_dir_and_match_type() {
        let err = resolve_diaphora_script(Some("Z:\\missing\\diaphora")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp =
                std::env::temp_dir().join(format!("umbra-dia-check-{}.sqlite", std::process::id()));
            std::fs::write(&tmp, b"sqlite").unwrap();
            let err_mt = dispatch(
                "inspect",
                json!({
                    "diff_db": tmp.display().to_string(),
                    "match_type": "invalid_type"
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_mt, DebugError::InvalidParameter { .. }));
        });
    }
}
