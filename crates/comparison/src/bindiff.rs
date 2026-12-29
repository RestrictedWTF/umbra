use crate::binexport::{
    resolve_python_env, run_python_worker, validate_existing_file, validate_timeout_ms,
};
use crate::catalogue::{
    BinDiffDiffArgs, BinDiffFunctionDiffArgs, BinDiffInspectArgs, MAX_BINDIFF_BLOCKS,
    MAX_PAGE_LIMIT,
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
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_bindiff_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("bindiff_worker.py");
const MAX_OUTPUT_BYTES: usize = 65_536;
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

fn find_bindiff_under(root: &Path, exe_name: &str, depth: usize) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let direct = root.join(exe_name);
    if direct.is_file() {
        return Some(direct);
    }
    let bin_direct = root.join("bin").join(exe_name);
    if bin_direct.is_file() {
        return Some(bin_direct);
    }
    if depth == 0 {
        return None;
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if let Some(found) = find_bindiff_under(&dir, exe_name, depth - 1) {
            return Some(found);
        }
    }
    None
}

pub fn resolve_bindiff(explicit: Option<&str>) -> Result<PathBuf> {
    let exe_name = if cfg!(windows) {
        "bindiff.exe"
    } else {
        "bindiff"
    };
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("BinDiff executable not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os("UMBRA_BINDIFF_PATH") {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_BINDIFF_PATH points to missing file '{}'",
                    p.display()
                ),
            });
        }
        return Ok(p);
    }
    if let Some(found) = find_in_path(exe_name) {
        return Ok(found);
    }
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        roots.push(PathBuf::from(r"C:\Dev\bindiff"));
        roots.push(PathBuf::from(r"C:\Program Files\BinDiff"));
        roots.push(PathBuf::from(r"C:\Tools\bindiff"));
    }
    #[cfg(not(windows))]
    {
        roots.push(PathBuf::from("/opt/bindiff"));
        roots.push(PathBuf::from("/usr/local"));
    }
    for root in roots {
        if let Some(found) = find_bindiff_under(&root, exe_name, 3) {
            return Ok(found);
        }
    }
    Err(DebugError::NotSupported {
        message: "BinDiff CLI executable not found; set UMBRA_BINDIFF_PATH, pass bindiff_path, or install BinDiff".to_string(),
    })
}

fn create_temp_dir(prefix: &str) -> Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| DebugError::Target {
        message: format!("failed to create temp directory '{}': {e}", dir.display()),
    })?;
    Ok(dir)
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

async fn run_bindiff_cli(
    bindiff: &Path,
    primary: &Path,
    secondary: &Path,
    out_dir: &Path,
    timeout: Duration,
) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(bindiff);
    cmd.arg("--primary")
        .arg(primary)
        .arg("--secondary")
        .arg(secondary)
        .arg("--output_dir")
        .arg(out_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("failed to spawn BinDiff '{}': {e}", bindiff.display()),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "missing BinDiff stdout pipe".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "missing BinDiff stderr pipe".to_string(),
    })?;
    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_OUTPUT_BYTES));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for BinDiff: {e}"),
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

fn find_newest_bindiff_file(dir: &Path) -> Option<PathBuf> {
    let mut files: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("BinDiff"))
                    .unwrap_or(false)
        })
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    files.pop().map(|(_, p)| p)
}

async fn handle_diff(arguments: Value) -> Result<Value> {
    let args: BinDiffDiffArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.bindiff.diff arguments: {e}"),
        })?;
    let primary = validate_existing_file(&args.primary_path, "primary_path")?;
    let secondary = validate_existing_file(&args.secondary_path, "secondary_path")?;
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let bindiff = resolve_bindiff(args.bindiff_path.as_deref())?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.bindiff",
    )?;

    let user_dir = args
        .output_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let temp_dir = if let Some(ref d) = user_dir {
        fs::create_dir_all(d).map_err(|e| DebugError::Target {
            message: format!("failed to create output_dir '{}': {e}", d.display()),
        })?;
        None
    } else {
        Some(create_temp_dir("umbra-bindiff")?)
    };
    let out_dir = user_dir.as_ref().or(temp_dir.as_ref()).expect("dir");
    let cleanup = !args.keep_db && temp_dir.is_some();

    let (exit_code, stdout, stderr) =
        match run_bindiff_cli(&bindiff, &primary, &secondary, out_dir, timeout).await {
            Ok(res) => res,
            Err(err) => {
                if let Some(ref d) = temp_dir {
                    let _ = fs::remove_dir_all(d);
                }
                return Err(err);
            }
        };

    let Some(db_file) = find_newest_bindiff_file(out_dir) else {
        if let Some(ref d) = temp_dir {
            let _ = fs::remove_dir_all(d);
        }
        return Err(DebugError::Target {
            message: format!(
                "BinDiff exited ({exit_code}) without producing a .BinDiff file: {}",
                format!("{stdout} {stderr}").trim()
            ),
        });
    };

    let inspected = run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "inspect",
            "bindiff_path": db_file.display().to_string(),
            "min_similarity": args.min_similarity,
            "max_similarity": args.max_similarity,
            "only_changed": args.only_changed,
            "name_filter": Value::Null,
            "include_unmatched": args.include_unmatched,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "comparison.bindiff",
    )
    .await;

    if cleanup {
        if let Some(ref d) = temp_dir {
            let _ = fs::remove_dir_all(d);
        }
    }

    let mut result = inspected?;
    result["bindiff_cli_path"] = json!(bindiff.display().to_string());
    result["exit_code"] = json!(exit_code);
    result["db_retained"] = json!(!cleanup);
    if cleanup {
        result.as_object_mut().map(|m| m.remove("bindiff_path"));
    }
    Ok(result)
}

async fn handle_inspect(arguments: Value) -> Result<Value> {
    let args: BinDiffInspectArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.bindiff.inspect arguments: {e}"),
        })?;
    let db = validate_existing_file(&args.bindiff_path, "bindiff_path")?;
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
        "comparison.bindiff",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "inspect",
            "bindiff_path": db.display().to_string(),
            "min_similarity": args.min_similarity,
            "max_similarity": args.max_similarity,
            "only_changed": args.only_changed,
            "name_filter": args.name_filter,
            "include_unmatched": args.include_unmatched,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "comparison.bindiff",
    )
    .await
}

async fn handle_function_diff(arguments: Value) -> Result<Value> {
    let args: BinDiffFunctionDiffArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid comparison.bindiff.function_diff arguments: {e}"),
        })?;
    let db = validate_existing_file(&args.bindiff_path, "bindiff_path")?;
    if args.primary_address.is_none() && args.secondary_address.is_none() {
        return Err(DebugError::InvalidParameter {
            message: "provide primary_address, secondary_address, or both".to_string(),
        });
    }
    if args.max_blocks == 0 || args.max_blocks > MAX_BINDIFF_BLOCKS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_blocks must be within 1..={MAX_BINDIFF_BLOCKS}, got {}",
                args.max_blocks
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_BINEXPORT_PYTHON",
        "binexport",
        "comparison.bindiff",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "function_diff",
            "bindiff_path": db.display().to_string(),
            "primary_address": args.primary_address.map(|a| a.0),
            "secondary_address": args.secondary_address.map(|a| a.0),
            "max_blocks": args.max_blocks,
        }),
        timeout,
        "comparison.bindiff",
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "diff" => handle_diff(arguments).await,
        "inspect" => handle_inspect(arguments).await,
        "function_diff" => handle_function_diff(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown comparison.bindiff operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_bindiff_and_address_requirements() {
        let err = resolve_bindiff(Some("Z:\\missing\\bindiff.exe")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp =
                std::env::temp_dir().join(format!("umbra-bd-check-{}.BinDiff", std::process::id()));
            std::fs::write(&tmp, b"sqlite").unwrap();
            let err_fn = dispatch(
                "function_diff",
                json!({
                    "bindiff_path": tmp.display().to_string()
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_fn, DebugError::InvalidParameter { .. }));
        });
    }
}
