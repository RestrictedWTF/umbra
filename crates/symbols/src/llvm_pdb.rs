use crate::catalogue::{
    LlvmPdbDumpArgs, LlvmPdbExplainArgs, LlvmPdbExportStreamArgs, LlvmPdbPrettyArgs,
    MAX_OUTPUT_BYTES, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "llvm-pdbutil.exe"
    } else {
        "llvm-pdbutil"
    }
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

pub fn resolve_llvm_pdbutil(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("llvm-pdbutil executable not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os("UMBRA_LLVM_PDBUTIL") {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_LLVM_PDBUTIL points to missing file '{}'",
                    p.display()
                ),
            });
        }
        return Ok(p);
    }
    if let Some(found) = find_in_path(exe_name()) {
        return Ok(found);
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let scoop = PathBuf::from(profile)
                .join("scoop")
                .join("apps")
                .join("llvm")
                .join("current")
                .join("bin")
                .join("llvm-pdbutil.exe");
            if scoop.is_file() {
                return Ok(scoop);
            }
        }
        let sys_llvm = PathBuf::from(r"C:\Program Files\LLVM\bin\llvm-pdbutil.exe");
        if sys_llvm.is_file() {
            return Ok(sys_llvm);
        }
    }
    #[cfg(not(windows))]
    {
        for p in ["/usr/bin/llvm-pdbutil", "/usr/local/bin/llvm-pdbutil"] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    Err(DebugError::NotSupported {
        message: "llvm-pdbutil executable not found; set UMBRA_LLVM_PDBUTIL, add to PATH, or pass llvm_pdbutil_path".to_string(),
    })
}

fn validate_existing_pdb(path: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "pdb_path must be non-empty without NUL".to_string(),
        });
    }
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("PDB file not found: '{}'", p.display()),
        });
    }
    Ok(p)
}

fn validate_timeout_ms(timeout_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={MAX_TIMEOUT_MS}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(u64::from(timeout_ms)))
}

fn validate_max_bytes(max_bytes: usize) -> Result<usize> {
    if max_bytes == 0 || max_bytes > MAX_OUTPUT_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!("max_bytes must be within 1..={MAX_OUTPUT_BYTES}, got {max_bytes}"),
        });
    }
    Ok(max_bytes)
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = n.min(limit - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (buf, truncated)
}

struct CliResult {
    exit_code: i32,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

async fn run_llvm_pdbutil(
    exe: &Path,
    args: &[String],
    max_bytes: usize,
    timeout: Duration,
) -> Result<CliResult> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("failed to spawn '{}': {e}", exe.display()),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "missing llvm-pdbutil stdout pipe".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "missing llvm-pdbutil stderr pipe".to_string(),
    })?;

    let stdout_task = tokio::spawn(read_bounded(stdout, max_bytes));
    let stderr_task = tokio::spawn(read_bounded(stderr, 32_768));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for llvm-pdbutil: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DebugError::Timeout);
        }
    };
    let (out_bytes, stdout_truncated) = stdout_task.await.unwrap_or_default();
    let (err_bytes, stderr_truncated) = stderr_task.await.unwrap_or_default();
    Ok(CliResult {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        stdout_truncated,
        stderr_truncated,
    })
}

fn map_dump_section(section: &str) -> Option<&'static str> {
    match section.trim() {
        "summary" => Some("--summary"),
        "streams" => Some("--streams"),
        "stream_blocks" => Some("--stream-blocks"),
        "modules" => Some("--modules"),
        "files" => Some("--files"),
        "lines" => Some("-l"),
        "inlinees" => Some("--il"),
        "publics" => Some("--publics"),
        "globals" => Some("--globals"),
        "types" => Some("--types"),
        "ids" => Some("--ids"),
        "symbols" => Some("--symbols"),
        "section_headers" => Some("--section-headers"),
        "section_map" => Some("--section-map"),
        "section_contribs" => Some("--section-contribs"),
        "string_table" => Some("--string-table"),
        "named_streams" => Some("--named-streams"),
        "type_stats" => Some("--type-stats"),
        "id_stats" => Some("--id-stats"),
        "sym_stats" => Some("--sym-stats"),
        "udt_stats" => Some("--udt-stats"),
        _ => None,
    }
}

async fn handle_dump(arguments: Value) -> Result<Value> {
    let args: LlvmPdbDumpArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid symbols.llvm_pdb.dump arguments: {e}"),
        })?;
    let pdb = validate_existing_pdb(&args.pdb_path)?;
    if args.sections.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "sections cannot be empty".to_string(),
        });
    }
    let max_bytes = validate_max_bytes(args.max_bytes)?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;

    let mut cli_args = vec!["dump".to_string()];
    for sec in &args.sections {
        let Some(flag) = map_dump_section(sec) else {
            return Err(DebugError::InvalidParameter {
                message: format!("unsupported llvm-pdbutil dump section '{sec}'"),
            });
        };
        cli_args.push(flag.to_string());
    }
    if let Some(modi) = args.module_index {
        cli_args.push(format!("--modi={modi}"));
    }
    cli_args.push(pdb.display().to_string());

    let exe = resolve_llvm_pdbutil(args.llvm_pdbutil_path.as_deref())?;
    let res = run_llvm_pdbutil(&exe, &cli_args, max_bytes, timeout).await?;
    Ok(json!({
        "llvm_pdbutil_path": exe.display().to_string(),
        "pdb_path": pdb.display().to_string(),
        "sections": args.sections,
        "exit_code": res.exit_code,
        "output": res.stdout,
        "stderr": res.stderr,
        "truncated": res.stdout_truncated,
        "stderr_truncated": res.stderr_truncated,
    }))
}

async fn handle_pretty(arguments: Value) -> Result<Value> {
    let args: LlvmPdbPrettyArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid symbols.llvm_pdb.pretty arguments: {e}"),
        })?;
    let pdb = validate_existing_pdb(&args.pdb_path)?;
    let max_bytes = validate_max_bytes(args.max_bytes)?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;

    let mut cli_args = vec!["pretty".to_string(), "--native".to_string()];
    if args.classes {
        cli_args.push("--classes".to_string());
    }
    if args.enums {
        cli_args.push("--enums".to_string());
    }
    if args.typedefs {
        cli_args.push("--typedefs".to_string());
    }
    if args.functions {
        cli_args.push("--globals".to_string());
    }
    if args.compilands {
        cli_args.push("--compilands".to_string());
    }
    if args.lines {
        cli_args.push("--lines".to_string());
    }
    if args.class_layout {
        cli_args.push("--class-definitions=layout".to_string());
    }
    if args.no_compiler_generated {
        cli_args.push("--no-compiler-generated".to_string());
    }
    if let Some(ref pat) = args.include_types {
        if !pat.trim().is_empty() {
            cli_args.push(format!("--include-types={}", pat.trim()));
        }
    }
    if let Some(ref pat) = args.include_symbols {
        if !pat.trim().is_empty() {
            cli_args.push(format!("--include-symbols={}", pat.trim()));
        }
    }
    if let Some(ref pat) = args.include_compilands {
        if !pat.trim().is_empty() {
            cli_args.push(format!("--include-compilands={}", pat.trim()));
        }
    }
    if let Some(pad) = args.min_class_padding {
        cli_args.push(format!("--min-class-padding={pad}"));
    }
    if let Some(sz) = args.min_type_size {
        cli_args.push(format!("--min-type-size={sz}"));
    }
    cli_args.push(pdb.display().to_string());

    let exe = resolve_llvm_pdbutil(args.llvm_pdbutil_path.as_deref())?;
    let res = run_llvm_pdbutil(&exe, &cli_args, max_bytes, timeout).await?;
    Ok(json!({
        "llvm_pdbutil_path": exe.display().to_string(),
        "pdb_path": pdb.display().to_string(),
        "exit_code": res.exit_code,
        "output": res.stdout,
        "stderr": res.stderr,
        "truncated": res.stdout_truncated,
        "stderr_truncated": res.stderr_truncated,
    }))
}

async fn handle_explain(arguments: Value) -> Result<Value> {
    let args: LlvmPdbExplainArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid symbols.llvm_pdb.explain arguments: {e}"),
        })?;
    let pdb = validate_existing_pdb(&args.pdb_path)?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let exe = resolve_llvm_pdbutil(args.llvm_pdbutil_path.as_deref())?;
    let cli_args = vec![
        "explain".to_string(),
        format!("--offset={}", args.offset.0),
        pdb.display().to_string(),
    ];
    let res = run_llvm_pdbutil(&exe, &cli_args, 65_536, timeout).await?;
    Ok(json!({
        "llvm_pdbutil_path": exe.display().to_string(),
        "pdb_path": pdb.display().to_string(),
        "offset": format!("0x{:x}", args.offset.0),
        "exit_code": res.exit_code,
        "output": res.stdout,
        "stderr": res.stderr,
    }))
}

async fn handle_export_stream(arguments: Value) -> Result<Value> {
    let args: LlvmPdbExportStreamArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid symbols.llvm_pdb.export_stream arguments: {e}"),
        })?;
    let pdb = validate_existing_pdb(&args.pdb_path)?;
    let out_trimmed = args.output_path.trim();
    if out_trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "output_path cannot be empty".to_string(),
        });
    }
    let out = PathBuf::from(out_trimmed);
    if out.exists() && !args.overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "output_path '{}' already exists (pass overwrite=true to replace)",
                out.display()
            ),
        });
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| DebugError::Target {
                message: format!(
                    "failed to create output directory '{}': {e}",
                    parent.display()
                ),
            })?;
        }
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let exe = resolve_llvm_pdbutil(args.llvm_pdbutil_path.as_deref())?;
    let cli_args = vec![
        "export".to_string(),
        format!("--stream={}", args.stream_index),
        format!("--out={}", out.display()),
        pdb.display().to_string(),
    ];
    let res = run_llvm_pdbutil(&exe, &cli_args, 65_536, timeout).await?;
    if res.exit_code != 0 || !out.is_file() {
        return Err(DebugError::Target {
            message: format!(
                "llvm-pdbutil export failed ({}): {}",
                res.exit_code,
                res.stderr.trim()
            ),
        });
    }
    let file_size = fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    Ok(json!({
        "llvm_pdbutil_path": exe.display().to_string(),
        "pdb_path": pdb.display().to_string(),
        "stream_index": args.stream_index,
        "output_path": out.display().to_string(),
        "file_size": file_size,
        "exit_code": res.exit_code,
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "dump" => handle_dump(arguments).await,
        "pretty" => handle_pretty(arguments).await,
        "explain" => handle_explain(arguments).await,
        "export_stream" => handle_export_stream(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown symbols.llvm_pdb operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_pdbutil_sections_and_overwrite_guard() {
        let err = resolve_llvm_pdbutil(Some("Z:\\missing\\llvm-pdbutil.exe")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = std::env::temp_dir()
                .join(format!("umbra-llvmpdb-guard-{}.pdb", std::process::id()));
            std::fs::write(&tmp, b"dummy").unwrap();
            let err_sec = dispatch(
                "dump",
                json!({
                    "pdb_path": tmp.display().to_string(),
                    "sections": ["bogus_section"]
                }),
            )
            .await
            .unwrap_err();
            let err_ow = dispatch(
                "export_stream",
                json!({
                    "pdb_path": tmp.display().to_string(),
                    "stream_index": 1,
                    "output_path": tmp.display().to_string(),
                    "overwrite": false
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_sec, DebugError::InvalidParameter { .. }));
            assert!(matches!(err_ow, DebugError::InvalidParameter { .. }));
        });
    }
}
