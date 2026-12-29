use crate::catalogue::{
    Il2CppDumpArgs, Il2CppQueryDumpArgs, UnityInfoArgs, DEFAULT_INFO_TIMEOUT_MS, DEFAULT_TIMEOUT_MS,
};
use crate::metadata::{
    ensure_output_dir_ready, query_il2cpp_dump, resolve_exe, run_cli, summarize_dir,
    validate_non_empty, validate_timeout_ms,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use tokio::process::Command;

fn resolve_il2cpp_dumper_rs(explicit: Option<&str>) -> Result<PathBuf> {
    resolve_exe(
        explicit,
        "UMBRA_IL2CPP_DUMPER_RS_PATH",
        &[r"C:\Dev\il2cpp-dumper-rs\il2cpp_dumper.exe"],
        &["il2cpp_dumper.exe", "il2cpp_dumper"],
        "il2cpp-dumper-rs",
    )
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: UnityInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_INFO_TIMEOUT_MS)?;
            let exe = resolve_il2cpp_dumper_rs(args.executable.as_deref())?;
            let mut cmd = Command::new(&exe);
            cmd.arg("--version");
            let (code, stdout, stderr) = run_cli(cmd, "il2cpp-dumper-rs", timeout_ms, None).await?;
            Ok(json!({
                "executable": exe.display().to_string(),
                "exit_code": code,
                "version": stdout.lines().next().unwrap_or("").trim(),
                "stderr": stderr,
            }))
        }
        "query_dump" => {
            let args: Il2CppQueryDumpArgs = serde_json::from_value(arguments)?;
            let dir = PathBuf::from(validate_non_empty(&args.dump_dir, "dump_dir")?);
            query_il2cpp_dump(
                &dir,
                &args.kind,
                args.query.as_deref(),
                args.offset,
                args.limit,
            )
        }
        "dump" => {
            let args: Il2CppDumpArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let bin = PathBuf::from(validate_non_empty(&args.binary_path, "binary_path")?);
            let meta = PathBuf::from(validate_non_empty(&args.metadata_path, "metadata_path")?);
            if !bin.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("binary_path not found: '{}'", bin.display()),
                });
            }
            if !meta.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("metadata_path not found: '{}'", meta.display()),
                });
            }
            let output_dir = PathBuf::from(validate_non_empty(&args.output_dir, "output_dir")?);
            ensure_output_dir_ready(&output_dir, args.overwrite, "output_dir")?;
            let exe = resolve_il2cpp_dumper_rs(args.executable.as_deref())?;
            fs::create_dir_all(&output_dir)?;

            let mut cmd = Command::new(&exe);
            cmd.arg("--binary")
                .arg(&bin)
                .arg("--metadata")
                .arg(&meta)
                .arg("--output")
                .arg(&output_dir)
                .arg("--no-pseudo-prompt");
            if let Some(extra) = &args.extra_args {
                for a in extra {
                    cmd.arg(validate_non_empty(a, "extra_args")?);
                }
            }
            let (code, stdout, stderr) = run_cli(cmd, "il2cpp-dumper-rs", timeout_ms, None).await?;
            let (total_files, sample) = summarize_dir(&output_dir);
            if code != Some(0) && total_files == 0 {
                return Err(DebugError::Target {
                    message: format!(
                        "il2cpp-dumper-rs failed (exit {code:?}): {}",
                        if stderr.is_empty() { stdout } else { stderr }
                    ),
                });
            }
            Ok(json!({
                "executable": exe.display().to_string(),
                "output_dir": output_dir.display().to_string(),
                "exit_code": code,
                "total_files": total_files,
                "sample_files": sample,
                "stdout_tail": stdout,
                "stderr_tail": stderr,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown unity.il2cpp_dumper_rs operation '{other}'"),
        }),
    }
}
