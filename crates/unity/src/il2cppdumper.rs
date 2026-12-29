use crate::catalogue::{Il2CppDumpArgs, Il2CppQueryDumpArgs, UnityInfoArgs, DEFAULT_TIMEOUT_MS};
use crate::metadata::{
    ensure_output_dir_ready, query_il2cpp_dump, resolve_exe, run_cli, summarize_dir,
    validate_non_empty, validate_timeout_ms,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;

fn resolve_il2cppdumper(explicit: Option<&str>) -> Result<PathBuf> {
    resolve_exe(
        explicit,
        "UMBRA_IL2CPPDUMPER_PATH",
        &[r"C:\Dev\il2cppdumper\Il2CppDumper.exe"],
        &["Il2CppDumper.exe", "Il2CppDumper"],
        "Il2CppDumper",
    )
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: UnityInfoArgs = serde_json::from_value(arguments)?;
            let exe = resolve_il2cppdumper(args.executable.as_deref())?;
            let size = exe.metadata().map(|m| m.len()).unwrap_or(0);
            Ok(json!({
                "executable": exe.display().to_string(),
                "size_bytes": size,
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
            let exe = resolve_il2cppdumper(args.executable.as_deref())?;
            fs::create_dir_all(&output_dir)?;

            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let cfg_dir = std::env::temp_dir().join(format!("umbra_il2cppdumper_{stamp}"));
            fs::create_dir_all(&cfg_dir)?;
            let cfg_json = json!({
                "DumpMethod": true,
                "DumpField": true,
                "DumpProperty": true,
                "DumpAttribute": true,
                "DumpFieldOffset": true,
                "DumpMethodOffset": true,
                "DumpTypeDefIndex": true,
                "GenerateDummyDll": true,
                "GenerateStruct": true,
                "DummyDllAddToken": true,
                "RequireAnyKey": false,
                "ForceIl2CppVersion": false,
                "ForceVersion": 24.3,
                "ForceDump": false,
                "NoRedirectedPointer": false
            });
            let _ = fs::write(
                cfg_dir.join("config.json"),
                serde_json::to_string_pretty(&cfg_json)?,
            );

            let mut cmd = Command::new(&exe);
            cmd.current_dir(&cfg_dir)
                .arg(&bin)
                .arg(&meta)
                .arg(&output_dir);
            if let Some(extra) = &args.extra_args {
                for a in extra {
                    cmd.arg(validate_non_empty(a, "extra_args")?);
                }
            }
            let run_res = run_cli(cmd, "Il2CppDumper", timeout_ms, Some(b"\n")).await;
            let _ = fs::remove_dir_all(&cfg_dir);
            let (code, stdout, stderr) = run_res?;
            let (total_files, sample) = summarize_dir(&output_dir);
            if code != Some(0) && total_files == 0 {
                return Err(DebugError::Target {
                    message: format!(
                        "Il2CppDumper failed (exit {code:?}): {}",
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
            message: format!("Unknown unity.il2cppdumper operation '{other}'"),
        }),
    }
}
