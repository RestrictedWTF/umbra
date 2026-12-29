use crate::catalogue::{
    Cpp2IlDumpArgs, Cpp2IlInspectMetadataArgs, UnityInfoArgs, DEFAULT_INFO_TIMEOUT_MS,
    DEFAULT_TIMEOUT_MS,
};
use crate::metadata::{
    ensure_output_dir_ready, parse_global_metadata, resolve_exe, run_cli, summarize_dir,
    validate_non_empty, validate_timeout_ms,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use tokio::process::Command;

fn resolve_cpp2il(explicit: Option<&str>) -> Result<PathBuf> {
    resolve_exe(
        explicit,
        "UMBRA_CPP2IL_PATH",
        &[r"C:\Dev\cpp2il\Cpp2IL.exe"],
        &["Cpp2IL.exe", "Cpp2IL"],
        "Cpp2IL",
    )
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: UnityInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_INFO_TIMEOUT_MS)?;
            let exe = resolve_cpp2il(args.executable.as_deref())?;
            let mut cmd = Command::new(&exe);
            cmd.arg("--version");
            let (code, stdout, stderr) = run_cli(cmd, "Cpp2IL", timeout_ms, None).await?;
            Ok(json!({
                "executable": exe.display().to_string(),
                "exit_code": code,
                "stdout": stdout,
                "stderr": stderr,
            }))
        }
        "inspect_metadata" => {
            let args: Cpp2IlInspectMetadataArgs = serde_json::from_value(arguments)?;
            let p = PathBuf::from(validate_non_empty(&args.path, "path")?);
            parse_global_metadata(&p, args.sample_strings)
        }
        "dump" => {
            let args: Cpp2IlDumpArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let has_game = args
                .game_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_pair = args
                .binary_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && args
                    .metadata_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
            if !has_game && !has_pair {
                return Err(DebugError::InvalidParameter {
                    message: "Cpp2IL dump requires either `game_path` or both `binary_path` and `metadata_path`".to_string(),
                });
            }
            let output_dir = PathBuf::from(validate_non_empty(&args.output_dir, "output_dir")?);
            ensure_output_dir_ready(&output_dir, args.overwrite, "output_dir")?;
            let exe = resolve_cpp2il(args.executable.as_deref())?;
            fs::create_dir_all(&output_dir)?;

            let mut cmd = Command::new(&exe);
            if let Some(gp) = args.game_path.as_deref().filter(|s| !s.trim().is_empty()) {
                let p = PathBuf::from(validate_non_empty(gp, "game_path")?);
                if !p.is_dir() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("game_path not found: '{}'", p.display()),
                    });
                }
                cmd.arg("--game-path").arg(p);
            }
            if let Some(bp) = args.binary_path.as_deref().filter(|s| !s.trim().is_empty()) {
                let p = PathBuf::from(validate_non_empty(bp, "binary_path")?);
                if !p.is_file() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("binary_path not found: '{}'", p.display()),
                    });
                }
                cmd.arg("--force-binary-path").arg(p);
            }
            if let Some(mp) = args
                .metadata_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let p = PathBuf::from(validate_non_empty(mp, "metadata_path")?);
                if !p.is_file() {
                    return Err(DebugError::InvalidParameter {
                        message: format!("metadata_path not found: '{}'", p.display()),
                    });
                }
                cmd.arg("--force-metadata-path").arg(p);
            }
            if let Some(uv) = args
                .unity_version
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                cmd.arg("--force-unity-version")
                    .arg(validate_non_empty(uv, "unity_version")?);
            }
            if let Some(fmt) = args.output_as.as_deref().filter(|s| !s.trim().is_empty()) {
                cmd.arg("--output-as")
                    .arg(validate_non_empty(fmt, "output_as")?);
            }
            cmd.arg("--output-to").arg(&output_dir);
            if let Some(extra) = &args.extra_args {
                for a in extra {
                    cmd.arg(validate_non_empty(a, "extra_args")?);
                }
            }

            let (code, stdout, stderr) = run_cli(cmd, "Cpp2IL", timeout_ms, None).await?;
            let (total_files, sample) = summarize_dir(&output_dir);
            if code != Some(0) && total_files == 0 {
                return Err(DebugError::Target {
                    message: format!(
                        "Cpp2IL failed (exit {code:?}): {}",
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
            message: format!("Unknown unity.cpp2il operation '{other}'"),
        }),
    }
}
