use crate::catalogue::{
    VolatilityInfoArgs, VolatilityPluginsArgs, VolatilityRunPluginArgs, MAX_VOLATILITY_LIMIT,
};
use crate::memprocfs::{resolve_python_env, run_python_worker, validate_timeout_ms};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

const WORKER_BOOTSTRAP: &str =
    "import json,sys; exec(compile(json.loads(sys.stdin.readline()), 'umbra_volatility_worker.py', 'exec'))";
const WORKER_SCRIPT: &str = include_str!("volatility_worker.py");
const ALLOWED_OS_FILTERS: &[&str] = &["all", "windows", "linux", "mac", "other"];
const BLOCKED_MUTATING_KEYS: &[&str] = &[
    "dump",
    "output",
    "output_dir",
    "save",
    "dump_dir",
    "file_output",
];

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: VolatilityInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.volatility.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_VOLATILITY_PYTHON",
        "volatility3",
        "forensics.volatility",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "info",
            "symbol_dirs": args.symbol_dirs,
        }),
        timeout,
        "forensics.volatility",
    )
    .await
}

async fn handle_plugins(arguments: Value) -> Result<Value> {
    let args: VolatilityPluginsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.volatility.plugins arguments: {e}"),
        })?;
    if !ALLOWED_OS_FILTERS.contains(&args.os_filter.as_str()) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported os_filter '{}' (expected one of: {})",
                args.os_filter,
                ALLOWED_OS_FILTERS.join(", ")
            ),
        });
    }
    if args.limit == 0 || args.limit > MAX_VOLATILITY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_VOLATILITY_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_VOLATILITY_PYTHON",
        "volatility3",
        "forensics.volatility",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "plugins",
            "os_filter": args.os_filter,
            "query": args.query,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "forensics.volatility",
    )
    .await
}

async fn handle_run_plugin(arguments: Value) -> Result<Value> {
    let args: VolatilityRunPluginArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid forensics.volatility.run_plugin arguments: {e}"),
        })?;
    let trimmed_img = args.image_path.trim();
    if trimmed_img.is_empty() || !PathBuf::from(trimmed_img).is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("image_path does not exist: '{trimmed_img}'"),
        });
    }
    if args.plugin.trim().is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "plugin cannot be empty".to_string(),
        });
    }
    for key in args.plugin_args.keys() {
        let lower = key.trim().to_ascii_lowercase();
        if BLOCKED_MUTATING_KEYS.contains(&lower.as_str()) {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "plugin_args key '{key}' is blocked because forensics.volatility.run_plugin is read-only"
                ),
            });
        }
    }
    if args.limit == 0 || args.limit > MAX_VOLATILITY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_VOLATILITY_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let python = resolve_python_env(
        args.python_path.as_deref(),
        "UMBRA_VOLATILITY_PYTHON",
        "volatility3",
        "forensics.volatility",
    )?;
    run_python_worker(
        &python,
        WORKER_SCRIPT,
        WORKER_BOOTSTRAP,
        json!({
            "op": "run_plugin",
            "image_path": PathBuf::from(trimmed_img).display().to_string(),
            "plugin": args.plugin.trim(),
            "plugin_args": args.plugin_args,
            "symbol_dirs": args.symbol_dirs,
            "offset": args.offset,
            "limit": args.limit,
        }),
        timeout,
        "forensics.volatility",
    )
    .await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "plugins" => handle_plugins(arguments).await,
        "run_plugin" => handle_run_plugin(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown forensics.volatility operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_mutating_plugin_args_and_invalid_os_filter() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err_os = dispatch(
                "plugins",
                json!({
                    "os_filter": "solaris"
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_os, DebugError::InvalidParameter { .. }));

            let tmp =
                std::env::temp_dir().join(format!("umbra-vol-guard-{}.raw", std::process::id()));
            std::fs::write(&tmp, b"raw").unwrap();
            let err_dump = dispatch(
                "run_plugin",
                json!({
                    "image_path": tmp.display().to_string(),
                    "plugin": "windows.pslist.PsList",
                    "plugin_args": { "dump": true }
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_dump, DebugError::InvalidParameter { .. }));
        });
    }
}
