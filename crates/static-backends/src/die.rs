use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{default_timeout_ms, resolve_tool_executable, run_cli_json, validate_timeout};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DieScanArgs {
    pub path: String,
    #[serde(default = "yes")]
    pub deep: bool,
    #[serde(default)]
    pub heuristic: bool,
    #[serde(default)]
    pub all_types: bool,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DieEntropyArgs {
    pub path: String,
    #[serde(default)]
    pub deep: bool,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

fn resolve_diec_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let exe_names: &[&str] = if cfg!(windows) {
        &["diec.exe"]
    } else {
        &["diec"]
    };
    let extras: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\DetectItEasy\diec.exe"]
    } else {
        &[]
    };
    resolve_tool_executable(
        explicit,
        "UMBRA_DIEC",
        exe_names,
        extras,
        "Detect It Easy (diec)",
        "Detect It Easy (diec) not found. Set UMBRA_DIEC, add diec to PATH, or pass executable.",
    )
}

async fn run_diec_for_target(
    path: &str,
    executable: Option<PathBuf>,
    timeout_ms: u32,
    cli_args_prefix: Vec<String>,
) -> Result<Value> {
    let timeout_ms = validate_timeout(timeout_ms)?;
    let target = validate_existing_file(path, "path")?;
    let diec = resolve_diec_executable(executable)?;
    let mut cli_args = cli_args_prefix;
    cli_args.push(target.to_string_lossy().into_owned());

    let mut payload =
        run_cli_json(&diec, &cli_args, timeout_ms, "Detect It Easy (diec)", &[0]).await?;
    if let Value::Object(ref mut map) = payload {
        map.insert("path".into(), json!(target.to_string_lossy()));
        map.insert("diec_path".into(), json!(diec.to_string_lossy()));
    }
    Ok(payload)
}

async fn op_scan(args: DieScanArgs) -> Result<Value> {
    let mut cli_args = vec!["-j".to_string()];
    if args.deep {
        cli_args.push("-d".to_string());
    }
    if args.heuristic {
        cli_args.push("-u".to_string());
    }
    if args.all_types {
        cli_args.push("-a".to_string());
    }
    run_diec_for_target(&args.path, args.executable, args.timeout_ms, cli_args).await
}

async fn op_entropy(args: DieEntropyArgs) -> Result<Value> {
    let mut cli_args = vec!["-j".to_string(), "-e".to_string()];
    if args.deep {
        cli_args.push("-d".to_string());
    }
    run_diec_for_target(&args.path, args.executable, args.timeout_ms, cli_args).await
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "scan" => op_scan(serde_json::from_value(arguments)?).await,
        "entropy" => op_entropy(serde_json::from_value(arguments)?).await,
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.die operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "scan",
            description: "Identify file type, compilers, linkers, packers, protectors, and runtimes using Detect It Easy (diec).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless diec JSON signature scan on the target file without modifying it.",
            prerequisites: "Detect It Easy CLI (diec) via UMBRA_DIEC, PATH, or default install.",
            limitations: Some("Requires diec binary installed on host."),
            schema: schemars::schema_for!(DieScanArgs).to_value(),
        },
        OperationEntry {
            operation: "entropy",
            description: "Measure overall and per-section/header packing status and entropy using Detect It Easy (diec -e).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless diec entropy scan on the target file without modifying it.",
            prerequisites: "Detect It Easy CLI (diec) via UMBRA_DIEC, PATH, or default install.",
            limitations: Some("Requires diec binary installed on host."),
            schema: schemars::schema_for!(DieEntropyArgs).to_value(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::MAX_TIMEOUT_MS;

    #[test]
    fn validates_timeout_and_missing_executable() {
        assert!(validate_timeout(0).is_err());
        assert!(validate_timeout(MAX_TIMEOUT_MS + 1).is_err());
        assert!(validate_timeout(1000).is_ok());
        assert!(resolve_diec_executable(Some(PathBuf::from("Z:\\missing\\diec.exe"))).is_err());
    }
}
