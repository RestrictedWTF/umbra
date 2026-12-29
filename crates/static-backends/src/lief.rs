use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, normalize_filter, resolve_python_executable,
    run_python_worker, validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const LIEF_ENV_VAR: &str = "UMBRA_LIEF_PYTHON";
const LIEF_UV_TOOL: &str = "lief";
const LIEF_TOOL_LABEL: &str = "LIEF";
const LIEF_MISSING_MSG: &str =
    "LIEF Python environment not found. Install it with `uv tool install lief` or set UMBRA_LIEF_PYTHON / python_path.";
const LIEF_WORKER_SOURCE: &str = include_str!("lief_worker.py");

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Text(String),
    Array(Vec<u8>),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LiefInspectArgs {
    path: String,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default)]
    slice_index: Option<usize>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LiefSymbolsArgs {
    path: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default)]
    slice_index: Option<usize>,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LiefPatchSpec {
    address: Address,
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    #[serde(default)]
    va_type: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LiefPatchArgs {
    path: String,
    output_path: String,
    #[serde(default)]
    overwrite: bool,
    patches: Vec<LiefPatchSpec>,
    #[serde(default)]
    slice_index: Option<usize>,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "inspect",
            description: "Inspect PE, ELF, or Mach-O headers, sections, segments, security flags, Authenticode/Rich metadata, and data directories using LIEF.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs isolated LIEF Python parser on the target file without modifying it.",
            prerequisites: "Python environment with `lief` (`uv tool install lief`, `UMBRA_LIEF_PYTHON`, or `python_path`).",
            limitations: Some("Universal Mach-O binaries default to slice_index 0 unless specified."),
            schema: schemars::schema_for!(LiefInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "symbols",
            description: "Enumerate and filter imported, exported, and symbol-table entries parsed by LIEF with pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs isolated LIEF Python parser to list imports, exports, and symbols without modifying the target.",
            prerequisites: "Python environment with `lief` (`uv tool install lief`, `UMBRA_LIEF_PYTHON`, or `python_path`).",
            limitations: Some("`kind` accepts `all`, `imports`, `exports`, or `symbols`; page limit is capped at 500 entries."),
            schema: schemars::schema_for!(LiefSymbolsArgs).to_value(),
        },
        OperationEntry {
            operation: "patch",
            description: "Patch byte ranges by VA/RVA/AUTO in a PE, ELF, or thin Mach-O binary using LIEF and write the modified artifact to `output_path`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Patches virtual/relative addresses via LIEF and writes the modified binary to `output_path`.",
            prerequisites: "Python environment with `lief` (`uv tool install lief`, `UMBRA_LIEF_PYTHON`, or `python_path`).",
            limitations: Some("Refuses to overwrite an existing `output_path` unless `overwrite: true`; universal Mach-O fat binaries cannot be patched directly."),
            schema: schemars::schema_for!(LiefPatchArgs).to_value(),
        },
    ]
}

fn validate_kind(kind: Option<String>) -> Result<String> {
    let normalized = kind
        .unwrap_or_else(|| "all".to_string())
        .trim()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "all" | "imports" | "exports" | "symbols" => Ok(normalized),
        _ => Err(DebugError::InvalidParameter {
            message: format!(
                "Invalid LIEF symbol kind `{normalized}`; expected `all`, `imports`, `exports`, or `symbols`"
            ),
        }),
    }
}

fn validate_va_type(va_type: Option<String>) -> Result<String> {
    let normalized = va_type
        .unwrap_or_else(|| "auto".to_string())
        .trim()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "auto" | "va" | "rva" => Ok(normalized),
        _ => Err(DebugError::InvalidParameter {
            message: format!(
                "Invalid LIEF va_type `{normalized}`; expected `auto`, `va`, or `rva`"
            ),
        }),
    }
}

pub async fn dispatch(operation: &str, args: Value) -> Result<Value> {
    match operation {
        "inspect" => {
            let parsed: LiefInspectArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.lief.inspect args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let target = validate_existing_file(&parsed.path, "LIEF target file")?;
            let python = resolve_python_executable(
                parsed.python_path,
                LIEF_ENV_VAR,
                LIEF_UV_TOOL,
                LIEF_TOOL_LABEL,
                LIEF_MISSING_MSG,
            )?;
            let request = json!({
                "op": "inspect",
                "path": target.to_string_lossy(),
                "slice_index": parsed.slice_index,
            });
            run_python_worker(
                &python,
                LIEF_WORKER_SOURCE,
                "umbra_lief_worker.py",
                &request,
                timeout_ms,
                LIEF_TOOL_LABEL,
            )
            .await
        }
        "symbols" => {
            let parsed: LiefSymbolsArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.lief.symbols args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let limit = validate_limit(parsed.limit)?;
            let filter = normalize_filter(parsed.filter.as_deref())?;
            let kind = validate_kind(parsed.kind)?;
            let target = validate_existing_file(&parsed.path, "LIEF target file")?;
            let python = resolve_python_executable(
                parsed.python_path,
                LIEF_ENV_VAR,
                LIEF_UV_TOOL,
                LIEF_TOOL_LABEL,
                LIEF_MISSING_MSG,
            )?;
            let request = json!({
                "op": "symbols",
                "path": target.to_string_lossy(),
                "kind": kind,
                "filter": filter,
                "offset": parsed.offset,
                "limit": limit,
                "slice_index": parsed.slice_index,
            });
            run_python_worker(
                &python,
                LIEF_WORKER_SOURCE,
                "umbra_lief_worker.py",
                &request,
                timeout_ms,
                LIEF_TOOL_LABEL,
            )
            .await
        }
        "patch" => {
            let parsed: LiefPatchArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.lief.patch args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let target = validate_existing_file(&parsed.path, "LIEF target file")?;
            let output_trimmed = parsed.output_path.trim();
            if output_trimmed.is_empty() {
                return Err(DebugError::InvalidParameter {
                    message: "output_path must not be empty".to_string(),
                });
            }
            let output_path = Path::new(output_trimmed);
            if output_path.exists() && !parsed.overwrite {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Refusing to overwrite existing output_path `{}` without overwrite=true",
                        output_path.display()
                    ),
                });
            }
            if parsed.patches.is_empty() || parsed.patches.len() > 64 {
                return Err(DebugError::InvalidParameter {
                    message: "patches must contain between 1 and 64 patch entries".to_string(),
                });
            }
            let mut normalized_patches = Vec::with_capacity(parsed.patches.len());
            for patch in parsed.patches {
                if patch.bytes.is_empty() || patch.bytes.len() > 65_536 {
                    return Err(DebugError::InvalidParameter {
                        message: "Each patch must contain between 1 and 65536 bytes".to_string(),
                    });
                }
                let va_type = validate_va_type(patch.va_type)?;
                normalized_patches.push(json!({
                    "address": patch.address.0,
                    "bytes": patch.bytes,
                    "va_type": va_type,
                }));
            }
            let python = resolve_python_executable(
                parsed.python_path,
                LIEF_ENV_VAR,
                LIEF_UV_TOOL,
                LIEF_TOOL_LABEL,
                LIEF_MISSING_MSG,
            )?;
            let request = json!({
                "op": "patch",
                "path": target.to_string_lossy(),
                "output_path": output_trimmed,
                "slice_index": parsed.slice_index,
                "patches": normalized_patches,
            });
            run_python_worker(
                &python,
                LIEF_WORKER_SOURCE,
                "umbra_lief_worker.py",
                &request,
                timeout_ms,
                LIEF_TOOL_LABEL,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.lief operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lief_rejects_invalid_kind_and_overwrite_before_launch() {
        let err = dispatch(
            "symbols",
            json!({
                "path": env!("CARGO_MANIFEST_DIR"),
                "kind": "invalid_kind",
            }),
        )
        .await
        .expect_err("invalid kind must error");
        assert!(matches!(err, DebugError::InvalidParameter { .. }));

        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let patch_err = dispatch(
            "patch",
            json!({
                "path": cargo_toml,
                "output_path": cargo_toml,
                "overwrite": false,
                "patches": [{ "address": "0x1000", "bytes": "90" }],
            }),
        )
        .await
        .expect_err("existing output without overwrite must error");
        assert!(matches!(patch_err, DebugError::InvalidParameter { .. }));
    }

    #[tokio::test]
    async fn lief_missing_explicit_python_returns_not_supported() {
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_lief_python__.exe");
        let err = dispatch(
            "inspect",
            json!({
                "path": cargo_toml,
                "python_path": missing,
            }),
        )
        .await
        .expect_err("missing python_path should return NotSupported");
        assert!(matches!(err, DebugError::NotSupported { .. }));
    }
}
