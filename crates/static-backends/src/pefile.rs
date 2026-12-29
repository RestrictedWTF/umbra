use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, normalize_filter, resolve_python_executable,
    run_python_worker, validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

const PEFILE_ENV_VAR: &str = "UMBRA_PEFILE_PYTHON";
const PEFILE_UV_TOOL: &str = "pefile";
const PEFILE_TOOL_LABEL: &str = "pefile";
const PEFILE_MISSING_MSG: &str =
    "pefile Python environment not found. Install it with `uv tool install pefile` or set UMBRA_PEFILE_PYTHON / python_path.";
const PEFILE_WORKER_SOURCE: &str = include_str!("pefile_worker.py");

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PefileInspectArgs {
    path: String,
    #[serde(default)]
    fast_load: bool,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PefileResourcesArgs {
    path: String,
    #[serde(default)]
    resource_type: Option<String>,
    #[serde(default)]
    include_preview_hex: bool,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "inspect",
            description: "Inspect PE metadata using `pefile`, including imphash, Rich header, header/actual checksum verification, overlay bounds, VersionInfo strings, debug PDB entries, TLS callbacks, and structural warnings.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs isolated `pefile` Python parser on the target PE file without modifying it.",
            prerequisites: "Python environment with `pefile` (`uv tool install pefile`, `UMBRA_PEFILE_PYTHON`, or `python_path`).",
            limitations: Some("Supports PE/COFF binaries only."),
            schema: schemars::schema_for!(PefileInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "resources",
            description: "Enumerate PE resource directory entries (`RT_VERSION`, `RT_MANIFEST`, icons, dialogs, etc.), optional byte previews, and decoded `FileInfo` version strings using `pefile`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs isolated `pefile` Python parser to enumerate PE resources without modifying the file.",
            prerequisites: "Python environment with `pefile` (`uv tool install pefile`, `UMBRA_PEFILE_PYTHON`, or `python_path`).",
            limitations: Some("Supports PE binaries only; page limit is capped at 500 entries and previews are capped at 256 bytes."),
            schema: schemars::schema_for!(PefileResourcesArgs).to_value(),
        },
    ]
}

pub async fn dispatch(operation: &str, args: Value) -> Result<Value> {
    match operation {
        "inspect" => {
            let parsed: PefileInspectArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.pefile.inspect args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let target = validate_existing_file(&parsed.path, "pefile target file")?;
            let python = resolve_python_executable(
                parsed.python_path,
                PEFILE_ENV_VAR,
                PEFILE_UV_TOOL,
                PEFILE_TOOL_LABEL,
                PEFILE_MISSING_MSG,
            )?;
            let request = json!({
                "op": "inspect",
                "path": target.to_string_lossy(),
                "fast_load": parsed.fast_load,
            });
            run_python_worker(
                &python,
                PEFILE_WORKER_SOURCE,
                "umbra_pefile_worker.py",
                &request,
                timeout_ms,
                PEFILE_TOOL_LABEL,
            )
            .await
        }
        "resources" => {
            let parsed: PefileResourcesArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.pefile.resources args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let limit = validate_limit(parsed.limit)?;
            let resource_type = normalize_filter(parsed.resource_type.as_deref())?;
            let target = validate_existing_file(&parsed.path, "pefile target file")?;
            let python = resolve_python_executable(
                parsed.python_path,
                PEFILE_ENV_VAR,
                PEFILE_UV_TOOL,
                PEFILE_TOOL_LABEL,
                PEFILE_MISSING_MSG,
            )?;
            let request = json!({
                "op": "resources",
                "path": target.to_string_lossy(),
                "resource_type": resource_type,
                "include_preview_hex": parsed.include_preview_hex,
                "offset": parsed.offset,
                "limit": limit,
            });
            run_python_worker(
                &python,
                PEFILE_WORKER_SOURCE,
                "umbra_pefile_worker.py",
                &request,
                timeout_ms,
                PEFILE_TOOL_LABEL,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.pefile operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[tokio::test]
    async fn pefile_rejects_limit_overflow_and_missing_python() {
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let limit_err = dispatch(
            "resources",
            json!({
                "path": cargo_toml,
                "limit": 5000,
            }),
        )
        .await
        .expect_err("limit above MAX_PAGE_LIMIT must fail");
        assert!(matches!(limit_err, DebugError::InvalidParameter { .. }));

        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_pefile_python__.exe");
        let py_err = dispatch(
            "inspect",
            json!({
                "path": cargo_toml,
                "python_path": missing,
            }),
        )
        .await
        .expect_err("missing python_path must return NotSupported");
        assert!(matches!(py_err, DebugError::NotSupported { .. }));
    }
}
