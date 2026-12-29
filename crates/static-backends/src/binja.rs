use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, default_triage_timeout_ms, normalize_filter,
    resolve_python_executable, validate_limit, validate_timeout, PersistentPythonWorker,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

const BINJA_PYTHON_ENV: &str = "UMBRA_BINJA_PYTHON";
const BINJA_API_DIR_ENV: &str = "UMBRA_BINJA_API_DIR";
const BINJA_UV_TOOL: &str = "binaryninja";
const BINJA_TOOL_LABEL: &str = "Binary Ninja";
const BINJA_MISSING_PYTHON_MSG: &str =
    "Binary Ninja Python interpreter not found. Set UMBRA_BINJA_PYTHON / python_path or install the headless Binary Ninja Python API.";
const BINJA_WORKER_SOURCE: &str = include_str!("binja_worker.py");
const MAX_BINJA_SESSIONS: usize = 4;
const MAX_READ_BYTES: usize = 65_536;
const MAX_DISASM_INSNS: usize = 500;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}

fn default_disasm_insns() -> usize {
    64
}

fn default_read_bytes_size() -> usize {
    64
}

struct BinjaSession {
    worker: PersistentPythonWorker,
    input_path: PathBuf,
}

#[derive(Default)]
pub struct BinjaManager {
    sessions: Mutex<HashMap<String, BinjaSession>>,
}

impl BinjaManager {
    pub async fn close_all(&self) {
        let drained: Vec<BinjaSession> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in drained {
            session.worker.shutdown(5_000).await;
        }
    }

    async fn call_session(
        &self,
        session_id: &str,
        request: &Value,
        timeout_ms: u32,
    ) -> Result<Value> {
        let mut session = {
            let mut guard = self.sessions.lock().await;
            guard
                .remove(session_id)
                .ok_or_else(|| DebugError::SessionNotFound {
                    id: session_id.to_string(),
                })?
        };
        let res = session
            .worker
            .request(request, timeout_ms, BINJA_TOOL_LABEL)
            .await;
        if session.worker.is_healthy() {
            let mut guard = self.sessions.lock().await;
            guard.insert(session_id.to_string(), session);
        } else {
            session.worker.shutdown(1_000).await;
        }
        res
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaOpenArgs {
    path: String,
    #[serde(default = "default_true")]
    analyze: bool,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default)]
    api_dir: Option<PathBuf>,
    #[serde(default = "default_triage_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaEmptyArgs {
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaListArgs {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaAddressArgs {
    address: Address,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaDecompileArgs {
    address: Address,
    #[serde(default)]
    il_level: Option<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaDisassembleArgs {
    address: Address,
    #[serde(default = "default_disasm_insns")]
    max_instructions: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaXrefsArgs {
    address: Address,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaReadBytesArgs {
    address: Address,
    #[serde(default = "default_read_bytes_size")]
    size: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaRenameArgs {
    address: Address,
    name: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaCommentArgs {
    address: Address,
    comment: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinjaSaveDatabaseArgs {
    output_path: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default = "default_triage_timeout_ms")]
    timeout_ms: u32,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "open_binary",
            description: "Load a binary or `.bndb` database into an isolated headless Binary Ninja Python worker and return `session_id` and `binary_info`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns a persistent Binary Ninja Python worker and loads the target BinaryView.",
            prerequisites: "Headless Binary Ninja Python API (`UMBRA_BINJA_PYTHON` / `UMBRA_BINJA_API_DIR` / `BN_INSTALL_DIR`).",
            limitations: Some("Maximum of 4 concurrent Binary Ninja sessions; headless API requires a valid Binary Ninja license with headless support."),
            schema: schemars::schema_for!(BinjaOpenArgs).to_value(),
        },
        OperationEntry {
            operation: "binary_info",
            description: "Inspect architecture, platform, entry point, segments, sections, function counts, and `input_sha256` for an open Binary Ninja session.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads BinaryView metadata from the active worker without modifying the database.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(BinjaEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "functions",
            description: "List and filter functions discovered by Binary Ninja with bounded pagination.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Enumerates functions from the active BinaryView without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 functions per call."),
            schema: schemars::schema_for!(BinjaListArgs).to_value(),
        },
        OperationEntry {
            operation: "function_at",
            description: "Resolve metadata for the Binary Ninja function containing or starting at `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries function boundaries, calling convention, and comments without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(BinjaAddressArgs).to_value(),
        },
        OperationEntry {
            operation: "decompile",
            description: "Decompile or lift the function at `address` in Binary Ninja (`pseudo_c`, `hlil`, `mlil`, or `llil`).",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads High/Medium/Low Level IL or Pseudo-C text without mutating the database.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("`il_level` accepts `pseudo_c`, `hlil`, `mlil`, or `llil`."),
            schema: schemars::schema_for!(BinjaDecompileArgs).to_value(),
        },
        OperationEntry {
            operation: "disassemble",
            description: "Disassemble up to 500 instructions starting at `address` from the active BinaryView.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads decoded instruction text and bytes from the BinaryView without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Capped at 500 instructions per call."),
            schema: schemars::schema_for!(BinjaDisassembleArgs).to_value(),
        },
        OperationEntry {
            operation: "strings",
            description: "List and filter strings extracted by Binary Ninja with pagination.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads BinaryView string table without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 strings per call."),
            schema: schemars::schema_for!(BinjaListArgs).to_value(),
        },
        OperationEntry {
            operation: "imports",
            description: "List and filter imported symbols in the active BinaryView.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads import symbols from the BinaryView without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 imports per call."),
            schema: schemars::schema_for!(BinjaListArgs).to_value(),
        },
        OperationEntry {
            operation: "exports",
            description: "List and filter exported symbols in the active BinaryView.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads export symbols from the BinaryView without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 exports per call."),
            schema: schemars::schema_for!(BinjaListArgs).to_value(),
        },
        OperationEntry {
            operation: "xrefs_to",
            description: "Enumerate incoming code and data cross-references targeting `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads BinaryView xrefs without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 references per call."),
            schema: schemars::schema_for!(BinjaXrefsArgs).to_value(),
        },
        OperationEntry {
            operation: "xrefs_from",
            description: "Enumerate outgoing code and data cross-references originating at `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads BinaryView xrefs without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Page limit is capped at 500 references per call."),
            schema: schemars::schema_for!(BinjaXrefsArgs).to_value(),
        },
        OperationEntry {
            operation: "read_bytes",
            description: "Read up to 65536 raw bytes from `address` in the active BinaryView.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads raw virtual bytes from BinaryView backing storage without mutating state.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Read size is capped at 65536 bytes per call."),
            schema: schemars::schema_for!(BinjaReadBytesArgs).to_value(),
        },
        OperationEntry {
            operation: "rename",
            description: "Rename a function or user symbol at `address` inside the active BinaryView.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates symbol naming in the active BinaryView session.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Changes persist across disk only after `save_database`."),
            schema: schemars::schema_for!(BinjaRenameArgs).to_value(),
        },
        OperationEntry {
            operation: "set_comment",
            description: "Set a comment at `address` in the active BinaryView / function.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates BinaryView comments in the active session.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Changes persist across disk only after `save_database`."),
            schema: schemars::schema_for!(BinjaCommentArgs).to_value(),
        },
        OperationEntry {
            operation: "save_database",
            description: "Write the active BinaryView analysis database (`.bndb`) to `output_path`.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Creates a Binary Ninja `.bndb` database file on disk.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: Some("Refuses to overwrite an existing `output_path` unless `overwrite: true`."),
            schema: schemars::schema_for!(BinjaSaveDatabaseArgs).to_value(),
        },
        OperationEntry {
            operation: "close_binary",
            description: "Close an active Binary Ninja session and shut down its Python worker.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Terminates the isolated Binary Ninja worker process and releases its session slot.",
            prerequisites: "Active Binary Ninja `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(BinjaEmptyArgs).to_value(),
        },
    ]
}

fn resolve_api_dir(explicit: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if let Some(dir) = explicit {
        if dir.is_dir() {
            return Ok(Some(dir));
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "Binary Ninja api_dir not found at explicit path: {}",
                dir.display()
            ),
        });
    }
    if let Some(env_dir) = std::env::var_os(BINJA_API_DIR_ENV).filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(env_dir);
        if dir.is_dir() {
            return Ok(Some(dir));
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "{BINJA_API_DIR_ENV} points to missing directory: {}",
                dir.display()
            ),
        });
    }
    if let Some(install_dir) = std::env::var_os("BN_INSTALL_DIR").filter(|v| !v.is_empty()) {
        let py_dir = PathBuf::from(install_dir).join("python");
        if py_dir.is_dir() {
            return Ok(Some(py_dir));
        }
    }
    let default_dirs = [
        r"C:\Program Files\Vector35\BinaryNinja\python",
        r"/Applications/Binary Ninja.app/Contents/Resources/python",
    ];
    Ok(default_dirs
        .iter()
        .map(PathBuf::from)
        .find(|dir| dir.is_dir()))
}

fn validate_il_level(il_level: Option<String>) -> Result<String> {
    let normalized = il_level
        .unwrap_or_else(|| "pseudo_c".to_string())
        .trim()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "pseudo_c" | "hlil" | "mlil" | "llil" => Ok(normalized),
        _ => Err(DebugError::InvalidParameter {
            message: format!(
                "Invalid Binary Ninja il_level `{normalized}`; expected `pseudo_c`, `hlil`, `mlil`, or `llil`"
            ),
        }),
    }
}

fn require_session_id(session_id: Option<&str>) -> Result<&str> {
    session_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: "session_id is required for this static.binja operation".to_string(),
        })
}

impl BinjaManager {
    pub async fn dispatch(
        &self,
        operation: &str,
        session_id: Option<&str>,
        args: Value,
    ) -> Result<Value> {
        match operation {
            "open_binary" => {
                let parsed: BinjaOpenArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.open_binary args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let target = validate_existing_file(&parsed.path, "Binary Ninja target file")?;
                {
                    let guard = self.sessions.lock().await;
                    if guard.len() >= MAX_BINJA_SESSIONS {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Maximum of {MAX_BINJA_SESSIONS} concurrent Binary Ninja sessions reached; close one first"
                            ),
                        });
                    }
                }
                let python = resolve_python_executable(
                    parsed.python_path,
                    BINJA_PYTHON_ENV,
                    BINJA_UV_TOOL,
                    BINJA_TOOL_LABEL,
                    BINJA_MISSING_PYTHON_MSG,
                )?;
                let api_dir = resolve_api_dir(parsed.api_dir)?;
                let sid = format!("binja-{}", SESSION_SEQ.fetch_add(1, Ordering::Relaxed));
                let init_req = json!({
                    "path": target.to_string_lossy(),
                    "analyze": parsed.analyze,
                    "api_dir": api_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    "session_id": sid,
                });
                let (worker, ready) = PersistentPythonWorker::spawn(
                    &python,
                    &[],
                    BINJA_WORKER_SOURCE,
                    "umbra_binja_worker.py",
                    &init_req,
                    timeout_ms,
                    BINJA_TOOL_LABEL,
                )
                .await?;
                {
                    let mut guard = self.sessions.lock().await;
                    guard.insert(
                        sid,
                        BinjaSession {
                            worker,
                            input_path: target,
                        },
                    );
                }
                Ok(ready)
            }
            "close_binary" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaEmptyArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.close_binary args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let session = {
                    let mut guard = self.sessions.lock().await;
                    guard
                        .remove(sid)
                        .ok_or_else(|| DebugError::SessionNotFound {
                            id: sid.to_string(),
                        })?
                };
                let input_path = session.input_path.to_string_lossy().into_owned();
                session.worker.shutdown(timeout_ms).await;
                Ok(json!({
                    "session_id": sid,
                    "status": "closed",
                    "input_path": input_path,
                }))
            }
            "binary_info" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaEmptyArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.binary_info args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                self.call_session(sid, &json!({ "op": "binary_info" }), timeout_ms)
                    .await
            }
            "functions" | "strings" | "imports" | "exports" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaListArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.{operation} args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let limit = validate_limit(parsed.limit)?;
                let filter = normalize_filter(parsed.filter.as_deref())?;
                self.call_session(
                    sid,
                    &json!({
                        "op": operation,
                        "filter": filter,
                        "offset": parsed.offset,
                        "limit": limit,
                    }),
                    timeout_ms,
                )
                .await
            }
            "function_at" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaAddressArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.function_at args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                self.call_session(
                    sid,
                    &json!({ "op": "function_at", "address": parsed.address.0 }),
                    timeout_ms,
                )
                .await
            }
            "decompile" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaDecompileArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.decompile args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let il_level = validate_il_level(parsed.il_level)?;
                self.call_session(
                    sid,
                    &json!({
                        "op": "decompile",
                        "address": parsed.address.0,
                        "il_level": il_level,
                    }),
                    timeout_ms,
                )
                .await
            }
            "disassemble" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaDisassembleArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.disassemble args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                if parsed.max_instructions == 0 || parsed.max_instructions > MAX_DISASM_INSNS {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "max_instructions must be between 1 and {MAX_DISASM_INSNS}, got {}",
                            parsed.max_instructions
                        ),
                    });
                }
                self.call_session(
                    sid,
                    &json!({
                        "op": "disassemble",
                        "address": parsed.address.0,
                        "max_instructions": parsed.max_instructions,
                    }),
                    timeout_ms,
                )
                .await
            }
            "xrefs_to" | "xrefs_from" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaXrefsArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.{operation} args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let limit = validate_limit(parsed.limit)?;
                self.call_session(
                    sid,
                    &json!({
                        "op": operation,
                        "address": parsed.address.0,
                        "offset": parsed.offset,
                        "limit": limit,
                    }),
                    timeout_ms,
                )
                .await
            }
            "read_bytes" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaReadBytesArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.read_bytes args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                if parsed.size == 0 || parsed.size > MAX_READ_BYTES {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "size must be between 1 and {MAX_READ_BYTES}, got {}",
                            parsed.size
                        ),
                    });
                }
                self.call_session(
                    sid,
                    &json!({
                        "op": "read_bytes",
                        "address": parsed.address.0,
                        "size": parsed.size,
                    }),
                    timeout_ms,
                )
                .await
            }
            "rename" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaRenameArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.rename args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                if parsed.name.trim().is_empty() {
                    return Err(DebugError::InvalidParameter {
                        message: "name must not be empty".to_string(),
                    });
                }
                self.call_session(
                    sid,
                    &json!({
                        "op": "rename",
                        "address": parsed.address.0,
                        "name": parsed.name.trim(),
                    }),
                    timeout_ms,
                )
                .await
            }
            "set_comment" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaCommentArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.set_comment args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                self.call_session(
                    sid,
                    &json!({
                        "op": "set_comment",
                        "address": parsed.address.0,
                        "comment": parsed.comment,
                    }),
                    timeout_ms,
                )
                .await
            }
            "save_database" => {
                let sid = require_session_id(session_id)?;
                let parsed: BinjaSaveDatabaseArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.binja.save_database args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let out_trimmed = parsed.output_path.trim();
                if out_trimmed.is_empty() {
                    return Err(DebugError::InvalidParameter {
                        message: "output_path must not be empty".to_string(),
                    });
                }
                let out_path = Path::new(out_trimmed);
                if out_path.exists() && !parsed.overwrite {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "Refusing to overwrite existing output_path `{}` without overwrite=true",
                            out_path.display()
                        ),
                    });
                }
                self.call_session(
                    sid,
                    &json!({
                        "op": "save_database",
                        "output_path": out_trimmed,
                    }),
                    timeout_ms,
                )
                .await
            }
            other => Err(DebugError::InvalidParameter {
                message: format!("Unknown static.binja operation: {other}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binja_validates_bounds_session_and_missing_runtime() {
        let manager = BinjaManager::default();
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let missing_py = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_binja_py__.exe");

        let open_err = manager
            .dispatch(
                "open_binary",
                None,
                json!({
                    "path": cargo_toml,
                    "python_path": missing_py,
                }),
            )
            .await
            .expect_err("missing python_path must return NotSupported");
        assert!(matches!(open_err, DebugError::NotSupported { .. }));

        let il_err = manager
            .dispatch(
                "decompile",
                Some("binja-missing"),
                json!({
                    "address": "0x1000",
                    "il_level": "invalid_il",
                }),
            )
            .await
            .expect_err("invalid il_level must return InvalidParameter");
        assert!(matches!(il_err, DebugError::InvalidParameter { .. }));

        let bytes_err = manager
            .dispatch(
                "read_bytes",
                Some("binja-missing"),
                json!({
                    "address": "0x1000",
                    "size": 0,
                }),
            )
            .await
            .expect_err("zero byte read must fail");
        assert!(matches!(bytes_err, DebugError::InvalidParameter { .. }));

        let missing_sess = manager
            .dispatch("binary_info", Some("binja-missing"), json!({}))
            .await
            .expect_err("unknown session_id must fail");
        assert!(matches!(missing_sess, DebugError::SessionNotFound { .. }));
    }
}
