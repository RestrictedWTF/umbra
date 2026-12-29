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
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

const GHIDRA_PYTHON_ENV: &str = "UMBRA_GHIDRA_PYTHON";
const GHIDRA_DIR_ENV: &str = "UMBRA_GHIDRA_INSTALL_DIR";
const GHIDRA_UV_TOOL: &str = "pyghidra";
const GHIDRA_TOOL_LABEL: &str = "Ghidra";
const GHIDRA_MISSING_PYTHON_MSG: &str =
    "PyGhidra Python environment not found. Install it with `uv tool install pyghidra` or set UMBRA_GHIDRA_PYTHON / python_path.";
const GHIDRA_MISSING_DIR_MSG: &str =
    "Ghidra installation not found. Set GHIDRA_INSTALL_DIR / UMBRA_GHIDRA_INSTALL_DIR / ghidra_install_dir or install Ghidra under C:\\Dev\\ghidra.";
const GHIDRA_WORKER_SOURCE: &str = include_str!("ghidra_worker.py");
const MAX_GHIDRA_SESSIONS: usize = 4;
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

struct GhidraSession {
    worker: PersistentPythonWorker,
    input_path: PathBuf,
    temp_project_dir: Option<PathBuf>,
}

#[derive(Default)]
pub struct GhidraManager {
    sessions: Mutex<HashMap<String, GhidraSession>>,
}

impl GhidraManager {
    pub async fn close_all(&self) {
        let drained: Vec<GhidraSession> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in drained {
            session.worker.shutdown(5_000).await;
            if let Some(dir) = session.temp_project_dir {
                let _ = fs::remove_dir_all(dir);
            }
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
            .request(request, timeout_ms, GHIDRA_TOOL_LABEL)
            .await;
        if session.worker.is_healthy() {
            let mut guard = self.sessions.lock().await;
            guard.insert(session_id.to_string(), session);
        } else {
            session.worker.shutdown(1_000).await;
            if let Some(dir) = session.temp_project_dir {
                let _ = fs::remove_dir_all(dir);
            }
        }
        res
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraOpenArgs {
    path: String,
    #[serde(default = "default_true")]
    analyze: bool,
    #[serde(default)]
    project_location: Option<String>,
    #[serde(default)]
    project_name: Option<String>,
    #[serde(default)]
    ghidra_install_dir: Option<PathBuf>,
    #[serde(default)]
    python_path: Option<PathBuf>,
    #[serde(default = "default_triage_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraEmptyArgs {
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraListArgs {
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
struct GhidraAddressArgs {
    address: Address,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraDecompileArgs {
    address: Address,
    #[serde(default)]
    decompile_timeout_secs: Option<u32>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraDisassembleArgs {
    address: Address,
    #[serde(default = "default_disasm_insns")]
    max_instructions: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraXrefsArgs {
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
struct GhidraReadBytesArgs {
    address: Address,
    #[serde(default = "default_read_bytes_size")]
    size: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraRenameArgs {
    address: Address,
    name: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GhidraCommentArgs {
    address: Address,
    comment: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "open_program",
            description: "Import and auto-analyze a binary into an isolated Ghidra `pyghidra` worker session and return `session_id` and `program_info`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns an isolated JVM/PyGhidra worker, creates or opens a Ghidra project, and analyzes the target binary.",
            prerequisites: "Ghidra (`GHIDRA_INSTALL_DIR` / `UMBRA_GHIDRA_INSTALL_DIR` / `C:\\Dev\\ghidra`), JDK 21+, and Python with `pyghidra` (`uv tool install pyghidra`).",
            limitations: Some("Maximum of 4 concurrent Ghidra sessions; temporary project directories are deleted automatically on close."),
            schema: schemars::schema_for!(GhidraOpenArgs).to_value(),
        },
        OperationEntry {
            operation: "program_info",
            description: "Return language/compiler IDs, image base, memory blocks, function count, and `input_sha256` for an open Ghidra session.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads Ghidra Program metadata without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(GhidraEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "functions",
            description: "List and filter functions discovered in an open Ghidra program with bounded pagination.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Enumerates Ghidra functions without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 functions per call."),
            schema: schemars::schema_for!(GhidraListArgs).to_value(),
        },
        OperationEntry {
            operation: "function_at",
            description: "Resolve the Ghidra function containing or starting at `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries Ghidra FunctionManager and comments without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(GhidraAddressArgs).to_value(),
        },
        OperationEntry {
            operation: "decompile",
            description: "Decompile the Ghidra function at `address` into C pseudocode using `DecompInterface`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Invokes Ghidra's native C++ decompiler over `DecompInterface` without modifying the program database.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Per-function decompilation timeout defaults to 30 seconds (max 120s)."),
            schema: schemars::schema_for!(GhidraDecompileArgs).to_value(),
        },
        OperationEntry {
            operation: "disassemble",
            description: "Read decoded Ghidra `Listing` instructions starting at `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads decoded Ghidra instructions and raw bytes without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Capped at 500 instructions per call."),
            schema: schemars::schema_for!(GhidraDisassembleArgs).to_value(),
        },
        OperationEntry {
            operation: "strings",
            description: "List and filter defined strings in the open Ghidra program with pagination.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Enumerates defined string data items without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 strings per call."),
            schema: schemars::schema_for!(GhidraListArgs).to_value(),
        },
        OperationEntry {
            operation: "imports",
            description: "List and filter external/imported symbols in the open Ghidra program.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads Ghidra SymbolTable external symbols without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 imports per call."),
            schema: schemars::schema_for!(GhidraListArgs).to_value(),
        },
        OperationEntry {
            operation: "exports",
            description: "List and filter external entry-point/exported symbols in the open Ghidra program.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads Ghidra external entry points without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 exports per call."),
            schema: schemars::schema_for!(GhidraListArgs).to_value(),
        },
        OperationEntry {
            operation: "xrefs_to",
            description: "Enumerate incoming references targeting `address` in the open Ghidra program.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads Ghidra ReferenceManager incoming references without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 references per call."),
            schema: schemars::schema_for!(GhidraXrefsArgs).to_value(),
        },
        OperationEntry {
            operation: "xrefs_from",
            description: "Enumerate outgoing references originating from `address` in the open Ghidra program.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads Ghidra ReferenceManager outgoing references without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Page limit is capped at 500 references per call."),
            schema: schemars::schema_for!(GhidraXrefsArgs).to_value(),
        },
        OperationEntry {
            operation: "read_bytes",
            description: "Read up to 65536 bytes from Ghidra program memory at `address`.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads initialized bytes from Ghidra Memory without modifying the project.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Read size is capped at 65536 bytes per call."),
            schema: schemars::schema_for!(GhidraReadBytesArgs).to_value(),
        },
        OperationEntry {
            operation: "rename",
            description: "Rename a function, primary symbol, or create a user label at `address` inside a Ghidra transaction.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Commits a symbol/function rename transaction inside the open Ghidra program.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Call `save_program` to flush project modifications when using a persistent `project_location`."),
            schema: schemars::schema_for!(GhidraRenameArgs).to_value(),
        },
        OperationEntry {
            operation: "set_comment",
            description: "Set an EOL comment at `address` inside a Ghidra transaction.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Commits an EOL comment transaction inside the open Ghidra program.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: Some("Call `save_program` to flush project modifications when using a persistent `project_location`."),
            schema: schemars::schema_for!(GhidraCommentArgs).to_value(),
        },
        OperationEntry {
            operation: "save_program",
            description: "Save changes to the open Ghidra program within its project.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Persists pending Ghidra program transactions to the active project store.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(GhidraEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "close_program",
            description: "Close an active Ghidra session, shut down its PyGhidra/JVM worker, and delete temporary Umbra project files.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Shuts down the isolated PyGhidra/JVM worker and cleans up temporary project files.",
            prerequisites: "Active Ghidra `session_id`.",
            limitations: None,
            schema: schemars::schema_for!(GhidraEmptyArgs).to_value(),
        },
    ]
}

fn is_valid_ghidra_dir(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    dir.join("support").join("analyzeHeadless.bat").is_file()
        || dir.join("support").join("analyzeHeadless").is_file()
}

fn scan_ghidra_parent(parent: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(parent).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|item| item.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().contains("ghidra"))
        })
        .filter(|p| is_valid_ghidra_dir(p))
        .collect();
    dirs.sort();
    dirs.pop()
}

fn resolve_ghidra_install_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        if is_valid_ghidra_dir(&dir) {
            return Ok(dir);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "Ghidra install directory invalid or missing support/analyzeHeadless: {}",
                dir.display()
            ),
        });
    }

    for var in [GHIDRA_DIR_ENV, "GHIDRA_INSTALL_DIR"] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let dir = PathBuf::from(val);
            if is_valid_ghidra_dir(&dir) {
                return Ok(dir);
            }
            return Err(DebugError::NotSupported {
                message: format!(
                    "{var} points to invalid Ghidra install directory: {}",
                    dir.display()
                ),
            });
        }
    }

    let direct_parents = [
        r"C:\Dev\ghidra",
        r"C:\Tools\ghidra",
        r"C:\Dev",
        r"C:\Tools",
        r"C:\Program Files",
        r"/opt",
    ];
    for parent in direct_parents {
        if let Some(found) = scan_ghidra_parent(Path::new(parent)) {
            return Ok(found);
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|v| !v.is_empty())
    {
        if let Some(found) = scan_ghidra_parent(&PathBuf::from(home)) {
            return Ok(found);
        }
    }

    Err(DebugError::NotSupported {
        message: GHIDRA_MISSING_DIR_MSG.to_string(),
    })
}

fn create_temp_project_dir() -> Result<PathBuf> {
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = std::env::temp_dir().join(format!("umbra_ghidra_proj_{pid}_{seq}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(DebugError::Target {
                    message: format!("Failed to create temporary Ghidra project directory: {e}"),
                });
            }
        }
    }
    Err(DebugError::Target {
        message: "Exhausted temporary directory attempts for Ghidra project".to_string(),
    })
}

fn require_session_id(session_id: Option<&str>) -> Result<&str> {
    session_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: "session_id is required for this static.ghidra operation".to_string(),
        })
}

impl GhidraManager {
    pub async fn dispatch(
        &self,
        operation: &str,
        session_id: Option<&str>,
        args: Value,
    ) -> Result<Value> {
        match operation {
            "open_program" => {
                let parsed: GhidraOpenArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.open_program args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let target = validate_existing_file(&parsed.path, "Ghidra target file")?;
                {
                    let guard = self.sessions.lock().await;
                    if guard.len() >= MAX_GHIDRA_SESSIONS {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Maximum of {MAX_GHIDRA_SESSIONS} concurrent Ghidra sessions reached; close one first"
                            ),
                        });
                    }
                }
                let install_dir = resolve_ghidra_install_dir(parsed.ghidra_install_dir)?;
                let python = resolve_python_executable(
                    parsed.python_path,
                    GHIDRA_PYTHON_ENV,
                    GHIDRA_UV_TOOL,
                    GHIDRA_TOOL_LABEL,
                    GHIDRA_MISSING_PYTHON_MSG,
                )?;

                let (project_dir, temp_project_dir) = match parsed.project_location {
                    Some(loc) if !loc.trim().is_empty() => {
                        let p = PathBuf::from(loc.trim());
                        fs::create_dir_all(&p).map_err(|e| DebugError::Target {
                            message: format!(
                                "Failed to create Ghidra project_location `{}`: {e}",
                                p.display()
                            ),
                        })?;
                        (p, None)
                    }
                    _ => {
                        let tmp = create_temp_project_dir()?;
                        (tmp.clone(), Some(tmp))
                    }
                };
                let project_name = parsed
                    .project_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("umbra_project")
                    .to_string();

                let sid = format!("ghidra-{}", SESSION_SEQ.fetch_add(1, Ordering::Relaxed));
                let install_str = install_dir.to_string_lossy().into_owned();
                let init_req = json!({
                    "path": target.to_string_lossy(),
                    "analyze": parsed.analyze,
                    "project_location": project_dir.to_string_lossy(),
                    "project_name": project_name,
                    "ghidra_install_dir": install_str,
                    "session_id": sid,
                });
                let spawned = PersistentPythonWorker::spawn(
                    &python,
                    &[("GHIDRA_INSTALL_DIR", install_str)],
                    GHIDRA_WORKER_SOURCE,
                    "umbra_ghidra_worker.py",
                    &init_req,
                    timeout_ms,
                    GHIDRA_TOOL_LABEL,
                )
                .await;
                let (worker, ready) = match spawned {
                    Ok(ok) => ok,
                    Err(e) => {
                        if let Some(tmp) = temp_project_dir {
                            let _ = fs::remove_dir_all(tmp);
                        }
                        return Err(e);
                    }
                };
                {
                    let mut guard = self.sessions.lock().await;
                    guard.insert(
                        sid,
                        GhidraSession {
                            worker,
                            input_path: target,
                            temp_project_dir,
                        },
                    );
                }
                Ok(ready)
            }
            "close_program" => {
                let sid = require_session_id(session_id)?;
                let parsed: GhidraEmptyArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.close_program args: {e}"),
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
                if let Some(dir) = session.temp_project_dir {
                    let _ = fs::remove_dir_all(dir);
                }
                Ok(json!({
                    "session_id": sid,
                    "status": "closed",
                    "input_path": input_path,
                }))
            }
            "program_info" | "save_program" => {
                let sid = require_session_id(session_id)?;
                let parsed: GhidraEmptyArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.{operation} args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                self.call_session(sid, &json!({ "op": operation }), timeout_ms)
                    .await
            }
            "functions" | "strings" | "imports" | "exports" => {
                let sid = require_session_id(session_id)?;
                let parsed: GhidraListArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.{operation} args: {e}"),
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
                let parsed: GhidraAddressArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.function_at args: {e}"),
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
                let parsed: GhidraDecompileArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.decompile args: {e}"),
                    })?;
                let timeout_ms = validate_timeout(parsed.timeout_ms)?;
                let decompile_timeout_secs = parsed.decompile_timeout_secs.unwrap_or(30);
                if decompile_timeout_secs == 0 || decompile_timeout_secs > 120 {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "decompile_timeout_secs must be between 1 and 120, got {decompile_timeout_secs}"
                        ),
                    });
                }
                self.call_session(
                    sid,
                    &json!({
                        "op": "decompile",
                        "address": parsed.address.0,
                        "decompile_timeout_secs": decompile_timeout_secs,
                    }),
                    timeout_ms,
                )
                .await
            }
            "disassemble" => {
                let sid = require_session_id(session_id)?;
                let parsed: GhidraDisassembleArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.disassemble args: {e}"),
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
                let parsed: GhidraXrefsArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.{operation} args: {e}"),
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
                let parsed: GhidraReadBytesArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.read_bytes args: {e}"),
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
                let parsed: GhidraRenameArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.rename args: {e}"),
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
                let parsed: GhidraCommentArgs =
                    serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                        message: format!("Invalid static.ghidra.set_comment args: {e}"),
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
            other => Err(DebugError::InvalidParameter {
                message: format!("Unknown static.ghidra operation: {other}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ghidra_validates_bounds_sessions_and_missing_runtimes() {
        let manager = GhidraManager::default();
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let missing_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_ghidra_dir__");
        let missing_py = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_pyghidra__.exe");

        let dir_err = manager
            .dispatch(
                "open_program",
                None,
                json!({
                    "path": cargo_toml,
                    "ghidra_install_dir": missing_dir,
                    "python_path": missing_py,
                }),
            )
            .await
            .expect_err("missing ghidra_install_dir must return NotSupported");
        assert!(matches!(dir_err, DebugError::NotSupported { .. }));

        let decomp_err = manager
            .dispatch(
                "decompile",
                Some("ghidra-missing"),
                json!({
                    "address": "0x1000",
                    "decompile_timeout_secs": 0,
                }),
            )
            .await
            .expect_err("zero decompile timeout must return InvalidParameter");
        assert!(matches!(decomp_err, DebugError::InvalidParameter { .. }));

        let insn_err = manager
            .dispatch(
                "disassemble",
                Some("ghidra-missing"),
                json!({
                    "address": "0x1000",
                    "max_instructions": 9999,
                }),
            )
            .await
            .expect_err("oversized max_instructions must fail");
        assert!(matches!(insn_err, DebugError::InvalidParameter { .. }));

        let missing_sess = manager
            .dispatch("program_info", Some("ghidra-missing"), json!({}))
            .await
            .expect_err("unknown session_id must return SessionNotFound");
        assert!(matches!(missing_sess, DebugError::SessionNotFound { .. }));
    }
}
