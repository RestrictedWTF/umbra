use common::{DebugError, Result};
use models::Address;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

fn yes() -> bool {
    true
}

fn open_timeout() -> u32 {
    120_000
}

fn exec_timeout() -> u32 {
    60_000
}

fn default_timeout() -> u32 {
    30_000
}

fn page_limit() -> usize {
    100
}

fn ref_limit() -> usize {
    20
}

fn small_limit() -> usize {
    64
}

fn disasm_count() -> u32 {
    32
}

fn decompile_max_lines() -> u32 {
    250
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Dispatcher {
    Read,
    Call,
}

impl Dispatcher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "umbra_read",
            Self::Call => "umbra_call",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    OpenDatabase {
        path: String,
        idb_out: Option<String>,
        #[serde(default = "yes")]
        auto_analyse: bool,
        #[serde(default)]
        rebuild: bool,
        #[serde(default)]
        disable_python: bool,
        executable: Option<PathBuf>,
        #[serde(default = "open_timeout")]
        timeout_ms: u32,
    },
    ListDatabases {},
    Reference {
        query: String,
        #[serde(default)]
        offset: usize,
        #[serde(default = "ref_limit")]
        limit: usize,
    },
    ExecutePython {
        code: String,
        #[serde(default = "exec_timeout")]
        timeout_ms: u32,
    },
    SaveDatabase {
        path: Option<String>,
        #[serde(default = "default_timeout")]
        timeout_ms: u32,
    },
    CloseDatabase {
        #[serde(default)]
        save: bool,
        #[serde(default = "default_timeout")]
        timeout_ms: u32,
    },
    Analyze {
        #[serde(default = "open_timeout")]
        timeout_ms: u32,
    },
    AnalysisStatus {},
    DatabaseInfo {},
    Segments {},
    Imports {
        module: Option<String>,
        filter: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    Exports {
        filter: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    Strings {
        query: Option<String>,
        #[serde(default)]
        min_len: usize,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    ListFunctions {
        filter: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    ResolveFunction {
        name: String,
        #[serde(default = "small_limit")]
        limit: usize,
    },
    FunctionAt {
        address: Address,
    },
    ListNames {
        filter: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    ResolveName {
        name: String,
    },
    AddrInfo {
        address: Address,
    },
    Disasm {
        address: Address,
        #[serde(default = "disasm_count")]
        count: u32,
        end_address: Option<Address>,
    },
    Decompile {
        address: Option<Address>,
        name: Option<String>,
        #[serde(default = "decompile_max_lines")]
        max_lines: u32,
    },
    StackFrame {
        address: Option<Address>,
        name: Option<String>,
    },
    BasicBlocks {
        address: Option<Address>,
        name: Option<String>,
    },
    XrefsTo {
        address: Address,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    XrefsFrom {
        address: Address,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    Callers {
        address: Option<Address>,
        name: Option<String>,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    Callees {
        address: Option<Address>,
        name: Option<String>,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    GetBytes {
        address: Address,
        size: u32,
    },
    FindBytes {
        pattern: String,
        start_address: Option<Address>,
        end_address: Option<Address>,
        #[serde(default = "small_limit")]
        limit: usize,
    },
    SearchText {
        query: String,
        start_address: Option<Address>,
        #[serde(default = "small_limit")]
        limit: usize,
    },
    LocalTypes {
        filter: Option<String>,
        #[serde(default)]
        offset: usize,
        #[serde(default = "page_limit")]
        limit: usize,
    },
    StructInfo {
        name: Option<String>,
        ordinal: Option<u32>,
    },
    GetComment {
        address: Address,
    },
    Rename {
        address: Option<Address>,
        current_name: Option<String>,
        new_name: String,
    },
    SetComment {
        address: Address,
        comment: String,
        #[serde(default)]
        repeatable: bool,
        #[serde(default)]
        function_comment: bool,
    },
    SetType {
        address: Option<Address>,
        name: Option<String>,
        decl: String,
    },
    DeclareType {
        decl: String,
        #[serde(default)]
        replace: bool,
    },
}

pub struct OperationEntry {
    pub operation: &'static str,
    pub description: &'static str,
    pub session_required: bool,
    pub mutates_state: bool,
    pub dispatcher: Dispatcher,
    pub effects: &'static str,
    pub prerequisites: &'static str,
    pub limitations: Option<&'static str>,
    pub schema: Value,
}

fn invalid(message: impl Into<String>) -> DebugError {
    DebugError::InvalidParameter {
        message: message.into(),
    }
}

fn text(value: &str, field: &str, allow_newlines: bool, max_len: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max_len
        || value.contains('\0')
        || (!allow_newlines && value.chars().any(|c| matches!(c, '\r' | '\n')))
    {
        return Err(invalid(format!(
            "{field} must contain 1 to {max_len} valid characters without NUL"
        )));
    }
    Ok(())
}

fn optional_text(
    value: Option<&str>,
    field: &str,
    allow_empty: bool,
    max_len: usize,
) -> Result<()> {
    if let Some(value) = value {
        if (!allow_empty && value.is_empty())
            || value.len() > max_len
            || value.contains('\0')
            || value.chars().any(|c| matches!(c, '\r' | '\n'))
        {
            return Err(invalid(format!(
                "{field} must contain bounded valid characters without NUL or line breaks"
            )));
        }
    }
    Ok(())
}

fn validate_target_pair(address: Option<Address>, name: Option<&str>, field: &str) -> Result<()> {
    if address.is_some() == name.is_some() {
        return Err(invalid(format!(
            "provide exactly one of address and {field}"
        )));
    }
    optional_text(name, field, false, 1024)
}

fn validate_limit(limit: usize, max: usize, name: &str) -> Result<()> {
    if limit == 0 || limit > max {
        return Err(invalid(format!("{name} must be between 1 and {max}")));
    }
    Ok(())
}

impl Operation {
    pub fn parse(operation: &str, arguments: Value) -> Result<Self> {
        let request: Self =
            serde_json::from_value(json!({"operation": operation, "arguments": arguments}))?;
        request.validate()?;
        Ok(request)
    }

    pub fn arguments(&self) -> Result<Value> {
        Ok(serde_json::to_value(self)?["arguments"].clone())
    }

    pub fn timeout_ms(&self) -> u32 {
        match self {
            Self::OpenDatabase { timeout_ms, .. }
            | Self::ExecutePython { timeout_ms, .. }
            | Self::SaveDatabase { timeout_ms, .. }
            | Self::CloseDatabase { timeout_ms, .. }
            | Self::Analyze { timeout_ms } => *timeout_ms,
            _ => default_timeout(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.timeout_ms() == 0 || self.timeout_ms() > 600_000 {
            return Err(invalid("timeout_ms must be between 1 and 600000"));
        }
        match self {
            Self::OpenDatabase {
                path,
                idb_out,
                executable,
                ..
            } => {
                text(path, "path", false, 32768)?;
                optional_text(idb_out.as_deref(), "idb_out", false, 32768)?;
                if let Some(executable) = executable {
                    if !executable.is_absolute() {
                        return Err(invalid("executable must be an absolute IDA host path"));
                    }
                    text(&executable.to_string_lossy(), "executable", false, 32768)?;
                }
            }
            Self::Reference { query, limit, .. } => {
                text(query, "query", false, 512)?;
                validate_limit(*limit, 100, "limit")?;
            }
            Self::ExecutePython { code, .. } => text(code, "code", true, 262_144)?,
            Self::SaveDatabase { path, .. } => {
                optional_text(path.as_deref(), "path", false, 32768)?;
            }
            Self::Imports {
                module,
                filter,
                limit,
                ..
            } => {
                optional_text(module.as_deref(), "module", false, 512)?;
                optional_text(filter.as_deref(), "filter", false, 512)?;
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::Exports { filter, limit, .. }
            | Self::ListFunctions { filter, limit, .. }
            | Self::ListNames { filter, limit, .. }
            | Self::LocalTypes { filter, limit, .. } => {
                optional_text(filter.as_deref(), "filter", false, 512)?;
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::Strings { query, limit, .. } => {
                optional_text(query.as_deref(), "query", false, 512)?;
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::ResolveFunction { name, limit } => {
                text(name, "name", false, 1024)?;
                validate_limit(*limit, 500, "limit")?;
            }
            Self::ResolveName { name } => text(name, "name", false, 1024)?,
            Self::Disasm {
                address,
                count,
                end_address,
            } => {
                if *count == 0 || *count > 4096 {
                    return Err(invalid("count must be between 1 and 4096"));
                }
                if let Some(end_address) = end_address {
                    if end_address.0 <= address.0 {
                        return Err(invalid("end_address must be greater than address"));
                    }
                    if end_address.0.saturating_sub(address.0) > 262_144 {
                        return Err(invalid("disasm range cannot exceed 262144 bytes"));
                    }
                }
            }
            Self::Decompile {
                address,
                name,
                max_lines,
            } => {
                validate_target_pair(*address, name.as_deref(), "name")?;
                if *max_lines == 0 || *max_lines > 4096 {
                    return Err(invalid("max_lines must be between 1 and 4096"));
                }
            }
            Self::StackFrame { address, name } | Self::BasicBlocks { address, name } => {
                validate_target_pair(*address, name.as_deref(), "name")?;
            }
            Self::XrefsTo { limit, .. } | Self::XrefsFrom { limit, .. } => {
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::Callers {
                address,
                name,
                limit,
            }
            | Self::Callees {
                address,
                name,
                limit,
            } => {
                validate_target_pair(*address, name.as_deref(), "name")?;
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::GetBytes { address, size } => {
                if *size == 0
                    || *size > 262_144
                    || address.0.checked_add(*size as u64 - 1).is_none()
                {
                    return Err(invalid(
                        "size must be between 1 and 262144 without address overflow",
                    ));
                }
            }
            Self::FindBytes {
                pattern,
                start_address,
                end_address,
                limit,
            } => {
                text(pattern, "pattern", false, 4096)?;
                if let (Some(start), Some(end)) = (start_address, end_address) {
                    if end.0 <= start.0 {
                        return Err(invalid("end_address must be greater than start_address"));
                    }
                }
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::SearchText { query, limit, .. } => {
                text(query, "query", false, 512)?;
                validate_limit(*limit, 1000, "limit")?;
            }
            Self::StructInfo { name, ordinal } => {
                if name.is_none() == ordinal.is_none() {
                    return Err(invalid("provide exactly one of name and ordinal"));
                }
                optional_text(name.as_deref(), "name", false, 512)?;
                if *ordinal == Some(0) {
                    return Err(invalid("ordinal must be positive"));
                }
            }
            Self::Rename {
                address,
                current_name,
                new_name,
            } => {
                validate_target_pair(*address, current_name.as_deref(), "current_name")?;
                text(new_name, "new_name", false, 1024)?;
            }
            Self::SetComment { comment, .. } => {
                if comment.len() > 32768 || comment.contains('\0') {
                    return Err(invalid(
                        "comment must contain at most 32768 bytes without NUL",
                    ));
                }
            }
            Self::SetType {
                address,
                name,
                decl,
            } => {
                validate_target_pair(*address, name.as_deref(), "name")?;
                text(decl, "decl", true, 32768)?;
            }
            Self::DeclareType { decl, .. } => text(decl, "decl", true, 32768)?,
            _ => {}
        }
        Ok(())
    }
}

struct Metadata {
    description: &'static str,
    session_required: bool,
    mutates_state: bool,
    dispatcher: Dispatcher,
    effects: &'static str,
    prerequisites: &'static str,
    limitations: Option<&'static str>,
}

fn metadata(operation: &str) -> Metadata {
    match operation {
        "open_database" => Metadata {
            description: "Open a binary executable or existing .i64/.idb in an isolated headless IDA worker and return a session_id.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Starts an isolated IDA worker process; for raw inputs creates or reuses an .i64 after SHA-256 verification and runs auto-analysis when auto_analyse is true.",
            prerequisites: "Requires Umbra IDA host runtime (UMBRA_IDA_HOST or sibling binary) and licensed IDA Pro 9.4 (IDADIR or configured user path).",
            limitations: Some("Each open session binds one IDA worker process and database lock. Pass session_id to subsequent static.ida.* operations."),
        },
        "list_databases" => Metadata {
            description: "List active IDA database sessions owned by this Umbra server.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only session table inspection; does not start an IDA worker.",
            prerequisites: "None.",
            limitations: None,
        },
        "reference" => Metadata {
            description: "Search offline IDAPython and ida-domain API signatures and examples by task or symbol name.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only static reference lookup; does not start IDA or run Python.",
            prerequisites: "None; indexes local IDA Python files automatically when IDADIR exists.",
            limitations: None,
        },
        "execute_python" => Metadata {
            description: "Run Python (IDAPython / ida-domain) inside the open database worker and return stdout, stderr, and trailing expression JSON.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes arbitrary Python in the IDA worker process and can read or mutate the open database.",
            prerequisites: "Open IDA session with Python enabled (fails when UMBRA_IDA_DISABLE_PYTHON=1 or disable_python=true).",
            limitations: Some("Always routed exclusively through umbra_call regardless of script content."),
        },
        "save_database" => Metadata {
            description: "Persist pending renames, comments, types, and patches in an open IDA database to disk without closing the session.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes the IDB file (.i64/.idb) to disk and flushes database modifications.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "close_database" => Metadata {
            description: "Close an open IDA database session, terminate its worker, and release database locks.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Closes the database (saving first only when save=true; default save=false discards unsaved edits) and shuts down the isolated IDA worker.",
            prerequisites: "Open IDA session_id.",
            limitations: Some("Defaults to save=false so callers control persistence explicitly with save_database or save=true."),
        },
        "analyze" => Metadata {
            description: "Wait for IDA auto-analysis queues to finish on an open database.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Advances IDA auto-analysis queues inside the open database.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "analysis_status" => Metadata {
            description: "Inspect whether IDA auto-analysis has completed on the open database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only inspection of current analysis flags and queue completion.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "database_info" => Metadata {
            description: "Inspect metadata for an open database including path, SHA-256, file type, processor, bitness, image base, and counts.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only inspection of open database metadata.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "segments" => Metadata {
            description: "List memory segments in the open IDA database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only inspection of database segments.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "imports" => Metadata {
            description: "List bounded imported symbols and addresses from external/import segments.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated inspection of import entries.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "exports" => Metadata {
            description: "List bounded binary entry points and exported symbols.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated inspection of entry points and exports.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "strings" => Metadata {
            description: "Search and paginate recognized strings in the open IDA database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only inspection of the IDA string list.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "list_functions" => Metadata {
            description: "List functions in the open IDA database with pagination and substring filter.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated inspection of discovered functions.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "resolve_function" => Metadata {
            description: "Resolve functions matching a name (exact first, then substring) in the open IDA database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only function symbol resolution.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "function_at" => Metadata {
            description: "Resolve the function containing a target address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only function lookup by address.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "list_names" => Metadata {
            description: "List named symbols and globals in the open IDA database with pagination and filtering.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated inspection of database names.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "resolve_name" => Metadata {
            description: "Resolve a named symbol or global label in the open IDA database to its address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only symbol lookup.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "addr_info" => Metadata {
            description: "Inspect segment, containing function, symbol name, and classification flags at an address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only address metadata lookup.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "disasm" => Metadata {
            description: "Disassemble a bounded count or address range starting at address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only instruction decoding from the IDB.",
            prerequisites: "Open IDA session_id.",
            limitations: Some("Bounded at 4096 instructions and 262144 bytes per call."),
        },
        "decompile" => Metadata {
            description: "Decompile the function at address or name to Hex-Rays C pseudocode.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only Hex-Rays decompilation; truncates lines beyond max_lines without mutating the database.",
            prerequisites: "Open IDA session_id and Hex-Rays decompiler for the target architecture.",
            limitations: Some("Bounded by max_lines (default 250, max 4096) with explicit truncated metadata."),
        },
        "stack_frame" => Metadata {
            description: "Inspect stack frame layout, regions, and member variables for a function.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only stack frame inspection.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "basic_blocks" => Metadata {
            description: "Inspect control-flow basic blocks and successor/predecessor edges of a function.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CFG basic block inspection.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "xrefs_to" => Metadata {
            description: "List bounded incoming cross-references pointing to address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only bounded xref traversal.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "xrefs_from" => Metadata {
            description: "List bounded outgoing cross-references originating at address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only bounded xref traversal.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "callers" => Metadata {
            description: "List functions with incoming code cross-references to the target function.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only caller lookup.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "callees" => Metadata {
            description: "List external functions called by instructions inside the target function.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only callee lookup.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "get_bytes" => Metadata {
            description: "Read a bounded byte range from the open IDA database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only byte inspection.",
            prerequisites: "Open IDA session_id.",
            limitations: Some("Transfers are capped at 262144 bytes."),
        },
        "find_bytes" => Metadata {
            description: "Search loaded segments for a hex byte pattern with optional '??' wildcards.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only bounded byte-pattern search across database segments.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "search_text" => Metadata {
            description: "Search recognized text in the database from an optional start address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only bounded text search.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "local_types" => Metadata {
            description: "List paginated local type library entries in the open IDA database.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local type enumeration.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "struct_info" => Metadata {
            description: "Inspect a UDT/struct definition and its fields by type name or ordinal.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only UDT member inspection.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "get_comment" => Metadata {
            description: "Read regular, repeatable, and function comments at an address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only comment inspection.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "rename" => Metadata {
            description: "Rename an exact address or symbol/function in the open IDA database.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates symbol naming in the in-memory IDB (persist with save_database).",
            prerequisites: "Open IDA session_id and unambiguous target address or current_name.",
            limitations: None,
        },
        "set_comment" => Metadata {
            description: "Set or clear a regular, repeatable, or function comment at an address.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates comments in the in-memory IDB (persist with save_database).",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "set_type" => Metadata {
            description: "Apply a C type declaration at an address or named symbol in the open IDA database.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates type information at the target item in the in-memory IDB.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        "declare_type" => Metadata {
            description: "Declare a C struct, enum, or typedef in the open database local type library.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates the open database's local type library.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
        _ => Metadata {
            description: "Static IDA operation.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "May inspect or mutate database state.",
            prerequisites: "Open IDA session_id.",
            limitations: None,
        },
    }
}

pub fn entries() -> Vec<OperationEntry> {
    let schema = schemars::schema_for!(Operation).to_value();
    let variants = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array);
    let mut items = Vec::new();
    if let Some(variants) = variants {
        for variant in variants {
            let properties = &variant["properties"];
            let Some(operation) = properties["operation"]["const"].as_str() else {
                continue;
            };
            let mut arguments = properties
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({"type":"object","additionalProperties":false}));
            if let Some(defs) = schema.get("$defs") {
                arguments["$defs"] = defs.clone();
            }
            let meta = metadata(operation);
            items.push(OperationEntry {
                operation: leak_known_name(operation),
                description: meta.description,
                session_required: meta.session_required,
                mutates_state: meta.mutates_state,
                dispatcher: meta.dispatcher,
                effects: meta.effects,
                prerequisites: meta.prerequisites,
                limitations: meta.limitations,
                schema: arguments,
            });
        }
    }
    items.sort_by(|a, b| a.operation.cmp(b.operation));
    items
}

fn leak_known_name(name: &str) -> &'static str {
    match name {
        "open_database" => "open_database",
        "list_databases" => "list_databases",
        "reference" => "reference",
        "execute_python" => "execute_python",
        "save_database" => "save_database",
        "close_database" => "close_database",
        "analyze" => "analyze",
        "analysis_status" => "analysis_status",
        "database_info" => "database_info",
        "segments" => "segments",
        "imports" => "imports",
        "exports" => "exports",
        "strings" => "strings",
        "list_functions" => "list_functions",
        "resolve_function" => "resolve_function",
        "function_at" => "function_at",
        "list_names" => "list_names",
        "resolve_name" => "resolve_name",
        "addr_info" => "addr_info",
        "disasm" => "disasm",
        "decompile" => "decompile",
        "stack_frame" => "stack_frame",
        "basic_blocks" => "basic_blocks",
        "xrefs_to" => "xrefs_to",
        "xrefs_from" => "xrefs_from",
        "callers" => "callers",
        "callees" => "callees",
        "get_bytes" => "get_bytes",
        "find_bytes" => "find_bytes",
        "search_text" => "search_text",
        "local_types" => "local_types",
        "struct_info" => "struct_info",
        "get_comment" => "get_comment",
        "rename" => "rename",
        "set_comment" => "set_comment",
        "set_type" => "set_type",
        "declare_type" => "declare_type",
        other => Box::leak(other.to_string().into_boxed_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_operations_exclude_mutations_and_python_execution() {
        let items = entries();
        let by_name: std::collections::HashMap<_, _> =
            items.iter().map(|e| (e.operation, e)).collect();
        for read_op in [
            "list_databases",
            "reference",
            "strings",
            "xrefs_to",
            "function_at",
            "decompile",
            "callers",
            "get_comment",
        ] {
            let entry = by_name[read_op];
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(!entry.mutates_state);
        }
        for call_op in [
            "open_database",
            "execute_python",
            "save_database",
            "close_database",
            "rename",
            "set_comment",
            "set_type",
            "declare_type",
            "analyze",
        ] {
            let entry = by_name[call_op];
            assert_eq!(entry.dispatcher, Dispatcher::Call);
            assert!(entry.mutates_state);
        }
    }

    #[test]
    fn validates_unknown_fields_and_bounds() {
        assert!(Operation::parse("strings", json!({"typo": 1})).is_err());
        assert!(Operation::parse("get_bytes", json!({"address": "0x1000", "size": 0})).is_err());
        assert!(Operation::parse(
            "get_bytes",
            json!({"address": "0xffffffffffffffff", "size": 2})
        )
        .is_err());
        assert!(Operation::parse("get_bytes", json!({"address": "0x1000", "size": 16})).is_ok());
        assert!(Operation::parse("rename", json!({"new_name": "foo"})).is_err());
        assert!(Operation::parse(
            "rename",
            json!({"address": "0x1000", "current_name": "old", "new_name": "foo"})
        )
        .is_err());
        assert!(
            Operation::parse("rename", json!({"address": "0x1000", "new_name": "foo"})).is_ok()
        );
    }
}
