use common::{DebugError, Result};
use models::{native::BreakpointKind, native::StepMode, Address};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;

fn timeout() -> u32 {
    5000
}

fn frame_count() -> u32 {
    64
}

fn instruction_count() -> u32 {
    16
}

fn match_count() -> u32 {
    256
}

fn pass_count() -> u32 {
    1
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum MemoryBytes {
    Hex(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Launch {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        executable: Option<PathBuf>,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    Attach {
        pid: u32,
        program: Option<String>,
        executable: Option<PathBuf>,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    OpenDump {
        program: String,
        path: String,
        executable: Option<PathBuf>,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    Connect {
        endpoint: String,
        program: Option<String>,
        executable: Option<PathBuf>,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    Detach {},
    ListSessions {},
    Status {},
    Resume {},
    Break {},
    Cancel {},
    Wait {
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    Step {
        mode: StepMode,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    RunUntil {
        address: Address,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    ReadMemory {
        address: Address,
        size: u32,
    },
    WriteMemory {
        address: Address,
        #[serde(deserialize_with = "models::bytes_flexible")]
        #[schemars(with = "MemoryBytes")]
        data: Vec<u8>,
    },
    GetRegisters {},
    RegisterWrite {
        name: String,
        value: Address,
    },
    StackTrace {
        #[serde(default = "frame_count")]
        max_frames: u32,
    },
    ListThreads {},
    ThreadSelect {
        tid: u64,
    },
    ListModules {},
    BreakpointCreate {
        address: Option<Address>,
        expression: Option<String>,
        #[serde(default)]
        kind: BreakpointKind,
        data_size: Option<u32>,
        #[serde(default = "pass_count")]
        pass_count: u32,
        #[serde(default)]
        one_shot: bool,
        condition: Option<String>,
    },
    BreakpointUpdate {
        id: String,
        enabled: Option<bool>,
        pass_count: Option<u32>,
        condition: Option<String>,
    },
    RemoveBreakpoint {
        id: String,
    },
    ListBreakpoints {},
    LookupSymbol {
        symbol: String,
    },
    SymbolAt {
        address: Address,
    },
    ResolveType {
        type_name: String,
    },
    Evaluate {
        expression: String,
    },
    Disassemble {
        address: Address,
        #[serde(default = "instruction_count")]
        count: u32,
    },
    PollEvents {},
    Terminate {},
    Restart {},
    SymbolsPath {
        path: Option<String>,
    },
    SymbolsReload {
        module: Option<String>,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
    MemoryQuery {
        address: Address,
    },
    MemorySearch {
        address: Address,
        size: u32,
        pattern: Vec<u8>,
        #[serde(default = "match_count")]
        max_results: u32,
    },
    MemoryExport {
        address: Address,
        size: u32,
        path: String,
    },
    DumpWrite {
        path: String,
        #[serde(default)]
        full: bool,
        #[serde(default = "timeout")]
        timeout_ms: u32,
    },
}

fn invalid(message: impl Into<String>) -> DebugError {
    DebugError::InvalidParameter {
        message: message.into(),
    }
}

fn text(value: &str, field: &str, empty: bool) -> Result<()> {
    if (!empty && value.is_empty())
        || value.len() > 32768
        || value.chars().any(|c| matches!(c, '\0' | '\n' | '\r'))
    {
        return Err(invalid(format!(
            "{field} must be bounded text without NUL or line breaks"
        )));
    }
    Ok(())
}

fn memory(address: Address, size: usize) -> Result<()> {
    if size == 0 || size > 262144 || address.0.checked_add(size as u64 - 1).is_none() {
        return Err(invalid(
            "memory ranges must contain 1 to 262144 bytes without address overflow",
        ));
    }
    Ok(())
}

impl Operation {
    pub fn parse(operation: &str, arguments: Value) -> Result<Self> {
        let request: Self =
            serde_json::from_value(json!({"operation":operation,"arguments":arguments}))?;
        request.validate()?;
        Ok(request)
    }

    pub fn arguments(&self) -> Result<Value> {
        Ok(serde_json::to_value(self)?["arguments"].clone())
    }

    pub fn creates_session(&self) -> bool {
        matches!(
            self,
            Self::Launch { .. }
                | Self::Attach { .. }
                | Self::OpenDump { .. }
                | Self::Connect { .. }
        )
    }

    pub fn runtime(&self) -> Option<PathBuf> {
        match self {
            Self::Launch { executable, .. }
            | Self::Attach { executable, .. }
            | Self::OpenDump { executable, .. }
            | Self::Connect { executable, .. } => executable.clone(),
            _ => None,
        }
    }

    pub fn timeout_ms(&self) -> u32 {
        match self {
            Self::Launch { timeout_ms, .. }
            | Self::Attach { timeout_ms, .. }
            | Self::OpenDump { timeout_ms, .. }
            | Self::Connect { timeout_ms, .. }
            | Self::Wait { timeout_ms }
            | Self::Step { timeout_ms, .. }
            | Self::RunUntil { timeout_ms, .. }
            | Self::SymbolsReload { timeout_ms, .. }
            | Self::DumpWrite { timeout_ms, .. } => *timeout_ms,
            _ => timeout(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.timeout_ms() == 0 || self.timeout_ms() > 60000 {
            return Err(invalid("timeout_ms must be between 1 and 60000"));
        }
        if let Some(path) = self.runtime() {
            if !path.is_absolute() {
                return Err(invalid(
                    "executable must be an absolute debugger worker path",
                ));
            }
            text(&path.to_string_lossy(), "executable", false)?;
        }
        match self {
            Self::Launch {
                program,
                args,
                cwd,
                env,
                ..
            } => {
                text(program, "program", false)?;
                if args.len() > 1024 || env.len() > 1024 {
                    return Err(invalid("args and env are limited to 1024 entries"));
                }
                let mut total = program.len();
                for arg in args {
                    text(arg, "args", true)?;
                    total += arg.len();
                }
                for (name, value) in env {
                    text(name, "environment name", false)?;
                    text(value, "environment value", true)?;
                    if name.contains('=') {
                        return Err(invalid("environment names cannot contain '='"));
                    }
                    total += name.len() + value.len();
                }
                if total > 262144 {
                    return Err(invalid(
                        "launch arguments and environment exceed 262144 bytes",
                    ));
                }
                if let Some(cwd) = cwd {
                    text(cwd, "cwd", false)?;
                }
            }
            Self::Attach { pid, program, .. } => {
                if *pid == 0 {
                    return Err(invalid("pid must be nonzero"));
                }
                if let Some(program) = program {
                    text(program, "program", false)?;
                }
            }
            Self::OpenDump { program, path, .. } => {
                text(program, "program", false)?;
                text(path, "path", false)?;
            }
            Self::Connect {
                endpoint, program, ..
            } => {
                text(endpoint, "endpoint", false)?;
                if let Some(program) = program {
                    text(program, "program", false)?;
                }
            }
            Self::ReadMemory { address, size } | Self::MemoryExport { address, size, .. } => {
                memory(*address, *size as usize)?
            }
            Self::WriteMemory { address, data } => memory(*address, data.len())?,
            Self::MemorySearch {
                address,
                size,
                pattern,
                max_results,
            } => {
                memory(*address, *size as usize)?;
                if pattern.is_empty()
                    || pattern.len() > *size as usize
                    || *max_results == 0
                    || *max_results > 4096
                {
                    return Err(invalid("pattern must fit the memory range and max_results must be between 1 and 4096"));
                }
            }
            Self::StackTrace { max_frames } if *max_frames == 0 || *max_frames > 512 => {
                return Err(invalid("max_frames must be between 1 and 512"))
            }
            Self::Disassemble { count, .. } if *count == 0 || *count > 4096 => {
                return Err(invalid("count must be between 1 and 4096"))
            }
            Self::ThreadSelect { tid } if *tid == 0 => return Err(invalid("tid must be nonzero")),
            Self::RegisterWrite { name, .. } => {
                if name.is_empty()
                    || name.len() > 64
                    || !name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
                {
                    return Err(invalid(
                        "register names must contain only letters, numbers, '_' or '$'",
                    ));
                }
            }
            Self::BreakpointCreate {
                address,
                expression,
                data_size,
                pass_count,
                condition,
                ..
            } => {
                if address.is_some() == expression.is_some() {
                    return Err(invalid("provide exactly one of address and expression"));
                }
                if *pass_count == 0 || data_size.is_some_and(|size| !matches!(size, 1 | 2 | 4 | 8))
                {
                    return Err(invalid(
                        "pass_count must be nonzero and data_size must be 1, 2, 4, or 8",
                    ));
                }
                if let Some(expression) = expression {
                    text(expression, "expression", false)?;
                }
                if let Some(condition) = condition {
                    text(condition, "condition", false)?;
                }
            }
            Self::BreakpointUpdate {
                id,
                enabled,
                pass_count,
                condition,
            } => {
                text(id, "id", false)?;
                if enabled.is_none() && pass_count.is_none() && condition.is_none() {
                    return Err(invalid("provide a breakpoint change"));
                }
                if *pass_count == Some(0) {
                    return Err(invalid("pass_count must be nonzero"));
                }
                if let Some(condition) = condition {
                    text(condition, "condition", true)?;
                }
            }
            Self::RemoveBreakpoint { id } => text(id, "id", false)?,
            Self::LookupSymbol { symbol } => {
                text(symbol, "symbol", false)?;
                if symbol.contains(['=', ';', ',', '(', ')', '{', '}']) {
                    return Err(invalid(
                        "symbol must be a symbol name without calls or assignments",
                    ));
                }
            }
            Self::ResolveType { type_name } => text(type_name, "type_name", false)?,
            Self::Evaluate { expression } => text(expression, "expression", false)?,
            Self::SymbolsPath { path: Some(path) } => text(path, "path", true)?,
            Self::SymbolsReload {
                module: Some(module),
                ..
            } => text(module, "module", true)?,
            Self::DumpWrite { path, .. } => text(path, "path", false)?,
            _ => {}
        }
        if let Self::MemoryExport { path, .. } = self {
            text(path, "path", false)?;
        }
        Ok(())
    }
}

pub struct OperationEntry {
    pub operation: &'static str,
    pub description: &'static str,
    pub session_required: bool,
    pub mutates_state: bool,
    pub limitations: Option<&'static str>,
    pub schema: Value,
}

impl OperationEntry {
    fn render(&self, detailed: bool) -> Value {
        let mut value = json!({
            "operation": self.operation,
            "description": self.description,
            "session_required": self.session_required,
            "mutates_state": self.mutates_state,
        });
        if detailed {
            value["arguments_schema"] = self.schema.clone();
        }
        if let Some(notes) = self.limitations {
            value["limitations"] = json!(notes);
        }
        value
    }
}

pub fn entries(backend: &str) -> Vec<OperationEntry> {
    if !matches!(backend, "gdb" | "lldb" | "x64dbg") {
        return Vec::new();
    }
    let schema = schemars::schema_for!(Operation).to_value();
    let variants = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array);
    let mut entries = Vec::new();
    if let Some(variants) = variants {
        for variant in variants {
            let properties = &variant["properties"];
            let Some(name) = properties["operation"]["const"].as_str() else {
                continue;
            };
            let name = if name == "list_sessions" {
                "list_sessions"
            } else if let Some(&supported) = crate::supported_operations(backend)
                .iter()
                .find(|&&s| s == name)
            {
                supported
            } else {
                continue;
            };
            let mut arguments = properties
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({"type":"object","additionalProperties":false}));
            if let Some(defs) = schema.get("$defs") {
                arguments["$defs"] = defs.clone();
            }
            let (description, mutates) = metadata(name);
            let notes = limitations(backend, name);
            entries.push(OperationEntry {
                operation: name,
                description,
                session_required: !matches!(
                    name,
                    "launch" | "attach" | "open_dump" | "connect" | "list_sessions"
                ),
                mutates_state: mutates,
                limitations: (!notes.is_empty()).then_some(notes),
                schema: arguments,
            });
        }
    }
    entries.sort_by(|a, b| a.operation.cmp(b.operation));
    entries
}

struct HelpEntry {
    entry: OperationEntry,
    folded_description: String,
}

fn index(backend: &str) -> Vec<HelpEntry> {
    entries(backend)
        .into_iter()
        .map(|entry| HelpEntry {
            folded_description: entry.description.to_lowercase(),
            entry,
        })
        .collect()
}

fn help_entries(backend: &str) -> &'static [HelpEntry] {
    static GDB: LazyLock<Vec<HelpEntry>> = LazyLock::new(|| index("gdb"));
    static LLDB: LazyLock<Vec<HelpEntry>> = LazyLock::new(|| index("lldb"));
    static X64DBG: LazyLock<Vec<HelpEntry>> = LazyLock::new(|| index("x64dbg"));
    match backend {
        "gdb" => &GDB,
        "lldb" => &LLDB,
        "x64dbg" => &X64DBG,
        _ => &[],
    }
}

pub fn catalogue(backend: &str) -> Vec<Value> {
    help_entries(backend)
        .iter()
        .map(|item| item.entry.render(true))
        .collect()
}

pub fn help(
    backend: &str,
    operation: Option<&str>,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    if !matches!(backend, "gdb" | "lldb" | "x64dbg") {
        return Err(DebugError::NotSupported {
            message: format!("Unknown native backend '{backend}'"),
        });
    }
    if limit == 0 || limit > 100 {
        return Err(invalid("limit must be between 1 and 100"));
    }
    let entries = help_entries(backend);
    if let Some(operation) = operation {
        let index = entries
            .binary_search_by(|item| item.entry.operation.cmp(operation))
            .map_err(|_| invalid(format!("Unknown {backend} operation '{operation}'")))?;
        let mut entry = entries[index].entry.render(true);
        entry["tool"] = json!(backend);
        return Ok(entry);
    }
    let query = query.unwrap_or_default().to_lowercase();
    let range = offset..offset.saturating_add(limit);
    let mut operations = Vec::with_capacity(limit.min(entries.len()));
    let mut total = 0;
    for item in entries {
        if !query.is_empty()
            && !item.entry.operation.contains(&query)
            && !item.folded_description.contains(&query)
        {
            continue;
        }
        if range.contains(&total) {
            operations.push(item.entry.render(false));
        }
        total += 1;
    }
    let mut result = json!({
        "tool":backend,
        "total":total,
        "operations":null,
        "next_offset":(range.end < total).then_some(range.end)
    });
    result["operations"] = Value::Array(operations);
    Ok(result)
}

fn metadata(name: &str) -> (&'static str, bool) {
    match name {
        "launch" => (
            "Launch a program with explicit argv and stop at entry without a terminal.",
            true,
        ),
        "attach" => (
            "Attach to an explicit process ID and confirm the initial stop.",
            true,
        ),
        "open_dump" => ("Open a core file with its matching executable.", true),
        "connect" => ("Connect to an explicit remote debug endpoint.", true),
        "detach" => (
            "Detach the target and close the owned debugger worker.",
            true,
        ),
        "list_sessions" => ("List sessions owned by this backend.", false),
        "status" => ("Read published target execution state.", false),
        "resume" => ("Resume execution without waiting for its next stop.", true),
        "break" => ("Interrupt execution and confirm a stop.", true),
        "cancel" => (
            "Cancel an execution wait, interrupt, and confirm a stop.",
            true,
        ),
        "wait" => (
            "Wait for a stop with a finite deadline and interrupt recovery.",
            true,
        ),
        "step" => (
            "Execute the selected supported step mode with a finite deadline.",
            true,
        ),
        "run_until" => (
            "Run to a temporary address breakpoint with cleanup and a finite deadline.",
            true,
        ),
        "read_memory" => (
            "Read bounded target memory with explicit partial results.",
            false,
        ),
        "write_memory" => ("Write a bounded byte sequence to target memory.", true),
        "get_registers" => ("Read registers from the selected stopped thread.", false),
        "register_write" => ("Write an integer register in the selected thread.", true),
        "stack_trace" => (
            "Read a bounded stack trace from the selected thread.",
            false,
        ),
        "list_threads" => ("Inspect the target thread list.", false),
        "thread_select" => (
            "Select a thread for subsequent inspection and execution.",
            true,
        ),
        "list_modules" => (
            "Inspect loaded modules and available image metadata.",
            false,
        ),
        "breakpoint_create" => (
            "Create a supported breakpoint with explicit condition and hit options.",
            true,
        ),
        "breakpoint_update" => ("Update a breakpoint owned by this session.", true),
        "remove_breakpoint" => ("Remove a breakpoint by its returned backend ID.", true),
        "list_breakpoints" => ("List breakpoints owned by this session.", false),
        "lookup_symbol" => ("Resolve a symbol expression in the stopped target.", false),
        "symbol_at" => ("Resolve an address to symbol information.", false),
        "resolve_type" => ("Inspect debugger type information.", false),
        "evaluate" => (
            "Evaluate a debugger expression; evaluation can change target state.",
            true,
        ),
        "disassemble" => ("Disassemble a bounded instruction range.", false),
        "poll_events" => ("Drain bounded pending events and event-loss records.", true),
        "terminate" => ("Terminate the debugged process explicitly.", true),
        "restart" => ("Restart a program launched by this session.", true),
        "symbols_path" => ("Read or set the debugger symbol search path.", true),
        "symbols_reload" => ("Reload matching target symbols.", true),
        "memory_query" => ("Inspect the target memory region at an address.", false),
        "memory_search" => ("Search a bounded memory range for exact bytes.", false),
        "memory_export" => ("Export a bounded target memory range to a new file.", true),
        "dump_write" => ("Write a new target dump file.", true),
        _ => ("Inspect or control a native debugger session.", true),
    }
}

fn limitations(backend: &str, operation: &str) -> &'static str {
    match (backend, operation) {
        ("gdb", "step") => "Branch stepping executes through the first control transfer on an explicitly identified x86/x64 target. It is bounded by the requested deadline and 4096 instructions.",
        ("lldb", "step") => "Into, over, out, and bounded x86/x64 branch stepping are implemented. Branch stepping uses readMemory and instruction-granularity stepIn, bounded by 4096 instructions.",
        ("gdb", "breakpoint_create") => "Watchpoint hardware support depends on the target.",
        ("gdb", "read_memory" | "write_memory") => "Each transfer is limited to 65536 bytes.",
        ("gdb", "symbol_at") => "Requires embedded Python and gdb.MICommand. Resolves debug-info function scopes and source lines; it does not enumerate minimal or data symbols.",
        ("gdb", "resolve_type") => "Requires embedded Python and gdb.MICommand. Sizes use target-char units; dynamic layout values may be unavailable. At most 1024 fields are returned.",
        ("gdb", "memory_query") => "Requires embedded Python and gdb.MICommand. Supports stopped native Windows/Linux processes only; remote and core targets are unsupported.",
        ("gdb", "symbols_reload") => "Requires embedded Python and gdb.MICommand, a native Linux ELF main executable, and verified source/load identity. Shared libraries, separate debug files, remote and core targets are unsupported.",
        ("gdb", "dump_write") => "Requires embedded Python and gdb.MICommand and a native Linux ELF target. Destination must be absolute and new; publication requires hard links on its filesystem. Capture is best effort.",
        ("lldb", "run_until") => "Requires instruction-breakpoint capability, a verified temporary binding and stop metadata. The destination must differ from all active instruction breakpoints; existing duplicate instruction addresses are unsupported.",
        ("lldb", "breakpoint_create" | "breakpoint_update") => "Supports code breakpoints and write/read_write data watchpoints via adapter capabilities. One-shot options remain unsupported; data watchpoints are unavailable on core files.",
        ("lldb", "read_memory" | "write_memory" | "disassemble" | "list_modules" | "restart") => "Requires the corresponding capability from the installed lldb-dap runtime.",
        ("x64dbg", "launch" | "attach") => "Requires the owned host and matching prepared runtime architecture. A stock GUI executable is not supported.",
        ("x64dbg", "dump_write" | "memory_export") => "Output path must be absolute and must not already exist.",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_and_invalid_target_ranges() {
        assert!(Operation::parse("attach", json!({"pid":1,"typo":true})).is_err());
        assert!(Operation::parse("lookup_symbol", json!({"symbol":"foo()"})).is_err());
        assert!(Operation::parse("lookup_symbol", json!({"symbol":"x=1"})).is_err());
        assert!(Operation::parse("lookup_symbol", json!({"symbol":"ns::add_seven"})).is_ok());
        assert!(Operation::parse("attach", json!({"pid":0})).is_err());
        assert!(Operation::parse(
            "read_memory",
            json!({"address":"0xffffffffffffffff","size":2})
        )
        .is_err());
        assert!(Operation::parse(
            "read_memory",
            json!({"address":"0xffffffffffffffff","size":1})
        )
        .is_ok());
        assert!(Operation::parse("wait", json!({"timeout_ms":60001})).is_err());
        assert!(
            Operation::parse("dump_write", json!({"path":"unused.core","timeout_ms":0})).is_err()
        );
        assert!(Operation::parse("symbols_reload", json!({"timeout_ms":60001})).is_err());
        assert!(Operation::parse(
            "launch",
            json!({"program":"target","executable":"relative-worker"})
        )
        .is_err());
    }

    #[test]
    fn normalizes_hex_bytes_and_preserves_argument_boundaries() {
        let request =
            Operation::parse("write_memory", json!({"address":"0x1000","data":"90 cc"})).unwrap();
        assert_eq!(request.arguments().unwrap()["data"], json!([144, 204]));
        let launch = Operation::parse("launch", json!({"program":"C:/a b/target.exe","args":["a b","--literal=;|"],"env":{"NAME":"a b"}})).unwrap();
        assert_eq!(
            launch.arguments().unwrap()["args"],
            json!(["a b", "--literal=;|"])
        );
    }

    #[test]
    fn paged_help_matches_the_full_catalogue_including_limitations() {
        for backend in ["gdb", "lldb", "x64dbg"] {
            let full = catalogue(backend);
            assert!(full
                .windows(2)
                .all(|pair| pair[0]["operation"].as_str() < pair[1]["operation"].as_str()));
            for query in ["", "LiSt", "session", "\u{212a}", "no such entry"] {
                let lower = query.to_lowercase();
                let expected: Vec<_> = full
                    .iter()
                    .filter(|entry| {
                        entry["operation"].as_str().unwrap().contains(&lower)
                            || entry["description"]
                                .as_str()
                                .unwrap()
                                .to_lowercase()
                                .contains(&lower)
                    })
                    .cloned()
                    .map(|mut row| {
                        row.as_object_mut().unwrap().remove("arguments_schema");
                        row
                    })
                    .collect();
                for offset in (0..=expected.len()).step_by(7).chain([usize::MAX]) {
                    let page = help(backend, None, Some(query), offset, 7).unwrap();
                    let end = offset.saturating_add(7);
                    assert_eq!(page["total"], expected.len());
                    assert_eq!(
                        page["next_offset"],
                        json!((end < expected.len()).then_some(end))
                    );
                    assert_eq!(
                        page["operations"],
                        json!(&expected[offset.min(expected.len())..end.min(expected.len())])
                    );
                }
            }
        }
        assert!(entries("other").is_empty());
        assert!(catalogue("other").is_empty());
        assert!(help("other", None, None, 0, 1).is_err());
    }

    #[test]
    fn exact_help_preserves_typed_schemas_across_calls() {
        for backend in ["gdb", "lldb", "x64dbg"] {
            for entry in entries(backend) {
                let lookup = || help(backend, Some(entry.operation), None, 0, 1).unwrap();
                let mut first = lookup();
                assert_eq!(first["arguments_schema"].take(), entry.schema);
                assert_eq!(lookup()["arguments_schema"], entry.schema);
            }
        }
    }

    #[test]
    fn backend_discovery_keeps_schemas_deferred_and_dispatch_in_sync() {
        for backend in ["gdb", "lldb", "x64dbg"] {
            let entries = catalogue(backend);
            let expected = crate::supported_operations(backend).len() + 1;
            assert_eq!(entries.len(), expected);
            for operation in crate::supported_operations(backend) {
                let leaf = help(backend, Some(operation), None, 0, 10).unwrap();
                assert!(leaf["arguments_schema"].is_object());
            }
            let page = help(backend, None, None, 0, 1).unwrap();
            assert_eq!(page["operations"].as_array().unwrap().len(), 1);
            assert!(page["operations"][0].get("arguments_schema").is_none());
            assert!(help(backend, Some("command"), None, 0, 1).is_err());
        }
    }
}
