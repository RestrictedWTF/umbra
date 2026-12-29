use crate::session::SessionManager;
use crate::shared::serialize;
use common::{DebugError, Result};
use models::{native::NativeOperation, Address};
use rmcp::model::CallToolResult;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::LazyLock;

fn default_tool() -> String {
    "dbgeng".into()
}
fn default_page_size() -> usize {
    20
}
fn empty_arguments() -> Value {
    json!({})
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum MemoryBytes {
    Hex(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeHelp {
    pub tool: Option<String>,
    pub operation: Option<String>,
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_size")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeCall {
    #[serde(default = "default_tool")]
    pub tool: String,
    pub operation: String,
    pub session_id: Option<String>,
    #[serde(default = "empty_arguments")]
    pub arguments: Value,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum CoreOperation {
    Attach {
        pid: u32,
    },
    OpenDump {
        path: String,
    },
    KernelAttach {
        connection: String,
    },
    Detach {},
    Restart {},
    ListSessions {},
    Break {},
    Cancel {},
    Resume {},
    Wait {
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
    StackTrace {
        max_frames: Option<u32>,
    },
    ListModules {},
    ListThreads {},
    ListProcesses {},
    SetBreakpoint {
        address: Address,
    },
    RemoveBreakpoint {
        id: u32,
    },
    ListBreakpoints {},
    LookupSymbol {
        symbol: String,
        module: Option<String>,
    },
    ResolveType {
        type_name: String,
    },
    Disassemble {
        address: Address,
        count: Option<u32>,
    },
    PollEvents {},
    KernelDrivers {},
    KernelHandles {
        pid: u32,
    },
    Command {
        command: String,
    },
}

pub(crate) struct Operation {
    pub(crate) name: String,
    pub(crate) description: &'static str,
    folded_description: String,
    pub(crate) mutates: bool,
    pub(crate) session_required: bool,
    pub(crate) schema: Value,
    pub(crate) native: bool,
}

fn metadata(name: &str) -> (&'static str, bool, bool) {
    match name {
        "attach" => ("Attach to a process by operating-system PID. Stops at the initial attach event.", true, false),
        "open_dump" => ("Open a user-mode or kernel dump file.", true, false),
        "kernel_attach" => ("Connect to a kernel target using DbgEng connection options.", true, false),
        "launch" => ("Launch a process headlessly under the debugger. Provide a Windows command line and optional directory.", true, false),
        "list_sessions" => ("List sessions owned by this Umbra process.", false, false),
        "detach" => ("Detach and release the session. Report cleanup failures.", true, true),
        "restart" => ("Restart a target originally launched by Umbra, using its saved launch configuration.", true, true),
        "terminate" => ("Terminate the debugged process. Close the session separately with detach.", true, true),
        "status" => ("Inspect execution state, architecture, current process and current thread.", false, true),
        "last_event" => ("Inspect the latest debug stop, including exception details and breakpoint IDs.", false, true),
        "exception_filters" => ("List configured exception filters.", false, true),
        "exception_filter_set" => ("Set break and continuation behavior for an exception code.", true, true),
        "break" => ("Interrupt target execution and wait for the stop.", true, true),
        "cancel" => ("Cancel an outstanding execution wait, interrupt the target, and confirm its stopped state.", true, true),
        "resume" => ("Resume target execution. Use wait to observe the next stop.", true, true),
        "wait" => ("Wait for a debug stop with a finite timeout in milliseconds.", true, true),
        "step" => ("Step into, over, out, or to the next branch and wait for completion.", true, true),
        "run_until" => ("Run to an address using a temporary breakpoint and a finite wait.", true, true),
        "read_memory" => ("Read stopped-target virtual memory. Reads are capped and partial results are explicit.", false, true),
        "write_memory" => ("Write stopped-target virtual memory. Data accepts a hex string or byte array.", true, true),
        "memory_query" => ("Inspect the virtual memory mapping and protection at an address.", false, true),
        "memory_search" => ("Search a bounded virtual memory range for exact bytes. Limit returned matches.", false, true),
        "memory_export" => ("Export a bounded readable target memory range to a new file.", true, true),
        "get_registers" => ("Read registers of the currently selected stopped thread.", false, true),
        "register_write" => ("Write an integer register by name in the selected stopped thread.", true, true),
        "stack_trace" => ("Read a bounded stack trace from the selected stopped thread.", false, true),
        "list_modules" => ("List loaded modules, bases and image information.", false, true),
        "list_threads" => ("List target threads and operating-system thread IDs.", false, true),
        "list_processes" => ("List processes in this debugging session.", false, true),
        "thread_select" => ("Select a thread by operating-system TID for later context operations.", true, true),
        "process_select" => ("Select a debugged process by operating-system PID.", true, true),
        "set_breakpoint" => ("Set an enabled software breakpoint at an address.", true, true),
        "breakpoint_create" => ("Create software or hardware breakpoints with optional register condition, symbol expression, pass count and one-shot behavior.", true, true),
        "breakpoint_update" => ("Enable, disable, or change the pass count of an existing breakpoint.", true, true),
        "remove_breakpoint" => ("Remove a breakpoint by engine breakpoint ID.", true, true),
        "list_breakpoints" => ("List breakpoints and configured pass counts.", false, true),
        "lookup_symbol" => ("Resolve a symbol name to a target address.", false, true),
        "symbol_at" => ("Resolve a target address to a symbol and displacement.", false, true),
        "resolve_type" => ("Read symbol type size and field layouts.", false, true),
        "symbols_path" => ("Read or set the session symbol search path.", true, true),
        "symbols_reload" => ("Reload symbols for a module or the current session.", true, true),
        "disassemble" => ("Decode a bounded number of x86/x64 instructions from target memory.", false, true),
        "poll_events" => ("Drain pending debugger events and event-loss records.", true, true),
        "dump_write" => ("Write a target dump to a new file for offline inspection.", true, true),
        "kernel_drivers" => ("List kernel drivers. Requires a suitable kernel target and symbols.", false, true),
        "kernel_handles" => ("Inspect kernel handle tables for a PID. Requires a suitable kernel target and symbols.", false, true),
        "command" => ("Run an allowlisted inspection or debugger-context command. Extension loading and host execution are rejected.", true, true),
        _ => ("Native DbgEng operation.", true, true),
    }
}

pub(crate) fn operations() -> Vec<Operation> {
    let mut result = Vec::new();
    for (schema, native) in [
        (schemars::schema_for!(CoreOperation).to_value(), false),
        (schemars::schema_for!(NativeOperation).to_value(), true),
    ] {
        let variants = schema
            .get("oneOf")
            .or_else(|| schema.get("anyOf"))
            .and_then(Value::as_array);
        if let Some(variants) = variants {
            for variant in variants {
                let properties = &variant["properties"];
                if let Some(name) = properties["operation"]["const"].as_str() {
                    let mut arguments = properties
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({"type":"object","additionalProperties":false}));
                    if let Some(defs) = schema.get("$defs") {
                        arguments["$defs"] = defs.clone();
                    }
                    let (description, mutates, session_required) = metadata(name);
                    result.push(Operation {
                        name: name.into(),
                        description,
                        folded_description: description.to_lowercase(),
                        mutates,
                        session_required,
                        schema: arguments,
                        native,
                    });
                }
            }
        }
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

static OPERATIONS: LazyLock<Vec<Operation>> = LazyLock::new(operations);

fn lookup_operation(name: &str) -> Result<&'static Operation> {
    OPERATIONS
        .binary_search_by(|op| op.name.as_str().cmp(name))
        .map(|index| &OPERATIONS[index])
        .map_err(|_| DebugError::InvalidParameter {
            message: format!("Unknown native operation '{name}'"),
        })
}

fn validate_tool(tool: &str) -> Result<()> {
    if !matches!(tool, "dbgeng" | "gdb" | "lldb" | "x64dbg") {
        return Err(DebugError::NotSupported {
            message: format!(
                "Unknown native tool '{tool}'. Use native_help to list available tools."
            ),
        });
    }
    Ok(())
}

pub fn help(params: NativeHelp) -> Result<Value> {
    if let Some(ref tool) = params.tool {
        validate_tool(tool)?;
    }
    if params.limit == 0 || params.limit > 100 {
        return Err(DebugError::InvalidParameter {
            message: "limit must be between 1 and 100".into(),
        });
    }
    if params.tool.is_none() && params.operation.is_none() && params.query.is_none() {
        return Ok(
            json!({"category":"native","headless":true,"tools":[{"name":"dbgeng","platform":"windows","architectures":["x86","x64"],"runtime":"Debugging Tools for Windows; UMBRA_DBGENG_DIR override"},{"name":"gdb","runtime":"GDB/MI; UMBRA_GDB or the executable launch/attach argument"},{"name":"lldb","runtime":"lldb-dap; UMBRA_LLDB_DAP or the executable launch/attach argument"},{"name":"x64dbg","platform":"windows","architectures":["x86","x64"],"runtime":"Umbra-owned headless host and matching patched x64dbg runtime; UMBRA_X64DBG_HOST or the executable launch/attach argument"}],"runtime_availability":"checked when opening a session; discovery does not start workers","discovery":"Call native_help with tool set to a backend to list operations. Set operation to retrieve its argument schema. Use native_call to execute."}),
        );
    }
    if let Some(tool) = params.tool.as_deref().filter(|tool| *tool != "dbgeng") {
        return native_backends::catalogue::help(
            tool,
            params.operation.as_deref(),
            params.query.as_deref(),
            params.offset,
            params.limit,
        );
    }
    if let Some(name) = params.operation {
        let op = lookup_operation(&name)?;
        let mut detail = json!({
            "tool":"dbgeng",
            "operation":op.name,
            "description":op.description,
            "session_required":op.session_required,
            "mutates_state":op.mutates
        });
        detail["arguments_schema"] = op.schema.clone();
        return Ok(detail);
    }
    let query = params.query.unwrap_or_default().to_lowercase();
    let range = params.offset..params.offset.saturating_add(params.limit);
    let mut page = Vec::with_capacity(params.limit.min(OPERATIONS.len()));
    let mut total = 0;
    for op in OPERATIONS.iter() {
        if !query.is_empty() && !op.name.contains(&query) && !op.folded_description.contains(&query)
        {
            continue;
        }
        if range.contains(&total) {
            page.push(json!({
                "operation":op.name,
                "description":op.description,
                "session_required":op.session_required,
                "mutates_state":op.mutates
            }));
        }
        total += 1;
    }
    let mut result = json!({
        "tool":"dbgeng",
        "total":total,
        "operations":null,
        "next_offset":(range.end < total).then_some(range.end)
    });
    result["operations"] = Value::Array(page);
    Ok(result)
}

fn validate_memory_range(address: u64, size: usize) -> Result<()> {
    if size == 0 || size > 256 * 1024 {
        return Err(DebugError::InvalidParameter {
            message: "memory transfer size must be between 1 and 262144 bytes".into(),
        });
    }
    address
        .checked_add(size as u64 - 1)
        .ok_or_else(|| DebugError::InvalidParameter {
            message: "address range overflows u64".into(),
        })?;
    Ok(())
}

pub async fn call(manager: &SessionManager, params: NativeCall) -> Result<Value> {
    validate_tool(&params.tool)?;
    if !params.arguments.is_object() {
        return Err(DebugError::InvalidParameter {
            message: "arguments must be an object".into(),
        });
    }
    if params.tool != "dbgeng" {
        return manager
            .backends
            .call(
                &params.tool,
                &params.operation,
                params.session_id.as_deref(),
                params.arguments,
            )
            .await;
    }
    dispatch_dbgeng(
        manager,
        &params.operation,
        params.session_id.as_deref(),
        params.arguments,
    )
    .await
}

pub(crate) async fn dispatch_dbgeng(
    manager: &SessionManager,
    operation: &str,
    session_id_opt: Option<&str>,
    arguments: Value,
) -> Result<Value> {
    let op = lookup_operation(operation)?;
    let session_id = session_id_opt.unwrap_or_default();
    if op.session_required && session_id.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "session_id is required for this operation".into(),
        });
    }
    let request = json!({"operation": operation, "arguments": arguments});
    if op.native {
        let operation: NativeOperation = serde_json::from_value(request)?;
        if let NativeOperation::Launch {
            command_line,
            directory,
        } = operation
        {
            return manager
                .launch(command_line, directory, session_id_opt.map(str::to_string))
                .await;
        }
        return manager.get(session_id).await?.native(operation).await;
    }
    let operation: CoreOperation = serde_json::from_value(request)?;
    match operation {
        CoreOperation::Attach { pid } => serialize(
            manager
                .create(models::SessionCreateParams {
                    target_type: "process".into(),
                    target: pid.to_string(),
                    session_id: session_id_opt.map(str::to_string),
                })
                .await?,
        ),
        CoreOperation::OpenDump { path } => serialize(
            manager
                .create(models::SessionCreateParams {
                    target_type: "dump".into(),
                    target: path,
                    session_id: session_id_opt.map(str::to_string),
                })
                .await?,
        ),
        CoreOperation::KernelAttach { connection } => serialize(
            manager
                .create(models::SessionCreateParams {
                    target_type: "kernel".into(),
                    target: connection,
                    session_id: session_id_opt.map(str::to_string),
                })
                .await?,
        ),
        CoreOperation::ListSessions {} => Ok(json!({"sessions":manager.list().await?})),
        CoreOperation::Detach {} => {
            Ok(json!({"status":manager.destroy(session_id.to_string()).await?}))
        }
        CoreOperation::Restart {} => manager.restart(session_id).await,
        CoreOperation::Break {} => Ok(json!({"status":manager.break_execution(session_id).await?})),
        CoreOperation::Cancel {} => {
            let session = manager.get(session_id).await?;
            session.request_interrupt();
            session.break_execution().await?;
            session.native(NativeOperation::Status {}).await
        }
        CoreOperation::Resume {} => Ok(json!({"status":manager.resume(session_id).await?})),
        CoreOperation::Wait { timeout_ms } => {
            if timeout_ms == 0 || timeout_ms > 30_000 {
                return Err(DebugError::InvalidParameter {
                    message: "timeout_ms must be between 1 and 30000".into(),
                });
            }
            let s = manager.get(session_id).await?;
            s.wait_for_event(timeout_ms).await?;
            s.native(NativeOperation::Status {}).await
        }
        CoreOperation::ReadMemory { address, size } => {
            validate_memory_range(address.0, size as usize)?;
            serialize(manager.read_memory(session_id, address.0, size).await?)
        }
        CoreOperation::WriteMemory { address, data } => {
            validate_memory_range(address.0, data.len())?;
            serialize(manager.write_memory(session_id, address.0, data).await?)
        }
        CoreOperation::GetRegisters {} => serialize(manager.get_registers(session_id).await?),
        CoreOperation::StackTrace { max_frames } => {
            if max_frames.is_some_and(|n| n == 0 || n > 512) {
                return Err(DebugError::InvalidParameter {
                    message: "max_frames must be between 1 and 512".into(),
                });
            }
            serialize(manager.stack_trace(session_id, max_frames).await?)
        }
        CoreOperation::ListModules {} => serialize(manager.list_modules(session_id).await?),
        CoreOperation::ListThreads {} => serialize(manager.list_threads(session_id).await?),
        CoreOperation::ListProcesses {} => serialize(manager.list_processes(session_id).await?),
        CoreOperation::SetBreakpoint { address } => {
            serialize(manager.set_breakpoint(session_id, address.0).await?)
        }
        CoreOperation::RemoveBreakpoint { id } => {
            Ok(json!({"status":manager.remove_breakpoint(session_id,id).await?}))
        }
        CoreOperation::ListBreakpoints {} => serialize(manager.list_breakpoints(session_id).await?),
        CoreOperation::LookupSymbol { symbol, module } => {
            let symbol = module.map_or_else(|| symbol.clone(), |m| format!("{m}!{symbol}"));
            serialize(manager.lookup_symbol(session_id, symbol).await?)
        }
        CoreOperation::ResolveType { type_name } => {
            serialize(manager.resolve_type(session_id, type_name).await?)
        }
        CoreOperation::Disassemble { address, count } => {
            if count.is_some_and(|n| n == 0 || n > 4096) {
                return Err(DebugError::InvalidParameter {
                    message: "count must be between 1 and 4096".into(),
                });
            }
            serialize(manager.disassemble(session_id, address.0, count).await?)
        }
        CoreOperation::PollEvents {} => {
            Ok(json!({"events":manager.poll_events(session_id).await?}))
        }
        CoreOperation::KernelDrivers {} => serialize(manager.list_drivers(session_id).await?),
        CoreOperation::KernelHandles { pid } => {
            serialize(manager.list_handles(session_id, pid).await?)
        }
        CoreOperation::Command { command } => serialize(
            manager
                .invoke_extension(session_id, common::validate_debugger_command(&command)?)
                .await?,
        ),
    }
}

pub fn result(result: Result<Value>) -> CallToolResult {
    crate::shared::to_call_tool_result(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_unique_typed_operations() {
        let ops = operations();
        assert!(ops.len() >= 40);
        let names: std::collections::HashSet<_> = ops.iter().map(|o| &o.name).collect();
        assert_eq!(ops.len(), names.len());
        for name in [
            "launch",
            "attach",
            "memory_search",
            "register_write",
            "breakpoint_create",
            "detach",
        ] {
            assert!(names.contains(&name.to_string()));
        }
    }

    #[test]
    fn help_is_bounded_and_schemas_are_on_demand() {
        let page =
            help(serde_json::from_value(json!({"tool":"dbgeng","limit":2})).unwrap()).unwrap();
        assert_eq!(page["operations"].as_array().unwrap().len(), 2);
        assert!(page["operations"][0].get("arguments_schema").is_none());
        let op = help(serde_json::from_value(json!({"operation":"read_memory"})).unwrap()).unwrap();
        assert!(op["arguments_schema"]["properties"]
            .get("address")
            .is_some());
        assert!(help(serde_json::from_value(json!({"tool":"unknown"})).unwrap()).is_err());
    }

    #[test]
    fn help_pages_match_sorted_typed_operations() {
        let ops = operations();
        for query in ["", "LiSt", "x86", "\u{212a}ernel", "no such entry"] {
            let lower = query.to_lowercase();
            let expected: Vec<_> = ops
                .iter()
                .filter(|o| {
                    o.name.contains(&lower) || o.description.to_lowercase().contains(&lower)
                })
                .map(|o| {
                    json!({
                        "operation":o.name,
                        "description":o.description,
                        "session_required":o.session_required,
                        "mutates_state":o.mutates
                    })
                })
                .collect();
            for offset in (0..=expected.len()).step_by(7).chain([usize::MAX]) {
                let page = help(NativeHelp {
                    tool: Some("dbgeng".into()),
                    operation: None,
                    query: Some(query.into()),
                    offset,
                    limit: 7,
                })
                .unwrap();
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

    #[test]
    fn exact_help_returns_independent_typed_schemas() {
        for op in operations() {
            let lookup = || {
                help(NativeHelp {
                    tool: None,
                    operation: Some(op.name.clone()),
                    query: None,
                    offset: 0,
                    limit: 1,
                })
                .unwrap()
            };
            let mut first = lookup();
            assert_eq!(first["arguments_schema"].take(), op.schema);
            assert_eq!(lookup()["arguments_schema"], op.schema);
        }
    }

    #[test]
    fn core_requests_reject_unknown_fields() {
        assert!(serde_json::from_value::<CoreOperation>(
            json!({"operation":"read_memory","arguments":{"address":"0x1000","size":8,"typo":true}})
        )
        .is_err());
        assert!(serde_json::from_value::<CoreOperation>(
            json!({"operation":"attach","arguments":{"pid":-1}})
        )
        .is_err());
    }

    #[test]
    fn memory_transfers_reject_empty_excessive_and_overflowing_ranges() {
        assert!(validate_memory_range(0, 0).is_err());
        assert!(validate_memory_range(0, 262145).is_err());
        assert!(validate_memory_range(u64::MAX, 2).is_err());
        assert!(validate_memory_range(u64::MAX, 1).is_ok());
    }
}
