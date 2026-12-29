use crate::session::SessionManager;
use crate::ttd_manager::TtdManager;
use common::{validate_command_arg, validate_debugger_command};
use models::*;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    tool, tool_handler, tool_router, ServerHandler,
};
use static_backends::catalogue::Dispatcher;
use static_backends::StaticManager;
use std::sync::{Arc, LazyLock};

#[derive(Clone, Default)]
pub struct DebugMcpServer {
    pub session_manager: Arc<SessionManager>,
    pub ttd_manager: Arc<TtdManager>,
    pub static_manager: Arc<StaticManager>,
    pub frida_manager: Arc<frida::FridaManager>,
    pub emulation_manager: Arc<emulation::EmulationManager>,
    pub procmon_manager: Arc<crate::procmon::ProcmonManager>,
    pub ghidra_manager: Arc<static_backends::ghidra::GhidraManager>,
    pub binja_manager: Arc<static_backends::binja::BinjaManager>,
    pub network_manager: Arc<network::NetworkManager>,
    pub il2cpp_manager: Arc<unity::Il2CppManager>,
    pub nativeaot_manager: Arc<nativeaot::NativeAotManager>,
}

impl DebugMcpServer {
    fn public_router() -> &'static ToolRouter<Self> {
        static ROUTER: LazyLock<ToolRouter<DebugMcpServer>> = LazyLock::new(|| {
            let mut router = DebugMcpServer::tool_router();
            router.map.retain(|name, _| {
                matches!(
                    name.as_ref(),
                    "umbra_help"
                        | "umbra_read"
                        | "umbra_call"
                        | "native_help"
                        | "native_call"
                        | "etw_start"
                        | "etw_stop"
                        | "etw_events"
                        | "ttd_open"
                        | "ttd_seek"
                        | "ttd_close"
                        | "pdb_resolve_type"
                        | "pdb_list_types"
                )
            });
            router
        });
        &ROUTER
    }

    pub fn new() -> Self {
        Self::default()
    }

    fn to_json<T: serde::Serialize>(value: &T) -> String {
        serde_json::to_string_pretty(value)
            .unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}).to_string())
    }
}

#[tool_router]
impl DebugMcpServer {
    #[tool(
        description = "Discover Umbra capabilities across categories, tools, and operations. Returns a compact index with no args, browses by category or tool, searches globally with query, or returns the full schema for an exact canonical id.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn umbra_help(
        &self,
        Parameters(params): Parameters<crate::catalogue::UmbraHelp>,
    ) -> rmcp::model::CallToolResult {
        crate::shared::to_call_tool_result(crate::catalogue::help(params))
    }

    #[tool(
        description = "Execute a verified read-only Umbra operation by canonical id (such as static.ida.strings or native.dbgeng.read_memory). Mutating operations and scripting are rejected before execution.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn umbra_read(
        &self,
        Parameters(params): Parameters<crate::catalogue::UmbraDispatch>,
    ) -> rmcp::model::CallToolResult {
        crate::catalogue::dispatch(Dispatcher::Read, self, params).await
    }

    #[tool(
        description = "Execute an Umbra operation that changes database/target/session state, controls execution, writes files, or runs user-supplied scripting by canonical id. Use umbra_read for read-only inspection."
    )]
    async fn umbra_call(
        &self,
        Parameters(params): Parameters<crate::catalogue::UmbraDispatch>,
    ) -> rmcp::model::CallToolResult {
        crate::catalogue::dispatch(Dispatcher::Call, self, params).await
    }

    #[tool(
        description = "Discover headless native debugging. Browse tools and operations, or request a specific operation's argument schema. Start here before native_call."
    )]
    async fn native_help(
        &self,
        Parameters(params): Parameters<crate::native::NativeHelp>,
    ) -> rmcp::model::CallToolResult {
        crate::native::result(crate::native::help(params))
    }

    #[tool(
        description = "Execute a typed headless native debugging operation. Use native_help for operations and argument schemas. This dispatcher can inspect or modify targets and files."
    )]
    async fn native_call(
        &self,
        Parameters(params): Parameters<crate::native::NativeCall>,
    ) -> rmcp::model::CallToolResult {
        crate::native::result(crate::native::call(&self.session_manager, params).await)
    }

    #[tool(description = "Create a new debugging session and attach to a target")]
    async fn debug_attach(&self, Parameters(params): Parameters<SessionCreateParams>) -> String {
        match self.session_manager.create(params).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Destroy a debugging session and detach from target")]
    async fn debug_detach(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match self.session_manager.destroy(params.session_id).await {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List all active debugging sessions")]
    async fn session_list(&self) -> String {
        match self.session_manager.list().await {
            Ok(sessions) => Self::to_json(&SessionListResult { sessions }),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Break execution in the target")]
    async fn debug_break(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match self
            .session_manager
            .break_execution(&params.session_id)
            .await
        {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Resume execution in the target")]
    async fn debug_resume(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match self.session_manager.resume(&params.session_id).await {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Step execution in the target")]
    async fn debug_step(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match self.session_manager.step(&params.session_id).await {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Read memory from the target")]
    async fn debug_read_memory(&self, Parameters(params): Parameters<MemoryReadParams>) -> String {
        match self
            .session_manager
            .read_memory(&params.session_id, params.address.into(), params.size)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Write memory to the target")]
    async fn debug_write_memory(
        &self,
        Parameters(params): Parameters<MemoryWriteParams>,
    ) -> String {
        match self
            .session_manager
            .write_memory(&params.session_id, params.address.into(), params.data)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Get register values from the target")]
    async fn debug_get_registers(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self.session_manager.get_registers(&params.session_id).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Get stack trace from the target")]
    async fn debug_stack_trace(&self, Parameters(params): Parameters<StackTraceParams>) -> String {
        match self
            .session_manager
            .stack_trace(&params.session_id, params.max_frames)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List loaded modules in the target")]
    async fn debug_list_modules(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self.session_manager.list_modules(&params.session_id).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List processes in the target debugging session")]
    async fn debug_list_processes(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self
            .session_manager
            .list_processes(&params.session_id)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List threads in the target debugging session")]
    async fn debug_list_threads(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self.session_manager.list_threads(&params.session_id).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Lookup a symbol by name in the target debugging session")]
    async fn symbols_lookup(&self, Parameters(params): Parameters<SymbolLookupParams>) -> String {
        match self
            .session_manager
            .lookup_symbol(&params.session_id, params.symbol)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(
        description = "Resolve a type's layout (size and field offsets) from a live debugging session's symbols, e.g. nt!_EPROCESS"
    )]
    async fn debug_resolve_type(
        &self,
        Parameters(params): Parameters<ResolveTypeParams>,
    ) -> String {
        match self
            .session_manager
            .resolve_type(&params.session_id, params.type_name)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(
        description = "Disassemble instructions at a given address in the target debugging session"
    )]
    async fn debug_disassemble(&self, Parameters(params): Parameters<DisassembleParams>) -> String {
        match self
            .session_manager
            .disassemble(&params.session_id, params.address.into(), params.count)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Set a breakpoint at an address in the target debugging session")]
    async fn debug_set_breakpoint(
        &self,
        Parameters(params): Parameters<BreakpointSetParams>,
    ) -> String {
        match self
            .session_manager
            .set_breakpoint(&params.session_id, params.address.into())
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Remove a breakpoint by ID in the target debugging session")]
    async fn debug_remove_breakpoint(
        &self,
        Parameters(params): Parameters<BreakpointRemoveParams>,
    ) -> String {
        match self
            .session_manager
            .remove_breakpoint(&params.session_id, params.id)
            .await
        {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List all breakpoints in the target debugging session")]
    async fn debug_list_breakpoints(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self
            .session_manager
            .list_breakpoints(&params.session_id)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List kernel drivers in the target debugging session")]
    async fn kernel_list_drivers(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self.session_manager.list_drivers(&params.session_id).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List handles for a process in the target debugging session")]
    async fn kernel_list_handles(
        &self,
        Parameters(params): Parameters<KernelHandleListParams>,
    ) -> String {
        match self
            .session_manager
            .list_handles(&params.session_id, params.pid)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Invoke an extension command in the target debugging session")]
    async fn extensions_invoke(
        &self,
        Parameters(params): Parameters<ExtensionInvokeParams>,
    ) -> String {
        match validate_command_arg(&params.extension) {
            Ok(_) => {}
            Err(e) => return serde_json::json!({"error": e.to_string()}).to_string(),
        }
        match validate_command_arg(&params.command) {
            Ok(_) => {}
            Err(e) => return serde_json::json!({"error": e.to_string()}).to_string(),
        }
        let ext = params.extension.clone();
        let cmd = params.command.clone();
        let command = if ext.is_empty() {
            match params.args.as_deref() {
                Some(a) => match validate_command_arg(a) {
                    Ok(a) => format!("{} {}", cmd, a),
                    Err(e) => return serde_json::json!({"error": e.to_string()}).to_string(),
                },
                None => cmd.to_string(),
            }
        } else {
            match params.args.as_deref() {
                Some(a) => match validate_command_arg(a) {
                    Ok(a) => format!("!{}.{} {}", ext, cmd, a),
                    Err(e) => return serde_json::json!({"error": e.to_string()}).to_string(),
                },
                None => format!("!{}.{}", ext, cmd),
            }
        };
        if let Err(e) = validate_debugger_command(&command) {
            return serde_json::json!({"error": e.to_string()}).to_string();
        }
        match self
            .session_manager
            .invoke_extension(&params.session_id, command)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Start an ETW trace for a provider in the target debugging session")]
    async fn etw_start(&self, Parameters(params): Parameters<EtwStartParams>) -> String {
        match crate::shared::etw_start(
            &self.session_manager,
            &params.session_id,
            &params.provider_name,
        )
        .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Stop an ETW trace in the target debugging session")]
    async fn etw_stop(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match crate::shared::etw_stop(&self.session_manager, &params.session_id).await {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Get ETW events collected in the target debugging session")]
    async fn etw_events(&self, Parameters(params): Parameters<EtwEventsParams>) -> String {
        match crate::shared::etw_events(&self.session_manager, &params.session_id, params.limit)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(
        description = "Poll pending debugger events (breakpoints, exceptions, module loads, etc.) from the target debugging session"
    )]
    async fn debug_poll_events(
        &self,
        Parameters(params): Parameters<GenericSessionParams>,
    ) -> String {
        match self.session_manager.poll_events(&params.session_id).await {
            Ok(events) => Self::to_json(&events),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(
        description = "Open a TTD (Time Travel Debugging) .run trace file for replay; returns a TTD session id and the trace's first/last positions"
    )]
    async fn ttd_open(&self, Parameters(params): Parameters<TtdOpenParams>) -> String {
        match crate::shared::ttd_open(&self.ttd_manager, &params.trace_path, params.session_id)
            .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Seek to a specific position (sequence:step) in an opened TTD trace")]
    async fn ttd_seek(&self, Parameters(params): Parameters<TtdSeekParams>) -> String {
        match crate::shared::ttd_seek(
            &self.ttd_manager,
            &params.session_id,
            params.sequence,
            params.step,
        )
        .await
        {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Close an opened TTD trace and free its replay engine and cursor")]
    async fn ttd_close(&self, Parameters(params): Parameters<GenericSessionParams>) -> String {
        match crate::shared::ttd_close(&self.ttd_manager, &params.session_id).await {
            Ok(result) => result,
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "Resolve a type from a PDB file (offline, no session required)")]
    async fn pdb_resolve_type(
        &self,
        Parameters(params): Parameters<PdbResolveTypeParams>,
    ) -> String {
        match crate::shared::pdb_resolve_type(&params.pdb_path, &params.type_name) {
            Ok(result) => Self::to_json(&result),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }

    #[tool(description = "List all named types in a PDB file (offline, no session required)")]
    async fn pdb_list_types(&self, Parameters(params): Parameters<PdbListTypesParams>) -> String {
        match crate::shared::pdb_list_types(&params.pdb_path) {
            Ok(types) => Self::to_json(&types),
            Err(e) => serde_json::json!({"error": e.to_string()}).to_string(),
        }
    }
}

#[tool_handler(router = Self::public_router(), name = "umbra", version = "0.1.0", instructions = "Start with umbra_help to browse categories, tools, and schemas, then use umbra_read for verified inspection or umbra_call for mutations, execution control, and scripting. Legacy native_help, native_call, and flat ETW/TTD/PDB tools remain available for compatibility.")]
impl ServerHandler for DebugMcpServer {}

#[cfg(test)]
mod tests {
    use super::{Arc, DebugMcpServer};

    #[test]
    fn public_router_exposes_only_catalogue_and_compatibility_tools() {
        let router = DebugMcpServer::public_router();
        let tools = router.list_all();
        let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(
            names,
            [
                "etw_events",
                "etw_start",
                "etw_stop",
                "native_call",
                "native_help",
                "pdb_list_types",
                "pdb_resolve_type",
                "ttd_close",
                "ttd_open",
                "ttd_seek",
                "umbra_call",
                "umbra_help",
                "umbra_read",
            ]
        );
        for hidden in [
            "debug_attach",
            "session_list",
            "kernel_list_drivers",
            "symbols_lookup",
            "extensions_invoke",
            "unknown",
        ] {
            assert!(router.get(hidden).is_none(), "{hidden}");
        }
    }

    #[tokio::test]
    async fn cached_router_keeps_managers_local_to_each_server() {
        let first = DebugMcpServer::new();
        let router = DebugMcpServer::public_router();
        let second = DebugMcpServer::new();
        assert!(std::ptr::eq(router, DebugMcpServer::public_router()));
        assert!(!Arc::ptr_eq(
            &first.session_manager,
            &second.session_manager
        ));
        assert!(!Arc::ptr_eq(&first.static_manager, &second.static_manager));
        assert!(Arc::ptr_eq(
            &first.session_manager,
            &first.clone().session_manager
        ));
    }
}
