use super::transport::Transport;
use super::{invalid, target, unsupported, with_cleanup};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout_at, Duration, Instant};

const MAX_MEMORY: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BreakpointGroup {
    Function,
    Instruction,
    Data,
}

impl BreakpointGroup {
    fn capability(self) -> &'static str {
        match self {
            Self::Function => "supportsFunctionBreakpoints",
            Self::Instruction => "supportsInstructionBreakpoints",
            Self::Data => "supportsDataBreakpoints",
        }
    }

    fn command(self) -> &'static str {
        match self {
            Self::Function => "setFunctionBreakpoints",
            Self::Instruction => "setInstructionBreakpoints",
            Self::Data => "setDataBreakpoints",
        }
    }
}

#[derive(Clone)]
struct Breakpoint {
    id: u64,
    kind: String,
    address: Option<String>,
    expression: Option<String>,
    data_id: Option<String>,
    data_size: Option<u8>,
    enabled: bool,
    pass_count: u64,
    condition: Option<String>,
    adapter: Value,
}

impl Breakpoint {
    fn group(&self) -> BreakpointGroup {
        if self.data_id.is_some() {
            BreakpointGroup::Data
        } else if self.address.is_some() {
            BreakpointGroup::Instruction
        } else {
            BreakpointGroup::Function
        }
    }

    fn request(&self) -> Value {
        let mut request = match self.group() {
            BreakpointGroup::Instruction => json!({"instructionReference": self.address}),
            BreakpointGroup::Function => json!({"name": self.expression}),
            BreakpointGroup::Data => json!({
                "dataId": self.data_id,
                "accessType": if self.kind == "read_write" { "readWrite" } else { "write" },
            }),
        };
        if let Some(condition) = &self.condition {
            request["condition"] = json!(condition);
        }
        if self.pass_count > 1 {
            request["hitCondition"] = json!(self.pass_count.to_string());
        }
        request
    }

    fn value(&self) -> Value {
        let mut value = json!({
            "id": self.id.to_string(),
            "kind": self.kind,
            "address": self.address,
            "expression": self.expression,
            "enabled": self.enabled,
            "pass_count": self.pass_count,
            "condition": self.condition,
            "adapter": self.adapter
        });
        if let Some(size) = self.data_size {
            value["data_size"] = json!(size);
        }
        value
    }
}

#[derive(Default)]
pub(super) struct Operations {
    breakpoints: Vec<Breakpoint>,
    next_breakpoint: u64,
    launched: bool,
    core_file: bool,
    breakpoint_uncertain: bool,
    temporary_instruction: bool,
}

impl Operations {
    pub async fn call(
        &mut self,
        wire: &Arc<Transport>,
        operation: &str,
        arguments: Value,
        duration: Duration,
    ) -> Result<Value> {
        if matches!(operation, "launch" | "attach" | "open_dump" | "connect") {
            return self.start(wire, operation, &arguments, duration).await;
        }
        if !wire.lock().target {
            return Err(DebugError::NotAttached);
        }
        match operation {
            "wait" => wire.wait_stopped(None, duration).await,
            "run_until" => self.run_until(wire, &arguments, duration).await,
            "resume" => {
                self.require_live()?;
                require_stopped(wire)?;
                let thread = selected_thread(wire, duration).await?;
                wire.execution_started();
                wire.request(
                    "continue",
                    json!({"threadId": thread, "singleThread": false}),
                    duration,
                )
                .await?;
                Ok(wire.status())
            }
            "step" => {
                self.require_live()?;
                require_stopped(wire)?;
                let interrupt_generation = wire.lock().interrupt_generation;
                let command = match text(&arguments, "mode")? {
                    "into" => "stepIn",
                    "over" => "next",
                    "out" => "stepOut",
                    "branch" => return branch_step(wire, duration, interrupt_generation).await,
                    _ => return Err(invalid("mode must be into, over, out, or branch")),
                };
                let thread = selected_thread(wire, duration).await?;
                let mut request = json!({"threadId": thread, "singleThread": false});
                if wire.capability("supportsSteppingGranularity") {
                    request["granularity"] = json!("instruction");
                }
                let generation = wire.execution_started();
                wire.request(command, request, duration).await?;
                wire.wait_stopped(Some(generation), duration).await
            }
            "restart" => {
                if !self.launched {
                    return Err(unsupported("LLDB restart is limited to launched targets"));
                }
                wire.require("supportsRestartRequest")?;
                let generation = wire.execution_started();
                wire.request("restart", json!({}), duration).await?;
                wire.wait_stopped(Some(generation), duration).await
            }
            "read_memory" => {
                require_stopped(wire)?;
                let (address, size) = memory_range(&arguments)?;
                let (data, unreadable) = read_memory(wire, address, size, duration).await?;
                Ok(
                    json!({"address": hex(address), "requested_size": size, "data": &data,
                    "bytes_read": data.len(), "unreadable_bytes": unreadable,
                    "unreadable_address": if unreadable > 0 { Some(hex(address + data.len() as u64)) } else { None }}),
                )
            }
            "write_memory" => {
                self.require_live()?;
                require_stopped(wire)?;
                wire.require("supportsWriteMemoryRequest")?;
                let address = address(&arguments, "address")?;
                let bytes = bytes(&arguments, "data", MAX_MEMORY)?;
                checked_range(address, bytes.len())?;
                let result = wire
                    .request(
                        "writeMemory",
                        json!({"memoryReference": hex(address),
                    "data": encode_base64(&bytes), "allowPartial": false}),
                        duration,
                    )
                    .await?;
                let count = result
                    .get("bytesWritten")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| target("writeMemory omitted bytesWritten"))?;
                if count != bytes.len() as u64 {
                    return Err(target(format!(
                        "Partial LLDB memory write: {count}/{} bytes",
                        bytes.len()
                    )));
                }
                Ok(json!({"address": hex(address), "bytes_written": count}))
            }
            "memory_search" | "memory_export" => {
                require_stopped(wire)?;
                let (address, size) = memory_range(&arguments)?;
                let pattern = if operation == "memory_search" {
                    Some(bytes(&arguments, "pattern", 4096)?)
                } else {
                    None
                };
                let maximum = count(&arguments, "max_results", 256, 4096)?;
                let output_path = if operation == "memory_export" {
                    Some(text(&arguments, "path")?.to_owned())
                } else {
                    None
                };
                let (data, unreadable) = read_memory(wire, address, size, duration).await?;
                if let Some(pattern) = pattern {
                    let mut found = Vec::new();
                    let mut limited = false;
                    for (offset, candidate) in data.windows(pattern.len()).enumerate() {
                        if candidate == pattern {
                            if found.len() == maximum {
                                limited = true;
                                break;
                            }
                            found.push(hex(address + offset as u64));
                        }
                    }
                    Ok(
                        json!({"address": hex(address), "matches": found, "limited": limited,
                        "bytes_searched": data.len(), "unreadable_bytes": unreadable}),
                    )
                } else {
                    if unreadable != 0 {
                        return Err(target(
                            "Cannot export a memory range containing unreadable bytes",
                        ));
                    }
                    let path = output_path.ok_or_else(|| invalid("Missing export path"))?;
                    let mut output = tokio::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .await?;
                    output.write_all(&data).await?;
                    output.flush().await?;
                    Ok(json!({"path": path, "address": hex(address), "bytes_written": data.len()}))
                }
            }
            "list_threads" => wire.request("threads", json!({}), duration).await,
            "thread_select" => {
                require_stopped(wire)?;
                let tid = count_u64(&arguments, "tid", None, i32::MAX as u64)?;
                let threads = wire.request("threads", json!({}), duration).await?;
                let exists = threads
                    .get("threads")
                    .and_then(Value::as_array)
                    .map(|threads| {
                        threads
                            .iter()
                            .any(|thread| thread.get("id").and_then(Value::as_u64) == Some(tid))
                    })
                    .unwrap_or(false);
                if !exists {
                    return Err(invalid("Thread is absent from the adapter's thread list"));
                }
                wire.lock().thread = Some(tid);
                Ok(json!({"selected_thread": tid}))
            }
            "stack_trace" => {
                require_stopped(wire)?;
                let thread = selected_thread(wire, duration).await?;
                let levels = count(&arguments, "max_frames", 64, 1024)?;
                wire.request(
                    "stackTrace",
                    json!({"threadId": thread, "startFrame": 0,
                    "levels": levels, "format": {"hex": true}}),
                    duration,
                )
                .await
            }
            "list_modules" => {
                wire.require("supportsModulesRequest")?;
                wire.request(
                    "modules",
                    json!({"startModule": 0, "moduleCount": 1024}),
                    duration,
                )
                .await
            }
            "get_registers" => registers(wire, duration).await,
            "register_write" => {
                self.require_live()?;
                require_stopped(wire)?;
                let name = text(&arguments, "name")?;
                if name.len() > 64
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return Err(invalid(
                        "Register name must contain only letters, digits, or underscores",
                    ));
                }
                let value = hex(address(&arguments, "value")?);
                console(wire, &format!("register write {name} {value}"), duration).await
            }
            "evaluate" => {
                require_stopped(wire)?;
                let expression = text(&arguments, "expression")?;
                let frame = top_frame(wire, duration).await?;
                wire.request(
                    "evaluate",
                    json!({"expression": expression, "context": "watch",
                    "frameId": frame, "format": {"hex": true}}),
                    duration,
                )
                .await
            }
            "disassemble" => {
                require_stopped(wire)?;
                wire.require("supportsDisassembleRequest")?;
                let address = hex(address(&arguments, "address")?);
                let count = count(&arguments, "count", 16, 4096)?;
                wire.request(
                    "disassemble",
                    json!({"memoryReference": address,
                    "instructionCount": count, "resolveSymbols": true}),
                    duration,
                )
                .await
            }
            "breakpoint_create" | "breakpoint_update" | "remove_breakpoint" => {
                self.require_live()?;
                require_stopped(wire)?;
                self.breakpoints(wire, operation, &arguments, duration)
                    .await
            }
            "list_breakpoints" => Ok(
                json!({"breakpoints": self.breakpoints.iter().map(Breakpoint::value).collect::<Vec<_>>(),
                "synchronized": !self.breakpoint_uncertain}),
            ),
            "lookup_symbol" => {
                require_stopped(wire)?;
                console(
                    wire,
                    &format!(
                        "image lookup --verbose --name {}",
                        quote(text(&arguments, "symbol")?)?
                    ),
                    duration,
                )
                .await
            }
            "symbol_at" => {
                require_stopped(wire)?;
                console(
                    wire,
                    &format!(
                        "image lookup --verbose --address {}",
                        hex(address(&arguments, "address")?)
                    ),
                    duration,
                )
                .await
            }
            "resolve_type" => {
                require_stopped(wire)?;
                console(
                    wire,
                    &format!(
                        "image lookup --type {}",
                        quote(text(&arguments, "type_name")?)?
                    ),
                    duration,
                )
                .await
            }
            "memory_query" => {
                require_stopped(wire)?;
                console(
                    wire,
                    &format!("memory region {}", hex(address(&arguments, "address")?)),
                    duration,
                )
                .await
            }
            "symbols_path" => {
                require_stopped(wire)?;
                let command = match arguments.get("path").filter(|value| !value.is_null()) {
                    Some(Value::String(path)) => format!(
                        "settings set target.debug-file-search-paths {}",
                        quote(path)?
                    ),
                    Some(_) => return Err(invalid("path must be a string")),
                    None => "settings show target.debug-file-search-paths".into(),
                };
                console(wire, &command, duration).await
            }
            "dump_write" => {
                require_stopped(wire)?;
                let path = text(&arguments, "path")?;
                if tokio::fs::try_exists(path).await? {
                    return Err(invalid("Dump destination already exists"));
                }
                let full = boolean(&arguments, "full", false)?;
                let command = if full {
                    format!("process save-core --style full -- {}", quote(path)?)
                } else {
                    format!("process save-core -- {}", quote(path)?)
                };
                let result = console(wire, &command, duration).await?;
                Ok(json!({"path": path, "full": full, "result": result}))
            }
            _ => Err(unsupported(format!(
                "LLDB operation '{operation}' is not implemented"
            ))),
        }
    }

    async fn run_until(
        &mut self,
        wire: &Arc<Transport>,
        arguments: &Value,
        duration: Duration,
    ) -> Result<Value> {
        self.require_live()?;
        require_stopped(wire)?;
        wire.require("supportsInstructionBreakpoints")?;
        if self.breakpoint_uncertain {
            return Err(target("Breakpoint state is uncertain; detach this session"));
        }
        let destination = address(arguments, "address")?;
        let interrupt_generation = wire.lock().interrupt_generation;
        let mut seen = BTreeSet::new();
        for breakpoint in self
            .breakpoints
            .iter()
            .filter(|bp| bp.enabled && bp.group() == BreakpointGroup::Instruction)
        {
            if let Some(address) = &breakpoint.address {
                let address = parse_address(address)?;
                if breakpoint
                    .adapter
                    .get("id")
                    .and_then(Value::as_u64)
                    .is_none()
                {
                    return Err(unsupported(
                        "run_until requires identified preexisting instruction breakpoints",
                    ));
                }
                if address == destination || !seen.insert(address) {
                    return Err(unsupported(
                        "run_until requires a distinct instruction address without duplicate active breakpoints",
                    ));
                }
            }
        }
        let thread = selected_thread(wire, duration).await?;
        let mut requests = self.instruction_requests();
        requests.push(json!({"instructionReference": hex(destination)}));
        self.temporary_instruction = true;
        let response = wire
            .request(
                "setInstructionBreakpoints",
                json!({"breakpoints": requests}),
                duration,
            )
            .await?;
        let actual = breakpoint_results(&response, self.instruction_requests().len() + 1)?;
        self.check_instruction_identity(&actual[..actual.len() - 1])?;
        let temporary = actual
            .last()
            .ok_or_else(|| target("LLDB omitted the temporary breakpoint"))?;
        let temporary_id = verified_instruction(temporary, destination)?;
        if self
            .breakpoints
            .iter()
            .any(|bp| bp.adapter.get("id").and_then(Value::as_u64) == Some(temporary_id))
        {
            return Err(target("LLDB reused a user breakpoint for run_until"));
        }
        let (mut ticket, generation) = wire.begin_run_until(thread, interrupt_generation)?;
        ticket.finish(duration).await?;
        wire.wait_stopped(Some(generation), duration).await?;
        let (stop, stopped_generation) = {
            let state = wire.lock();
            if state.phase != "stopped" || state.interrupt_generation != interrupt_generation {
                return Err(target(
                    "LLDB run_until was interrupted or the target exited",
                ));
            }
            (state.last_stop.clone(), state.stop_generation)
        };
        let stopped_thread = run_until_stop_thread(&stop, temporary_id)?;
        let frames = wire
            .request(
                "stackTrace",
                json!({"threadId": stopped_thread, "startFrame": 0, "levels": 1}),
                duration,
            )
            .await?;
        let pc = frames
            .pointer("/stackFrames/0/instructionPointerReference")
            .and_then(Value::as_str)
            .ok_or_else(|| target("LLDB omitted the stopped instruction pointer"))?;
        if parse_address(pc)? != destination {
            return Err(target("LLDB stopped at a different instruction address"));
        }
        {
            let state = wire.lock();
            if state.phase != "stopped"
                || state.stop_generation != stopped_generation
                || state.interrupt_generation != interrupt_generation
            {
                return Err(target("LLDB run_until stop changed during verification"));
            }
        }
        Ok(json!({"address": hex(destination), "reached": true, "status": wire.status()}))
    }

    fn instruction_requests(&self) -> Vec<Value> {
        self.breakpoints
            .iter()
            .filter(|bp| bp.enabled && bp.group() == BreakpointGroup::Instruction)
            .map(Breakpoint::request)
            .collect()
    }

    fn check_instruction_identity(&self, actual: &[Value]) -> Result<()> {
        for (breakpoint, actual) in self
            .breakpoints
            .iter()
            .filter(|bp| bp.enabled && bp.group() == BreakpointGroup::Instruction)
            .zip(actual.iter())
        {
            if let Some(id) = breakpoint.adapter.get("id").and_then(Value::as_u64) {
                if actual.get("id").and_then(Value::as_u64) != Some(id) {
                    return Err(target("LLDB replaced a preexisting instruction breakpoint"));
                }
            }
        }
        Ok(())
    }

    pub async fn cleanup_run_until(&mut self, wire: &Arc<Transport>) -> Result<()> {
        if !self.temporary_instruction {
            return Ok(());
        }
        let closed = {
            let state = wire.lock();
            !state.target && state.phase == "closed"
        };
        if closed {
            self.temporary_instruction = false;
            return Ok(());
        }
        let result = async {
            let requests = self.instruction_requests();
            let response = wire
                .request(
                    "setInstructionBreakpoints",
                    json!({"breakpoints": requests}),
                    Duration::from_secs(3),
                )
                .await?;
            let actual = breakpoint_results(&response, self.instruction_requests().len())?;
            self.check_instruction_identity(actual)?;
            for (breakpoint, actual) in self
                .breakpoints
                .iter_mut()
                .filter(|bp| bp.enabled && bp.group() == BreakpointGroup::Instruction)
                .zip(actual.iter())
            {
                breakpoint.adapter = actual.clone();
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => {
                self.temporary_instruction = false;
                Ok(())
            }
            Err(error) => {
                self.breakpoint_uncertain = true;
                Err(with_cleanup(error, wire.close(false).await))
            }
        }
    }

    fn require_live(&self) -> Result<()> {
        if self.core_file {
            Err(unsupported("Operation requires a live LLDB target"))
        } else {
            Ok(())
        }
    }

    async fn start(
        &mut self,
        wire: &Arc<Transport>,
        operation: &str,
        arguments: &Value,
        duration: Duration,
    ) -> Result<Value> {
        if wire.lock().target {
            return Err(invalid("LLDB session already owns a target"));
        }
        let mut request = json!({"stopOnEntry": true, "console": "internalConsole", "runInTerminal": false,
            "commandEscapePrefix": "`", "timeout": duration.as_secs().max(1), "waitFor": false,
            "initCommands": ["settings set auto-confirm true"], "detachOnError": true,
            "disableSTDIO": true, "shellExpandArguments": false});
        if operation == "launch" || operation == "open_dump" {
            request["program"] = json!(text(arguments, "program")?);
        } else if let Some(program) = arguments.get("program").filter(|value| !value.is_null()) {
            if !program.is_string() {
                return Err(invalid("program must be a string"));
            }
            request["program"] = program.clone();
        }
        match operation {
            "launch" => {
                let args: Vec<String> = serde_json::from_value(
                    arguments.get("args").cloned().unwrap_or_else(|| json!([])),
                )?;
                if args.len() > 4096 || args.iter().any(|arg| arg.contains('\0')) {
                    return Err(invalid("Invalid launch arguments"));
                }
                request["args"] = json!(args);
                if let Some(cwd) = arguments.get("cwd").filter(|value| !value.is_null()) {
                    if !cwd.is_string() {
                        return Err(invalid("cwd must be a string"));
                    }
                    request["cwd"] = cwd.clone();
                }
                let env: std::collections::BTreeMap<String, String> = serde_json::from_value(
                    arguments.get("env").cloned().unwrap_or_else(|| json!({})),
                )?;
                if env.len() > 4096
                    || env.iter().any(|(key, value)| {
                        key.is_empty() || key.contains(['=', '\0']) || value.contains('\0')
                    })
                {
                    return Err(invalid("Invalid launch environment"));
                }
                request["env"] = json!(env);
            }
            "attach" => request["pid"] = json!(count_u64(arguments, "pid", None, u32::MAX as u64)?),
            "open_dump" => request["coreFile"] = json!(text(arguments, "path")?),
            "connect" => {
                let endpoint = text(arguments, "endpoint")?;
                let (host, port) = endpoint
                    .rsplit_once(':')
                    .ok_or_else(|| invalid("endpoint must be host:port"))?;
                let host = host.trim_start_matches('[').trim_end_matches(']');
                if host.is_empty()
                    || !host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".-_:%".contains(&byte))
                {
                    return Err(invalid("Invalid remote hostname"));
                }
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| invalid("Invalid remote port"))?;
                let hostname = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                };
                request["gdb-remote-hostname"] = json!(&hostname);
                request["gdb-remote-port"] = json!(port);
                request["attachCommands"] = json!([format!(
                    "process connect --plugin gdb-remote {}",
                    quote(&format!("connect://{hostname}:{port}"))?
                )]);
            }
            _ => return Err(invalid("Unknown LLDB target start operation")),
        }
        {
            let mut state = wire.lock();
            state.target = true;
            state.phase = "starting".into();
        }
        let result = async {
            let command = if operation == "launch" { "launch" } else { "attach" };
            let mut ticket = wire.begin(command, request)?;
            let completed = tokio::select! {
                result = ticket.finish(duration) => { result?; wire.wait_initialized(duration).await?; true }
                result = wire.wait_initialized(duration) => { result?; false }
            };
            if wire.capability("supportsConfigurationDoneRequest") {
                wire.request("configurationDone", json!({}), duration).await?;
            }
            if !completed { ticket.finish(duration).await?; }
            {
                let mut state = wire.lock();
                if state.phase == "starting" { state.phase = "running".into(); }
            }
            wire.wait_stopped(None, duration).await
        }.await;
        match result {
            Ok(status) => {
                self.launched = operation == "launch";
                self.core_file = operation == "open_dump";
                Ok(status)
            }
            Err(error) => Err(with_cleanup(error, wire.close(false).await)),
        }
    }

    async fn breakpoints(
        &mut self,
        wire: &Arc<Transport>,
        operation: &str,
        arguments: &Value,
        duration: Duration,
    ) -> Result<Value> {
        if self.breakpoint_uncertain {
            return Err(target(
                "Breakpoint state is uncertain after a failed update; detach this session",
            ));
        }
        let mut proposed = self.breakpoints.clone();
        let id;
        let target_group;
        if operation == "breakpoint_create" {
            if proposed.len() >= 1024 {
                return Err(invalid("LLDB breakpoint limit is 1024"));
            }
            let kind = arguments
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("code");
            if !matches!(kind, "code" | "execute" | "write" | "read_write") {
                return Err(invalid("Unsupported breakpoint kind"));
            }
            if boolean(arguments, "one_shot", false)? {
                return Err(unsupported(
                    "LLDB DAP does not expose one-shot breakpoints or watchpoints",
                ));
            }
            let address = arguments
                .get("address")
                .filter(|value| !value.is_null())
                .map(|_| address(arguments, "address").map(hex))
                .transpose()?;
            let expression = arguments
                .get("expression")
                .filter(|value| !value.is_null())
                .map(|_| text(arguments, "expression").map(ToOwned::to_owned))
                .transpose()?;
            if address.is_some() == expression.is_some() {
                return Err(invalid("Supply exactly one of address or expression"));
            }
            let pass_count = count_u64(arguments, "pass_count", Some(1), u32::MAX as u64)?;
            let condition = optional_text(arguments, "condition")?;
            check_breakpoint_options(wire, pass_count, condition.as_deref())?;
            let mut data_id = None;
            let mut data_size = None;
            if matches!(kind, "code" | "execute") {
                if arguments
                    .get("data_size")
                    .filter(|value| !value.is_null())
                    .is_some()
                {
                    return Err(unsupported("Code breakpoints do not take data_size"));
                }
                if address.is_some() {
                    wire.require("supportsInstructionBreakpoints")?;
                    target_group = BreakpointGroup::Instruction;
                } else {
                    wire.require("supportsFunctionBreakpoints")?;
                    target_group = BreakpointGroup::Function;
                }
            } else {
                wire.require("supportsDataBreakpoints")?;
                let info_args = if let Some(target_address) = address.as_deref() {
                    let parsed = parse_address(target_address)?;
                    let size = count_u64(arguments, "data_size", Some(1), 8)? as u8;
                    if !matches!(size, 1 | 2 | 4 | 8) {
                        return Err(invalid("Watchpoint data_size must be 1, 2, 4, or 8"));
                    }
                    checked_range(parsed, size as usize)?;
                    wire.require("supportsDataBreakpointBytes")?;
                    data_size = Some(size);
                    json!({"name": target_address, "asAddress": true, "bytes": size})
                } else {
                    if arguments
                        .get("data_size")
                        .filter(|value| !value.is_null())
                        .is_some()
                    {
                        return Err(invalid("Expression watchpoints infer their data size"));
                    }
                    let frame = top_frame(wire, duration).await?;
                    json!({"name": expression.as_deref(), "frameId": frame})
                };
                let info = wire
                    .request("dataBreakpointInfo", info_args, duration)
                    .await?;
                let resolved_id = info
                    .get("dataId")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| {
                        target(
                            info.get("description")
                                .and_then(Value::as_str)
                                .unwrap_or("LLDB cannot set a data watchpoint at that location"),
                        )
                    })?;
                let required_access = if kind == "read_write" {
                    "readWrite"
                } else {
                    "write"
                };
                if let Some(access_types) = info.get("accessTypes").and_then(Value::as_array) {
                    if !access_types
                        .iter()
                        .any(|value| value.as_str() == Some(required_access))
                    {
                        return Err(unsupported(format!(
                            "LLDB watchpoint location does not support '{kind}' access"
                        )));
                    }
                }
                data_id = Some(resolved_id);
                target_group = BreakpointGroup::Data;
            }
            self.next_breakpoint = self
                .next_breakpoint
                .checked_add(1)
                .ok_or_else(|| target("Breakpoint identifier exhausted"))?;
            id = self.next_breakpoint;
            proposed.push(Breakpoint {
                id,
                kind: kind.to_owned(),
                address,
                expression,
                data_id,
                data_size,
                enabled: true,
                pass_count,
                condition,
                adapter: Value::Null,
            });
        } else {
            id = text(arguments, "id")?
                .parse::<u64>()
                .map_err(|_| invalid("Invalid LLDB breakpoint id"))?;
            let index = proposed
                .iter()
                .position(|breakpoint| breakpoint.id == id)
                .ok_or_else(|| invalid("Unknown LLDB breakpoint id"))?;
            target_group = proposed[index].group();
            if operation == "remove_breakpoint" {
                proposed.remove(index);
            } else {
                let breakpoint = &mut proposed[index];
                if arguments
                    .get("enabled")
                    .filter(|value| !value.is_null())
                    .is_some()
                {
                    breakpoint.enabled = boolean(arguments, "enabled", true)?;
                }
                if arguments
                    .get("pass_count")
                    .filter(|value| !value.is_null())
                    .is_some()
                {
                    breakpoint.pass_count =
                        count_u64(arguments, "pass_count", None, u32::MAX as u64)?;
                }
                if arguments
                    .get("condition")
                    .filter(|value| !value.is_null())
                    .is_some()
                {
                    breakpoint.condition = optional_text(arguments, "condition")?;
                }
                check_breakpoint_options(
                    wire,
                    breakpoint.pass_count,
                    breakpoint.condition.as_deref(),
                )?;
            }
        }
        self.breakpoint_uncertain = true;
        if wire.capability(target_group.capability()) {
            let indices: Vec<usize> = proposed
                .iter()
                .enumerate()
                .filter(|(_, breakpoint)| breakpoint.enabled && breakpoint.group() == target_group)
                .map(|(index, _)| index)
                .collect();
            let requests: Vec<Value> = indices
                .iter()
                .map(|index| proposed[*index].request())
                .collect();
            let result = wire
                .request(
                    target_group.command(),
                    json!({"breakpoints": requests}),
                    duration,
                )
                .await?;
            let actual = result
                .get("breakpoints")
                .and_then(Value::as_array)
                .ok_or_else(|| target("Adapter omitted breakpoint results"))?;
            if actual.len() != indices.len() {
                return Err(target("Adapter returned a mismatched breakpoint count"));
            }
            for (index, actual) in indices.into_iter().zip(actual.iter()) {
                proposed[index].adapter = actual.clone();
            }
        }
        for breakpoint in proposed.iter_mut().filter(|breakpoint| !breakpoint.enabled) {
            breakpoint.adapter = Value::Null;
        }
        self.breakpoints = proposed;
        self.breakpoint_uncertain = false;
        if operation == "remove_breakpoint" {
            Ok(json!({"removed": id.to_string()}))
        } else {
            self.breakpoints
                .iter()
                .find(|breakpoint| breakpoint.id == id)
                .map(Breakpoint::value)
                .ok_or_else(|| target("Lost LLDB breakpoint"))
        }
    }
}

fn breakpoint_results(response: &Value, expected: usize) -> Result<&[Value]> {
    let actual = response
        .get("breakpoints")
        .and_then(Value::as_array)
        .ok_or_else(|| target("Adapter omitted breakpoint results"))?;
    if actual.len() != expected {
        return Err(target("Adapter returned a mismatched breakpoint count"));
    }
    Ok(actual)
}

fn verified_instruction(breakpoint: &Value, destination: u64) -> Result<u64> {
    if breakpoint.get("verified").and_then(Value::as_bool) != Some(true) {
        return Err(target(
            "LLDB could not verify the temporary instruction breakpoint",
        ));
    }
    let bound = breakpoint
        .get("instructionReference")
        .and_then(Value::as_str)
        .ok_or_else(|| target("LLDB omitted the temporary breakpoint address"))?;
    let offset = match breakpoint.get("offset") {
        Some(value) => value
            .as_i64()
            .ok_or_else(|| target("Invalid LLDB breakpoint offset"))?,
        None => 0,
    };
    if parse_address(bound)?.checked_add_signed(offset) != Some(destination) {
        return Err(target(
            "LLDB bound the temporary breakpoint at a different address",
        ));
    }
    breakpoint
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0 && *id <= i32::MAX as u64)
        .ok_or_else(|| target("LLDB omitted the temporary breakpoint identifier"))
}

fn run_until_stop_thread(stop: &Value, temporary_id: u64) -> Result<u64> {
    if !matches!(
        stop.get("reason").and_then(Value::as_str),
        Some("breakpoint" | "instruction breakpoint")
    ) {
        return Err(target("LLDB stopped for a reason unrelated to run_until"));
    }
    let hits = stop
        .get("hitBreakpointIds")
        .and_then(Value::as_array)
        .ok_or_else(|| target("LLDB omitted run_until breakpoint stop identifiers"))?;
    if !hits.iter().any(|id| id.as_u64() == Some(temporary_id)) {
        return Err(target("LLDB stopped at an unrelated breakpoint"));
    }
    stop.get("threadId")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)
        .ok_or_else(|| target("LLDB omitted the run_until stop thread"))
}

fn check_breakpoint_options(
    wire: &Transport,
    pass_count: u64,
    condition: Option<&str>,
) -> Result<()> {
    if pass_count > 1 {
        wire.require("supportsHitConditionalBreakpoints")?;
    }
    if condition.is_some() {
        wire.require("supportsConditionalBreakpoints")?;
    }
    Ok(())
}

fn branch_status(wire: &Transport, count: u64, transfer: bool, interrupted: bool) -> Value {
    let mut state = wire.status();
    state["branch_step"] = json!({
        "instructions_executed": count,
        "control_transfer_executed": transfer,
        "interrupted": interrupted,
        "step_limit": 4096
    });
    state
}

fn parse_target_arch(output: &str) -> Result<disassembler::Arch> {
    for line in output.lines() {
        if !line.trim_start().starts_with('*') {
            continue;
        }
        if let Some((_, after)) = line.split_once("arch=") {
            let triple = after
                .split(|ch: char| ch == ',' || ch == ')' || ch.is_whitespace())
                .next()
                .unwrap_or_default();
            let cpu = triple.split('-').next().unwrap_or_default();
            if cpu.eq_ignore_ascii_case("x86_64")
                || cpu.eq_ignore_ascii_case("x86_64h")
                || cpu.eq_ignore_ascii_case("amd64")
            {
                return Ok(disassembler::Arch::X64);
            }
            if cpu.eq_ignore_ascii_case("i386")
                || cpu.eq_ignore_ascii_case("i486")
                || cpu.eq_ignore_ascii_case("i586")
                || cpu.eq_ignore_ascii_case("i686")
            {
                return Ok(disassembler::Arch::X86);
            }
        }
    }
    Err(unsupported(
        "Branch stepping requires a positively identified x86/x64 target architecture",
    ))
}

async fn branch_step(
    wire: &Arc<Transport>,
    duration: Duration,
    interrupt_generation: u64,
) -> Result<Value> {
    wire.require("supportsReadMemoryRequest")?;
    wire.require("supportsSteppingGranularity")?;
    let deadline = Instant::now() + duration;
    let target_info = console(wire, "target list", duration).await?;
    let arch = parse_target_arch(
        target_info
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )?;
    timeout_at(deadline, async {
        for count in 1..=4096u64 {
            if wire.lock().interrupt_generation != interrupt_generation {
                return Ok(branch_status(wire, count - 1, false, true));
            }
            require_stopped(wire)?;
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(DebugError::Timeout)?;
            let thread = selected_thread(wire, remaining).await?;
            let frames = wire
                .request(
                    "stackTrace",
                    json!({"threadId": thread, "startFrame": 0, "levels": 1, "format": {"hex": true}}),
                    remaining,
                )
                .await?;
            let pc_str = frames
                .pointer("/stackFrames/0/instructionPointerReference")
                .and_then(Value::as_str)
                .ok_or_else(|| target("LLDB omitted current frame address"))?;
            let pc = parse_address(pc_str)?;
            let max_len = u64::MAX.saturating_sub(pc).saturating_add(1).min(15) as usize;
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(DebugError::Timeout)?;
            let (data, _) = read_memory(wire, pc, max_len, remaining).await?;
            if data.is_empty() {
                return Err(target("Cannot read the current x86/x64 instruction"));
            }
            let instruction = disassembler::decode_control_flow(&data, arch)
                .map_err(|_| target("Cannot decode the current x86/x64 instruction"))?;
            if wire.lock().interrupt_generation != interrupt_generation {
                return Ok(branch_status(wire, count - 1, false, true));
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(DebugError::Timeout)?;
            let generation = wire.execution_started();
            wire.request(
                "stepIn",
                json!({"threadId": thread, "singleThread": false, "granularity": "instruction"}),
                remaining,
            )
            .await?;
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(DebugError::Timeout)?;
            wire.wait_stopped(Some(generation), remaining).await?;
            let (reason, phase, current_interrupt) = {
                let state = wire.lock();
                (
                    state
                        .last_stop
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    state.phase.clone(),
                    state.interrupt_generation,
                )
            };
            let interrupted = current_interrupt != interrupt_generation
                || phase != "stopped"
                || reason.as_deref() != Some("step");
            if interrupted || instruction.is_control_transfer {
                return Ok(branch_status(
                    wire,
                    count,
                    instruction.is_control_transfer
                        && phase == "stopped"
                        && reason.as_deref() == Some("step"),
                    interrupted,
                ));
            }
        }
        Err(target("Branch step reached its 4096-instruction limit"))
    })
    .await
    .map_err(|_| DebugError::Timeout)?
}

fn require_stopped(wire: &Transport) -> Result<()> {
    if wire.lock().phase == "stopped" {
        Ok(())
    } else {
        Err(target("LLDB target must be stopped"))
    }
}

async fn selected_thread(wire: &Arc<Transport>, duration: Duration) -> Result<u64> {
    if let Some(thread) = wire.lock().thread {
        return Ok(thread);
    }
    let threads = wire.request("threads", json!({}), duration).await?;
    let thread = threads
        .pointer("/threads/0/id")
        .and_then(Value::as_u64)
        .ok_or_else(|| target("LLDB has no thread"))?;
    wire.lock().thread = Some(thread);
    Ok(thread)
}

async fn top_frame(wire: &Arc<Transport>, duration: Duration) -> Result<u64> {
    let thread = selected_thread(wire, duration).await?;
    let result = wire
        .request(
            "stackTrace",
            json!({"threadId": thread, "startFrame": 0, "levels": 1}),
            duration,
        )
        .await?;
    result
        .pointer("/stackFrames/0/id")
        .and_then(Value::as_u64)
        .ok_or_else(|| target("LLDB has no stack frame"))
}

async fn console(wire: &Arc<Transport>, command: &str, duration: Duration) -> Result<Value> {
    let frame = top_frame(wire, duration).await?;
    let result = wire
        .request(
            "evaluate",
            json!({"expression": format!("`{command}"), "context": "repl", "frameId": frame}),
            duration,
        )
        .await?;
    Ok(
        json!({"output": result.get("result").cloned().unwrap_or(Value::Null), "format": "lldb-command"}),
    )
}

async fn registers(wire: &Arc<Transport>, duration: Duration) -> Result<Value> {
    require_stopped(wire)?;
    let frame = top_frame(wire, duration).await?;
    let scopes = wire
        .request("scopes", json!({"frameId": frame}), duration)
        .await?;
    let scopes = scopes
        .get("scopes")
        .and_then(Value::as_array)
        .ok_or_else(|| target("LLDB omitted scopes"))?;
    let scope = scopes
        .iter()
        .find(|scope| {
            scope.get("presentationHint").and_then(Value::as_str) == Some("registers")
                || scope
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|name| name.eq_ignore_ascii_case("registers"))
                    .unwrap_or(false)
        })
        .ok_or_else(|| unsupported("LLDB adapter exposed no register scope"))?;
    let reference = scope
        .get("variablesReference")
        .and_then(Value::as_u64)
        .ok_or_else(|| target("Invalid LLDB register reference"))?;
    let result = wire.request("variables", json!({"variablesReference": reference, "start": 0, "count": 256, "format": {"hex": true}}), duration).await?;
    let variables = result
        .get("variables")
        .and_then(Value::as_array)
        .ok_or_else(|| target("LLDB omitted register variables"))?;
    if variables.len() > 256 {
        return Err(target("LLDB exceeded the register group limit"));
    }
    let mut groups = Vec::new();
    for variable in variables {
        let reference = variable
            .get("variablesReference")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if reference == 0 {
            groups.push(json!({"register": variable}));
        } else {
            if groups.len() >= 32 {
                return Err(target("LLDB exceeded the register set limit"));
            }
            let registers = wire
                .request(
                    "variables",
                    json!({"variablesReference": reference, "start": 0, "count": 1024,
                "format": {"hex": true}}),
                    duration,
                )
                .await?;
            groups.push(
                json!({"name": variable.get("name"), "registers": registers.get("variables")}),
            );
        }
        if serde_json::to_vec(&groups)?.len() > super::transport::MAX_FRAME {
            return Err(target("LLDB register result exceeds the output size limit"));
        }
    }
    Ok(json!({"groups": groups}))
}

async fn read_memory(
    wire: &Arc<Transport>,
    address: u64,
    size: usize,
    duration: Duration,
) -> Result<(Vec<u8>, usize)> {
    wire.require("supportsReadMemoryRequest")?;
    let result = wire
        .request(
            "readMemory",
            json!({"memoryReference": hex(address), "count": size}),
            duration,
        )
        .await?;
    let returned_address = result
        .get("address")
        .and_then(Value::as_str)
        .ok_or_else(|| target("readMemory omitted address"))?;
    if parse_address(returned_address)? != address {
        return Err(target("readMemory returned a different start address"));
    }
    let data = match result.get("data").filter(|value| !value.is_null()) {
        Some(Value::String(data)) => decode_base64(data)?,
        Some(_) => return Err(target("readMemory returned invalid data")),
        None => Vec::new(),
    };
    let unreadable = result
        .get("unreadableBytes")
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| target("Invalid unreadableBytes"))
        })
        .transpose()?
        .unwrap_or(0);
    if data.len() > size
        || unreadable > size as u64
        || data.len() as u64 + unreadable != size as u64
    {
        return Err(target(
            "readMemory did not account for every requested byte",
        ));
    }
    Ok((data, unreadable as usize))
}

fn text<'a>(arguments: &'a Value, name: &str) -> Result<&'a str> {
    let value = arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{name} must be a string")))?;
    if value.is_empty() || value.len() > 65536 || value.contains('\0') {
        return Err(invalid(format!("Invalid {name}")));
    }
    Ok(value)
}

fn optional_text(arguments: &Value, name: &str) -> Result<Option<String>> {
    match arguments.get(name).filter(|value| !value.is_null()) {
        Some(Value::String(value)) if value.is_empty() => Ok(None),
        Some(_) => Ok(Some(text(arguments, name)?.to_owned())),
        None => Ok(None),
    }
}

fn count_u64(arguments: &Value, name: &str, default: Option<u64>, maximum: u64) -> Result<u64> {
    let value = match arguments.get(name) {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| invalid(format!("{name} must be a positive integer")))?,
        None => default.ok_or_else(|| invalid(format!("Missing {name}")))?,
    };
    if value == 0 || value > maximum {
        return Err(invalid(format!("{name} must be between 1 and {maximum}")));
    }
    Ok(value)
}

fn count(arguments: &Value, name: &str, default: u64, maximum: u64) -> Result<usize> {
    Ok(count_u64(arguments, name, Some(default), maximum)? as usize)
}

fn boolean(arguments: &Value, name: &str, default: bool) -> Result<bool> {
    arguments
        .get(name)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid(format!("{name} must be a boolean")))
        })
        .unwrap_or(Ok(default))
}

fn parse_address(value: &str) -> Result<u64> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.is_empty() || value.len() > 16 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid(
            "Address must be an unsigned hexadecimal value of at most 64 bits",
        ));
    }
    u64::from_str_radix(value, 16).map_err(|_| invalid("Invalid hexadecimal address"))
}

fn address(arguments: &Value, name: &str) -> Result<u64> {
    parse_address(text(arguments, name)?)
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn memory_range(arguments: &Value) -> Result<(u64, usize)> {
    let address = address(arguments, "address")?;
    let size = count_u64(arguments, "size", None, MAX_MEMORY as u64)? as usize;
    checked_range(address, size)?;
    Ok((address, size))
}

fn checked_range(address: u64, size: usize) -> Result<()> {
    address
        .checked_add(size.saturating_sub(1) as u64)
        .ok_or_else(|| invalid("Memory range overflows the address space"))?;
    Ok(())
}

fn bytes(arguments: &Value, name: &str, maximum: usize) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = serde_json::from_value(
        arguments
            .get(name)
            .cloned()
            .ok_or_else(|| invalid(format!("Missing {name}")))?,
    )?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(invalid(format!(
            "{name} must contain between 1 and {maximum} bytes"
        )));
    }
    Ok(bytes)
}

fn quote(value: &str) -> Result<String> {
    if value.chars().any(char::is_control) || value.contains('`') {
        return Err(invalid(
            "LLDB command argument contains a control or substitution character",
        ));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        encoded.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        encoded.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 63) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(value & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    let (blocks, remainder) = encoded.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() || blocks.len() > MAX_MEMORY.div_ceil(3) {
        return Err(target("Invalid or excessive memory base64 data"));
    }
    let mut bytes = Vec::with_capacity(blocks.len() * 3);
    for (index, block) in blocks.iter().enumerate() {
        let mut values = [0u8; 4];
        let padding = if block[2] == b'=' {
            2
        } else if block[3] == b'=' {
            1
        } else {
            0
        };
        if (padding != 0 && index + 1 != blocks.len()) || (padding == 2 && block[3] != b'=') {
            return Err(target("Invalid base64 padding"));
        }
        for position in 0..4 - padding {
            values[position] = match block[position] {
                b'A'..=b'Z' => block[position] - b'A',
                b'a'..=b'z' => block[position] - b'a' + 26,
                b'0'..=b'9' => block[position] - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(target("Invalid base64 character")),
            };
        }
        if (padding == 2 && values[1] & 15 != 0) || (padding == 1 && values[2] & 3 != 0) {
            return Err(target("Invalid base64 trailing bits"));
        }
        let value = ((values[0] as u32) << 18)
            | ((values[1] as u32) << 12)
            | ((values[2] as u32) << 6)
            | values[3] as u32;
        bytes.push((value >> 16) as u8);
        if padding < 2 {
            bytes.push((value >> 8) as u8);
        }
        if padding == 0 {
            bytes.push(value as u8);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_base64_requires_complete_blocks_and_final_padding() {
        for bytes in [b"".as_slice(), b"a", b"ab", b"abc", b"abcd"] {
            assert_eq!(decode_base64(&encode_base64(bytes)).unwrap(), bytes);
        }
        for invalid in ["Y", "YQ", "YQ=", "YQ==YQ==", "YQ=A", "YR==", "YWJ="] {
            assert!(decode_base64(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn run_until_requires_exact_verified_binding() {
        assert_eq!(
            verified_instruction(
                &json!({
                    "verified": true, "id": 7, "instructionReference": "0x1000", "offset": 4,
                }),
                0x1004
            )
            .unwrap(),
            7
        );
        for breakpoint in [
            json!({"verified": false, "id": 7, "instructionReference": "0x1000"}),
            json!({"verified": true, "id": 7, "instructionReference": "0x1001"}),
            json!({"verified": true, "instructionReference": "0x1000"}),
            json!({"verified": true, "id": 7, "instructionReference": "0xffffffffffffffff", "offset": 1}),
        ] {
            assert!(verified_instruction(&breakpoint, 0x1000).is_err());
        }
    }

    #[test]
    fn run_until_rejects_unrelated_stops() {
        assert_eq!(
            run_until_stop_thread(
                &json!({
                    "reason": "instruction breakpoint", "threadId": 9, "hitBreakpointIds": [7],
                }),
                7
            )
            .unwrap(),
            9
        );
        for stop in [
            json!({"reason": "exception", "threadId": 9, "hitBreakpointIds": [7]}),
            json!({"reason": "breakpoint", "threadId": 9, "hitBreakpointIds": [8]}),
            json!({"reason": "pause", "threadId": 9}),
            json!({"reason": "breakpoint", "hitBreakpointIds": [7]}),
        ] {
            assert!(run_until_stop_thread(&stop, 7).is_err());
        }
    }

    #[test]
    fn run_until_preserves_instruction_options_and_disabled_state() {
        let breakpoint = |id, address: Option<&str>, enabled, condition: Option<&str>| Breakpoint {
            id,
            kind: "code".into(),
            address: address.map(str::to_owned),
            expression: None,
            data_id: None,
            data_size: None,
            enabled,
            pass_count: 4,
            condition: condition.map(str::to_owned),
            adapter: json!({"id": id}),
        };
        let watchpoint = Breakpoint {
            id: 4,
            kind: "read_write".into(),
            address: Some("0x1000".into()),
            expression: None,
            data_id: Some("1000/4".into()),
            data_size: Some(4),
            enabled: true,
            pass_count: 2,
            condition: None,
            adapter: json!({"id": 8000001}),
        };
        let operations = Operations {
            breakpoints: vec![
                breakpoint(1, Some("0x1000"), true, Some("x == 3")),
                breakpoint(2, Some("0x2000"), false, Some("y == 4")),
                breakpoint(3, None, true, None),
                watchpoint.clone(),
            ],
            ..Operations::default()
        };
        assert_eq!(
            operations.instruction_requests(),
            vec![json!({
                "instructionReference": "0x1000", "condition": "x == 3", "hitCondition": "4",
            })]
        );
        assert_eq!(
            watchpoint.request(),
            json!({"dataId": "1000/4", "accessType": "readWrite", "hitCondition": "2"})
        );
        assert!(!operations.breakpoints[1].enabled);
        assert!(operations
            .check_instruction_identity(&[json!({"id": 1})])
            .is_ok());
        assert!(operations
            .check_instruction_identity(&[json!({"id": 8})])
            .is_err());
    }

    #[test]
    fn branch_architecture_requires_explicit_x86_triple() {
        assert_eq!(
            parse_target_arch("* target #0: app.exe ( arch=x86_64-pc-windows-msvc, pid=1 )\n")
                .unwrap(),
            disassembler::Arch::X64
        );
        assert_eq!(
            parse_target_arch("target #0: other ( arch=aarch64 )\n* target #1: x86app ( arch=i686-pc-linux-gnu, state=stopped )\n").unwrap(),
            disassembler::Arch::X86
        );
        assert!(
            parse_target_arch("* target #0: armapp ( arch=aarch64-unknown-linux-gnu )\n").is_err()
        );
        assert!(parse_target_arch("target #0: app ( arch=x86_64-unknown-linux-gnu )\n").is_err());
        assert!(parse_target_arch("* target #0: app ( platform=host )\n").is_err());
    }
}
