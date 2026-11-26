use super::*;
use models::native::{
    BreakpointCondition, BreakpointKind, ExceptionContinuation, ExceptionExecution,
    NativeOperation, StepMode,
};
use models::Address;
use serde_json::{json, Value};

const MAX_NATIVE_MEMORY: u32 = 16 * 1024 * 1024;
const MAX_NATIVE_TIMEOUT: u32 = 60_000;

fn invalid(message: impl Into<String>) -> DebugError {
    DebugError::InvalidParameter {
        message: message.into(),
    }
}

pub(super) fn validate_timeout(timeout: u32) -> Result<()> {
    if timeout == 0 || timeout > MAX_NATIVE_TIMEOUT {
        return Err(invalid("timeout_ms must be between 1 and 60000"));
    }
    Ok(())
}

fn validate_range(address: u64, size: u32) -> Result<()> {
    if size == 0 || size > MAX_NATIVE_MEMORY {
        return Err(invalid("size must be between 1 and 16777216"));
    }
    address
        .checked_add(size as u64 - 1)
        .ok_or_else(|| invalid("address range overflows u64"))?;
    Ok(())
}

fn validate_text(value: &str, name: &str, empty: bool) -> Result<()> {
    if (!empty && value.trim().is_empty())
        || value.contains('\0')
        || value.encode_utf16().count() > 32767
    {
        return Err(invalid(format!(
            "{} must be valid non-NUL text of at most 32767 UTF-16 units",
            name
        )));
    }
    Ok(())
}

fn validate_breakpoint(
    address: Option<Address>,
    expression: Option<&str>,
    kind: BreakpointKind,
    data_size: Option<u32>,
    pass_count: u32,
) -> Result<()> {
    if address.is_some() == expression.is_some() {
        return Err(invalid("specify exactly one of address and expression"));
    }
    if let Some(expression) = expression {
        validate_text(expression, "expression", false)?;
        if expression.contains([';', '\r', '\n']) {
            return Err(invalid(
                "breakpoint expression cannot contain command separators",
            ));
        }
    }
    if pass_count == 0 {
        return Err(invalid("pass_count must be greater than zero"));
    }
    match kind {
        BreakpointKind::Code if data_size.is_some() => {
            return Err(invalid("data_size applies to hardware breakpoints only"))
        }
        BreakpointKind::Execute if data_size.unwrap_or(1) != 1 => {
            return Err(invalid("execute breakpoints require data_size 1"))
        }
        BreakpointKind::Write | BreakpointKind::ReadWrite
            if !matches!(data_size.unwrap_or(1), 1 | 2 | 4 | 8) =>
        {
            return Err(invalid("data_size must be 1, 2, 4, or 8"))
        }
        _ => {}
    }
    if !matches!(kind, BreakpointKind::Code) {
        if let Some(address) = address {
            if address.0 % data_size.unwrap_or(1) as u64 != 0 {
                return Err(invalid(
                    "hardware breakpoint address must be aligned to data_size",
                ));
            }
        }
    }
    Ok(())
}

fn validate_condition(condition: &BreakpointCondition) -> Result<()> {
    if condition.register.is_empty()
        || condition.register.len() > 32
        || !condition
            .register
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(invalid(
            "condition register must contain 1 to 32 ASCII letters or digits",
        ));
    }
    Ok(())
}

fn require_native_stopped(engine: &DebugEngine) -> Result<()> {
    match engine.control.get_execution_status()? {
        DEBUG_STATUS_BREAK if !engine.executing.get() => {
            unsafe {
                engine.registers.0.GetInstructionOffset()?;
            }
            Ok(())
        }
        7 => Err(DebugError::NotAttached),
        _ => Err(invalid("operation requires a stopped target")),
    }
}

fn require_bounded_execution(engine: &DebugEngine, timeout_ms: u32) -> Result<()> {
    validate_timeout(timeout_ms)?;
    if engine.target_type == "dump" {
        return Err(DebugError::NotSupported {
            message: "dump targets cannot execute".into(),
        });
    }
    require_native_stopped(engine)?;
    if engine.cancelled.swap(false, Ordering::SeqCst) {
        return Err(DebugError::Target {
            message: "execution cancelled".into(),
        });
    }
    Ok(())
}

pub(super) fn status(engine: &DebugEngine) -> Result<Value> {
    let reported_status = engine.control.get_execution_status()?;
    let execution_status = if reported_status == 7 {
        engine.executing.set(false);
        7
    } else if engine.executing.get() {
        DEBUG_STATUS_GO
    } else {
        reported_status
    };
    let state = match execution_status {
        DEBUG_STATUS_BREAK => "stopped",
        7 => "no_target",
        value if is_running_status(value) => "running",
        _ => "other",
    };
    let processor_type = unsafe { engine.control.0.GetEffectiveProcessorType().ok() };
    let architecture = processor_type.map(|value| match value {
        IMAGE_FILE_MACHINE_I386 => "x86",
        IMAGE_FILE_MACHINE_AMD64 => "x64",
        IMAGE_FILE_MACHINE_ARM64 => "arm64",
        _ => "unknown",
    });
    Ok(
        json!({"runtime_path":dbgeng::com::runtime_path().ok(),"architecture":architecture,"processor_type":processor_type,"state":state,"execution_status":execution_status,"target_type":engine.target_type,"pid":engine.system.get_current_process_system_id().ok(),"tid":engine.system.get_current_thread_system_id().ok(),"instruction_pointer": if execution_status == DEBUG_STATUS_BREAK { unsafe { engine.registers.0.GetInstructionOffset().ok().map(Address) } } else { None }}),
    )
}

pub(super) fn wait_stopped(engine: &DebugEngine, timeout_ms: u32) -> Result<Value> {
    if let Some(state) = &engine.kernel_execution {
        let result =
            wait_for_target_event(engine, timeout_ms).and_then(|()| require_native_stopped(engine));
        state.append_events(engine.poll_events());
        let status = status(engine);
        let result = state.finish(
            status.clone().unwrap_or(serde_json::Value::Null),
            result,
            &engine.cancelled,
        );
        result?;
        return status;
    }
    if let Err(error) = wait_for_target_event(engine, timeout_ms) {
        if is_target_running(engine) {
            if let Err(stop_error) = interrupt_target(engine, 1_000) {
                return Err(DebugError::Target {
                    message: format!(
                        "execution timed out; interrupt recovery failed: {}",
                        stop_error
                    ),
                });
            }
        }
        return Err(error);
    }
    require_native_stopped(engine)?;
    status(engine)
}

fn run_until(engine: &DebugEngine, address: u64, timeout_ms: u32) -> Result<Value> {
    require_bounded_execution(engine, timeout_ms)?;
    let id = engine.control.create_native_breakpoint(
        Some(address),
        None,
        BreakpointKind::Code,
        None,
        1,
        false,
    )?;
    let result = (|| {
        set_execution_status(engine, DEBUG_STATUS_GO)?;
        let result = wait_stopped(engine, timeout_ms)?;
        let stopped_at = unsafe { engine.registers.0.GetInstructionOffset()? };
        if stopped_at != address {
            return Err(DebugError::Target {
                message: format!(
                    "target stopped at 0x{:x} before reaching 0x{:x}",
                    stopped_at, address
                ),
            });
        }
        Ok(result)
    })();
    let cleanup = engine.control.remove_breakpoint(id);
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (result, Err(error)) => Err(DebugError::Target {
            message: format!(
                "temporary breakpoint {} cleanup failed: {}; execution result: {:?}",
                id, error, result
            ),
        }),
    }
}

pub(super) fn execute(engine: &DebugEngine, operation: NativeOperation) -> Result<Value> {
    match operation {
        NativeOperation::Status {} => return status(engine),
        NativeOperation::Launch {
            command_line,
            directory,
        } => {
            validate_text(&command_line, "command_line", false)?;
            if let Some(directory) = &directory {
                validate_text(directory, "directory", false)?;
            }
            if engine.target_type != "process" {
                return Err(invalid("launch requires a process session"));
            }
            if engine.control.get_execution_status()? != 7 {
                return Err(invalid("launch requires an empty session"));
            }
            engine
                .control
                .add_engine_options(DEBUG_ENGOPT_INITIAL_BREAK)?;
            engine.client.launch(&command_line, directory.as_deref())?;
            let result = wait_stopped(engine, ATTACH_WAIT_TIMEOUT_MS).and_then(|_| {
                select_process_architecture(engine)?;
                status(engine)
            });
            if result.is_err() {
                if let Err(cleanup) = engine.client.end_session(1) {
                    return Err(DebugError::Target {
                        message: format!(
                            "launch failed: {}; target cleanup failed: {}",
                            result.unwrap_err(),
                            cleanup
                        ),
                    });
                }
            }
            return result;
        }
        operation => {
            if matches!(&operation, NativeOperation::Terminate {}) {
                ensure_stopped_for_session_end(engine, &engine.control)?;
            }
            require_native_stopped(engine)?;
            match operation {
                NativeOperation::LastEvent {} => {
                    let (event_type, process, thread, extra, description) =
                        engine.control.last_event()?;
                    let mut details = Value::Null;
                    use windows::Win32::System::Diagnostics::Debug::Extensions::{
                        DEBUG_EVENT_BREAKPOINT, DEBUG_EVENT_EXCEPTION,
                        DEBUG_LAST_EVENT_INFO_BREAKPOINT, DEBUG_LAST_EVENT_INFO_EXCEPTION,
                    };
                    if event_type == DEBUG_EVENT_EXCEPTION
                        && extra.len() >= std::mem::size_of::<DEBUG_LAST_EVENT_INFO_EXCEPTION>()
                    {
                        let info = unsafe {
                            std::ptr::read_unaligned(
                                extra.as_ptr() as *const DEBUG_LAST_EVENT_INFO_EXCEPTION
                            )
                        };
                        details = json!({"code":info.ExceptionRecord.ExceptionCode.0 as u32,"address":Address(info.ExceptionRecord.ExceptionAddress),"first_chance":info.FirstChance != 0,"flags":info.ExceptionRecord.ExceptionFlags});
                    } else if event_type == DEBUG_EVENT_BREAKPOINT
                        && extra.len() >= std::mem::size_of::<DEBUG_LAST_EVENT_INFO_BREAKPOINT>()
                    {
                        let info = unsafe {
                            std::ptr::read_unaligned(
                                extra.as_ptr() as *const DEBUG_LAST_EVENT_INFO_BREAKPOINT
                            )
                        };
                        details = json!({"breakpoint_id":info.Id});
                    }
                    Ok(
                        json!({"event_type":event_type,"engine_process_id":process,"engine_thread_id":thread,"description":description,"details":details}),
                    )
                }
                NativeOperation::ExceptionFilters {} => {
                    let filters: Vec<Value> = engine.control.exception_filters()?.iter().map(|filter| json!({"code":filter.ExceptionCode,"execution":filter.ExecutionOption,"continuation":filter.ContinueOption})).collect();
                    Ok(json!({"filters":filters}))
                }
                NativeOperation::ExceptionFilterSet {
                    code,
                    execution,
                    continuation,
                } => {
                    let execution_value = match execution {
                        ExceptionExecution::Break => 0,
                        ExceptionExecution::SecondChance => 1,
                        ExceptionExecution::Output => 2,
                        ExceptionExecution::Ignore => 3,
                    };
                    let continuation_value = match continuation {
                        ExceptionContinuation::Handled => 0,
                        ExceptionContinuation::NotHandled => 1,
                    };
                    engine.control.set_exception_filter(
                        code,
                        execution_value,
                        continuation_value,
                    )?;
                    Ok(
                        json!({"code":code,"execution":execution,"continuation":continuation,"status":"updated"}),
                    )
                }
                NativeOperation::Terminate {} => {
                    if engine.target_type != "process" {
                        return Err(DebugError::NotSupported {
                            message: "terminate requires a live process session".into(),
                        });
                    }
                    engine.client.terminate_current_process()?;
                    set_execution_status(engine, DEBUG_STATUS_GO)?;
                    let result = wait_for_target_event(engine, 5_000);
                    if engine.control.get_execution_status()? != 7 {
                        result?;
                        return Err(DebugError::Target {
                            message: "terminated process remains in the debugger session".into(),
                        });
                    }
                    engine.executing.set(false);
                    Ok(json!({"status":"terminated"}))
                }
                NativeOperation::Step { mode, timeout_ms } => {
                    require_bounded_execution(engine, timeout_ms)?;
                    if matches!(mode, StepMode::Out) {
                        return run_until(engine, engine.control.return_offset()?, timeout_ms);
                    }
                    let execution = match mode {
                        StepMode::Into => DEBUG_STATUS_STEP_INTO,
                        StepMode::Over => DEBUG_STATUS_STEP_OVER,
                        StepMode::Branch => DEBUG_STATUS_STEP_BRANCH,
                        StepMode::Out => unreachable!(),
                    };
                    set_execution_status(engine, execution)?;
                    wait_stopped(engine, timeout_ms)
                }
                NativeOperation::RunUntil {
                    address,
                    timeout_ms,
                } => run_until(engine, address.0, timeout_ms),
                NativeOperation::RegisterWrite { name, value } => {
                    validate_text(&name, "name", false)?;
                    engine.registers.write_integer(&name, value.0)?;
                    Ok(json!({"name":name,"value":value,"status":"written"}))
                }
                NativeOperation::ThreadSelect { tid } => {
                    engine.system.select_thread_system_id(tid)?;
                    status(engine)
                }
                NativeOperation::ProcessSelect { pid } => {
                    engine.system.select_process_system_id(pid)?;
                    select_process_architecture(engine)?;
                    status(engine)
                }
                NativeOperation::MemoryQuery { address } => {
                    let region = engine.data_spaces.query_virtual(address.0)?;
                    Ok(
                        json!({"base_address":Address(region.BaseAddress),"allocation_base":Address(region.AllocationBase),"allocation_protect":region.AllocationProtect.0,"region_size":region.RegionSize,"state":region.State.0,"protect":region.Protect.0,"type":region.Type.0}),
                    )
                }
                NativeOperation::MemorySearch {
                    address,
                    size,
                    pattern,
                    max_results,
                } => {
                    validate_range(address.0, size)?;
                    if pattern.is_empty() || pattern.len() > 4096 || pattern.len() > size as usize {
                        return Err(invalid(
                            "pattern length must be between 1 and min(size,4096)",
                        ));
                    }
                    if max_results == 0 || max_results > 4096 {
                        return Err(invalid("max_results must be between 1 and 4096"));
                    }
                    let mut buffer = vec![0; size as usize];
                    let read = engine.data_spaces.read_virtual(address.0, &mut buffer)? as usize;
                    buffer.truncate(read);
                    let mut matches = Vec::new();
                    let mut truncated = false;
                    for (offset, bytes) in buffer.windows(pattern.len()).enumerate() {
                        if bytes == pattern {
                            if matches.len() == max_results as usize {
                                truncated = true;
                                break;
                            }
                            matches.push(Address(address.0 + offset as u64));
                        }
                    }
                    Ok(
                        json!({"matches":matches,"bytes_searched":read,"complete":read == size as usize,"truncated":truncated}),
                    )
                }
                NativeOperation::MemoryExport {
                    address,
                    size,
                    path,
                } => {
                    validate_range(address.0, size)?;
                    validate_text(&path, "path", false)?;
                    let mut buffer = vec![0; size as usize];
                    let read = engine.data_spaces.read_virtual(address.0, &mut buffer)?;
                    if read != size {
                        return Err(DebugError::Target {
                            message: format!(
                                "memory export requires {} bytes; only {} were readable",
                                size, read
                            ),
                        });
                    }
                    use std::io::Write;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)?;
                    file.write_all(&buffer)?;
                    Ok(json!({"path":path,"address":address,"bytes_written":read}))
                }
                NativeOperation::DumpWrite { path, full } => {
                    validate_text(&path, "path", false)?;
                    if engine.target_type != "process" {
                        return Err(DebugError::NotSupported {
                            message: "dump_write currently supports live user-mode processes"
                                .into(),
                        });
                    }
                    if std::path::Path::new(&path).exists() {
                        return Err(invalid("dump output path already exists"));
                    }
                    engine.client.write_dump(&path, full)?;
                    Ok(json!({"path":path,"full":full,"status":"written"}))
                }
                NativeOperation::SymbolsReload { module } => {
                    validate_text(&module, "module", true)?;
                    engine.symbols.reload_wide(&module)?;
                    Ok(json!({"status":"reloaded","module":module}))
                }
                NativeOperation::SymbolsPath { path } => {
                    if let Some(path) = &path {
                        validate_text(path, "path", true)?;
                    }
                    Ok(json!({"path":engine.symbols.symbol_path_wide(path.as_deref())?}))
                }
                NativeOperation::SymbolAt { address } => {
                    let (name, displacement) = engine.symbols.symbol_at_wide(address.0)?;
                    Ok(json!({"address":address,"name":name,"displacement":Address(displacement)}))
                }
                NativeOperation::BreakpointCreate {
                    address,
                    expression,
                    kind,
                    data_size,
                    pass_count,
                    one_shot,
                    condition,
                } => {
                    validate_breakpoint(
                        address,
                        expression.as_deref(),
                        kind,
                        data_size,
                        pass_count,
                    )?;
                    if let Some(condition) = &condition {
                        validate_condition(condition)?;
                        engine.registers.read_integer(&condition.register)?;
                    }
                    let id = engine.control.create_native_breakpoint(
                        address.map(|a| a.0),
                        expression.as_deref(),
                        kind,
                        data_size,
                        pass_count,
                        one_shot && condition.is_none(),
                    )?;
                    if let Some(condition) = &condition {
                        engine
                            .conditions
                            .borrow_mut()
                            .insert(id, (condition.clone(), one_shot));
                    }
                    Ok(
                        json!({"id":id,"address":address,"expression":expression,"kind":kind,"data_size":data_size,"pass_count":pass_count,"one_shot":one_shot,"condition":condition,"enabled":true}),
                    )
                }
                NativeOperation::BreakpointUpdate {
                    id,
                    enabled,
                    pass_count,
                } => {
                    if enabled.is_none() && pass_count.is_none() {
                        return Err(invalid("specify enabled or pass_count"));
                    }
                    if pass_count == Some(0) {
                        return Err(invalid("pass_count must be greater than zero"));
                    }
                    engine
                        .control
                        .update_native_breakpoint(id, enabled, pass_count)?;
                    Ok(json!({"id":id,"status":"updated"}))
                }
                NativeOperation::Status {} | NativeOperation::Launch { .. } => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_reject_zero_excess_and_overflow() {
        assert!(validate_range(0, 0).is_err());
        assert!(validate_range(0, MAX_NATIVE_MEMORY + 1).is_err());
        assert!(validate_range(u64::MAX, 2).is_err());
        assert!(validate_range(u64::MAX, 1).is_ok());
        assert!(validate_range(0xfffff80000000000, MAX_NATIVE_MEMORY).is_ok());
    }
    #[test]
    fn timeouts_are_finite_and_positive() {
        assert!(validate_timeout(0).is_err());
        assert!(validate_timeout(u32::MAX).is_err());
        assert!(validate_timeout(MAX_NATIVE_TIMEOUT + 1).is_err());
        assert!(validate_timeout(5000).is_ok());
    }
    #[test]
    fn watchpoints_validate_size_alignment_and_location() {
        assert!(
            validate_breakpoint(Some(Address(3)), None, BreakpointKind::Write, Some(4), 1).is_err()
        );
        assert!(
            validate_breakpoint(Some(Address(8)), None, BreakpointKind::Execute, Some(8), 1)
                .is_err()
        );
        assert!(validate_breakpoint(
            Some(Address(8)),
            Some("target!main"),
            BreakpointKind::Code,
            None,
            1
        )
        .is_err());
        assert!(validate_breakpoint(None, None, BreakpointKind::Code, None, 1).is_err());
        assert!(validate_breakpoint(None, Some("x;g"), BreakpointKind::Code, None, 1).is_err());
        assert!(validate_breakpoint(
            Some(Address(8)),
            None,
            BreakpointKind::ReadWrite,
            Some(8),
            1
        )
        .is_ok());
    }
    #[test]
    fn text_rejects_nul_and_unicode_overflow() {
        assert!(validate_text("a\0b", "path", false).is_err());
        assert!(validate_text("", "name", false).is_err());
        assert!(validate_text(&"😀".repeat(16384), "path", false).is_err());
        assert!(validate_text("C:\\测试\\dump.dmp", "path", false).is_ok());
    }
}
