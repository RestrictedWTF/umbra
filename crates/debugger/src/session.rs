#[path = "native.rs"]
mod native;

#[path = "kernel_execution/mod.rs"]
mod kernel_execution;

use common::{DebugError, Result};
use dbgeng::{
    DebugClient, DebugControl, DebugDataSpaces, DebugRegisters, DebugSymbols, DebugSystemObjects,
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

const MAX_MEMORY_SIZE: u32 = 256 * 1024;

const ATTACH_WAIT_TIMEOUT_MS: u32 = 10_000;

const DEBUG_STATUS_GO: u32 = 1;
const DEBUG_STATUS_GO_HANDLED: u32 = 2;
const DEBUG_STATUS_GO_NOT_HANDLED: u32 = 3;
const DEBUG_STATUS_STEP_OVER: u32 = 4;
const DEBUG_STATUS_STEP_INTO: u32 = 5;
const DEBUG_STATUS_BREAK: u32 = 6;
const DEBUG_STATUS_STEP_BRANCH: u32 = 8;

const DEBUG_INTERRUPT_ACTIVE: u32 = 0x00000000;

const DEBUG_END_PASSIVE: u32 = 0;
const DEBUG_END_ACTIVE_DETACH: u32 = 2;

const DEBUG_ENGOPT_INITIAL_BREAK: u32 = 0x00000020;
const DEBUG_ENGOPT_INITIAL_MODULE_BREAK: u32 = 0x00000040;

const DEBUG_VALUE_INT8: u32 = 1;
const DEBUG_VALUE_INT16: u32 = 2;
const DEBUG_VALUE_INT32: u32 = 3;
const DEBUG_VALUE_INT64: u32 = 4;
const DEBUG_VALUE_FLOAT32: u32 = 5;
const DEBUG_VALUE_FLOAT64: u32 = 6;
const DEBUG_VALUE_FLOAT80: u32 = 7;
const DEBUG_VALUE_FLOAT82: u32 = 8;
const DEBUG_VALUE_FLOAT128: u32 = 9;
const DEBUG_VALUE_VECTOR64: u32 = 10;
const DEBUG_VALUE_VECTOR128: u32 = 11;

const IMAGE_FILE_MACHINE_I386: u32 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u32 = 0xaa64;

const MAX_INSTRUCTION_LEN_X86: u64 = 15;
const MAX_INSTRUCTION_LEN_ARM: u64 = 4;

struct DebugEngine {
    client: DebugClient,
    control: DebugControl,
    system: DebugSystemObjects,
    symbols: DebugSymbols,
    registers: DebugRegisters,
    data_spaces: DebugDataSpaces,
    events: Option<Arc<Mutex<extensions::EventReceiver>>>,
    target_type: String,
    executing: Cell<bool>,
    requested_execution: Cell<u32>,
    cancelled: Arc<AtomicBool>,
    conditions: RefCell<HashMap<u32, (models::native::BreakpointCondition, bool)>>,
    pending_events: RefCell<Vec<extensions::DebugEvent>>,
    events_dropped: Cell<u64>,
    kernel_execution: Option<Arc<kernel_execution::KernelExecution>>,
    kernel_deadline: Cell<Option<std::time::Instant>>,
    kernel_request: RefCell<Option<Arc<AtomicBool>>>,
    interrupt: dbgeng::control::DebugInterrupt,
}

impl DebugEngine {
    fn capture_events(&self) -> usize {
        let mut events = self.pending_events.borrow_mut();
        let previous = events.len();
        if let Some(ref rx) = self.events {
            if let Ok(guard) = rx.lock() {
                while let Ok(event) = guard.try_recv() {
                    if events.len() < 4096 {
                        events.push(event);
                    } else {
                        let count = match event {
                            extensions::DebugEvent::EventsDropped { count } => count,
                            _ => 1,
                        };
                        self.events_dropped
                            .set(self.events_dropped.get().saturating_add(count));
                    }
                }
            }
        }
        previous
    }

    fn poll_events(&self) -> Vec<extensions::DebugEvent> {
        self.capture_events();
        let mut events = std::mem::take(&mut *self.pending_events.borrow_mut());
        let dropped = self.events_dropped.replace(0);
        if dropped != 0 {
            events.push(extensions::DebugEvent::EventsDropped { count: dropped });
        }
        events
    }
}

enum EngineCommand {
    Native {
        operation: models::native::NativeOperation,
        deadline: Option<std::time::Instant>,
        request: Option<Arc<AtomicBool>>,
        respond: tokio::sync::oneshot::Sender<Result<serde_json::Value>>,
    },
    AttachProcess {
        pid: u32,
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    AttachKernel {
        connect_string: String,
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    OpenDumpFile {
        path: String,
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    Break {
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    Resume {
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    Step {
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    WaitForEvent {
        timeout_ms: u32,
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    ReadMemory {
        address: u64,
        size: u32,
        respond: tokio::sync::oneshot::Sender<Result<Vec<u8>>>,
    },
    WriteMemory {
        address: u64,
        data: Vec<u8>,
        respond: tokio::sync::oneshot::Sender<Result<usize>>,
    },
    StackTrace {
        max_frames: u32,
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::StackFrame>>>,
    },
    ListModules {
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::ModuleInfo>>>,
    },
    GetRegisters {
        respond: tokio::sync::oneshot::Sender<Result<models::RegisterState>>,
    },
    ListProcesses {
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::ProcessInfo>>>,
    },
    ListThreads {
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::ThreadInfo>>>,
    },
    SetBreakpoint {
        address: u64,
        respond: tokio::sync::oneshot::Sender<Result<models::BreakpointSetResult>>,
    },
    RemoveBreakpoint {
        id: u32,
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    ListBreakpoints {
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::BreakpointInfo>>>,
    },
    LookupSymbol {
        symbol: String,
        respond: tokio::sync::oneshot::Sender<Result<models::SymbolInfo>>,
    },
    ResolveType {
        type_name: String,
        respond: tokio::sync::oneshot::Sender<Result<models::TypeInfo>>,
    },
    Disassemble {
        address: u64,
        count: Option<u32>,
        respond: tokio::sync::oneshot::Sender<Result<(Vec<models::Instruction>, bool)>>,
    },
    ListDrivers {
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::DriverInfo>>>,
    },
    ListHandles {
        pid: u32,
        respond: tokio::sync::oneshot::Sender<Result<Vec<models::HandleInfo>>>,
    },
    LoadExtension {
        path: String,
        respond: tokio::sync::oneshot::Sender<Result<models::ExtensionResult>>,
    },
    InvokeExtension {
        command: String,
        respond: tokio::sync::oneshot::Sender<Result<models::ExtensionResult>>,
    },
    Shutdown {
        respond: tokio::sync::oneshot::Sender<Result<()>>,
    },
    PollEvents {
        respond: tokio::sync::oneshot::Sender<Result<Vec<extensions::DebugEvent>>>,
    },
}

fn is_target_running(engine: &DebugEngine) -> bool {
    match engine.control.get_execution_status() {
        Ok(7) => {
            engine.executing.set(false);
            false
        }
        Ok(status) => engine.executing.get() || is_running_status(status),
        Err(_) => engine.executing.get(),
    }
}

fn set_execution_status(engine: &DebugEngine, execution: u32) -> Result<()> {
    if let Some(state) = &engine.kernel_execution {
        state.start(
            execution,
            engine.kernel_deadline.get(),
            engine.kernel_request.borrow().as_ref(),
        )?;
    }
    if let Err(error) = engine.control.set_execution_status(execution) {
        if let Some(state) = &engine.kernel_execution {
            let _ = state.finish(
                native::status(engine).unwrap_or(serde_json::Value::Null),
                Err(error.clone()),
                &engine.cancelled,
            );
        }
        return Err(error);
    }
    engine.executing.set(is_running_status(execution));
    engine.requested_execution.set(execution);
    Ok(())
}

fn is_running_status(status: u32) -> bool {
    matches!(
        status,
        DEBUG_STATUS_GO
            | DEBUG_STATUS_GO_HANDLED
            | DEBUG_STATUS_GO_NOT_HANDLED
            | DEBUG_STATUS_STEP_OVER
            | DEBUG_STATUS_STEP_INTO
            | DEBUG_STATUS_STEP_BRANCH
    )
}

fn require_target_stopped(engine: &DebugEngine) -> Result<()> {
    if engine.executing.get() {
        return Err(DebugError::InvalidParameter {
            message: "command requires a stopped target".into(),
        });
    }
    match engine.control.get_execution_status()? {
        DEBUG_STATUS_BREAK => {
            unsafe {
                engine.registers.0.GetInstructionOffset()?;
            }
            Ok(())
        }
        7 => Err(DebugError::NotAttached),
        _ => Err(DebugError::InvalidParameter {
            message: "command requires a stopped target".into(),
        }),
    }
}

fn wait_for_target_event(engine: &DebugEngine, timeout_ms: u32) -> Result<()> {
    if timeout_ms == 0 || timeout_ms > 60_000 {
        return Err(DebugError::InvalidParameter {
            message: "timeout_ms must be between 1 and 60000".into(),
        });
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    loop {
        if engine.kernel_execution.is_none()
            && engine.executing.get()
            && matches!(
                engine.control.get_execution_status(),
                Ok(DEBUG_STATUS_BREAK)
            )
        {
            engine
                .control
                .set_execution_status(engine.requested_execution.get())?;
        }
        let remaining = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u32;
        let result = if engine.kernel_execution.is_some() {
            engine.control.wait_for_event(0, u32::MAX)
        } else {
            engine.control.wait_for_bounded_event(remaining)
        };
        if let Err(error) = result {
            if matches!(engine.control.get_execution_status(), Ok(7)) {
                engine.executing.set(false);
            }
            let actual_stop = matches!(
                engine.control.get_execution_status(),
                Ok(DEBUG_STATUS_BREAK)
            ) && unsafe { engine.registers.0.GetInstructionOffset().is_ok() };
            if !matches!(error, DebugError::Timeout) || !actual_stop {
                return Err(error);
            }
        }
        engine.executing.set(false);
        if engine.kernel_execution.is_some() {
            require_target_stopped(engine)?;
        }
        let previous_events = engine.capture_events();
        if engine.kernel_execution.is_none() && engine.cancelled.load(Ordering::SeqCst) {
            return Err(DebugError::Target {
                message: "execution cancelled".into(),
            });
        }
        let event = engine.control.last_event()?;
        if event.0 == windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_EVENT_BREAKPOINT
            && event.3.len() >= 4
        {
            let id = u32::from_ne_bytes(event.3[..4].try_into().unwrap());
            let condition = engine.conditions.borrow().get(&id).cloned();
            if let Some((condition, one_shot)) = condition {
                if engine.registers.read_integer(&condition.register)? != condition.equals.0 {
                    let mut events = engine.pending_events.borrow_mut();
                    if let Some(offset) = events[previous_events..].iter().rposition(|event| {
                        matches!(event, extensions::DebugEvent::Breakpoint { .. })
                    }) {
                        events.remove(previous_events + offset);
                    }
                    drop(events);
                    set_execution_status(engine, DEBUG_STATUS_GO)?;
                    if engine.kernel_execution.is_none() && std::time::Instant::now() >= deadline {
                        return Err(DebugError::Timeout);
                    }
                    continue;
                }
                if one_shot {
                    engine.control.remove_breakpoint(id)?;
                    engine.conditions.borrow_mut().remove(&id);
                }
            }
        }
        return Ok(());
    }
}

fn interrupt_target(engine: &DebugEngine, timeout_ms: u32) -> Result<()> {
    if let Some(state) = engine
        .kernel_execution
        .as_ref()
        .filter(|state| state.require_stopped().is_err())
    {
        let interrupt = engine.interrupt.clone();
        state.request_stop(move || interrupt.request_active())?;
        let result = wait_for_target_event(engine, timeout_ms);
        state.append_events(engine.poll_events());
        let result = state.finish(
            native::status(engine).unwrap_or(serde_json::Value::Null),
            result,
            &engine.cancelled,
        );
        result?;
        engine.cancelled.store(false, Ordering::SeqCst);
        return require_target_stopped(engine);
    }
    if engine.executing.get()
        && matches!(
            engine.control.get_execution_status(),
            Ok(DEBUG_STATUS_BREAK)
        )
    {
        engine
            .control
            .set_execution_status(engine.requested_execution.get())?;
    }
    engine.control.break_and_wait(timeout_ms)?;
    engine.executing.set(false);
    engine.cancelled.store(false, Ordering::SeqCst);
    require_target_stopped(engine)
}

fn ensure_stopped_for_session_end(
    engine: &DebugEngine,
    _interrupt_control: &DebugControl,
) -> Result<()> {
    if is_target_running(engine) {
        interrupt_target(engine, 5_000)?;
    }
    Ok(())
}

fn select_process_architecture(engine: &DebugEngine) -> Result<()> {
    if engine.target_type != "process" {
        return Ok(());
    }
    if engine.control.get_actual_processor_type()? == IMAGE_FILE_MACHINE_AMD64 {
        use windows::Win32::Foundation::{CloseHandle, BOOL};
        use windows::Win32::System::Threading::{
            IsWow64Process, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let process = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                engine.system.get_current_process_system_id()?,
            )?;
            let mut wow64 = BOOL(0);
            let result = IsWow64Process(process, &mut wow64);
            let _ = CloseHandle(process);
            result?;
            engine
                .control
                .0
                .SetEffectiveProcessorType(if wow64.as_bool() {
                    IMAGE_FILE_MACHINE_I386
                } else {
                    IMAGE_FILE_MACHINE_AMD64
                })?;
        }
    }
    Ok(())
}

fn do_stack_trace(engine: &DebugEngine, max_frames: u32) -> Result<Vec<models::StackFrame>> {
    const MAX_FRAMES: u32 = 4096;
    let max_frames = max_frames.min(MAX_FRAMES);

    let mut frames_buf = vec![
        windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_STACK_FRAME::default();
        max_frames as usize
    ];
    let filled = engine.control.get_stack_trace(0, 0, 0, &mut frames_buf)?;

    let mut result = Vec::with_capacity(filled as usize);
    for i in 0..filled {
        let raw = &frames_buf[i as usize];
        let mut name_buf = [0u8; 256];
        let mut displ = 0u64;
        let func_name = engine
            .symbols
            .get_near_name_by_offset(raw.InstructionOffset, &mut name_buf, &mut displ)
            .ok()
            .and_then(|needed| {
                let read_len = (needed as usize).min(name_buf.len());
                let len = name_buf[..read_len]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(read_len);
                let name = String::from_utf8_lossy(&name_buf[..len]).to_string();
                if name.is_empty() {
                    None
                } else {
                    Some(name)
                }
            });

        result.push(models::StackFrame {
            frame_number: raw.FrameNumber,
            instruction_pointer: raw.InstructionOffset,
            return_address: raw.ReturnOffset,
            frame_offset: raw.FrameOffset,
            stack_offset: raw.StackOffset,
            module: None,
            function: func_name,
            offset: displ,
            source_file: None,
            source_line: None,
        });
    }
    Ok(result)
}

fn do_get_registers(engine: &DebugEngine) -> Result<models::RegisterState> {
    let count = engine.registers.get_number_registers()?;
    let mut regs = Vec::new();

    for i in 0..count {
        let (name, desc) = engine.registers.get_description(i)?;
        let mut value =
            windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_VALUE::default();
        engine
            .registers
            .get_value(i, &mut value)
            .map_err(|error| DebugError::Target {
                message: format!("register {} (index {}): {}", name, i, error),
            })?;

        let raw = unsafe { value.Anonymous.RawBytes };
        let (size, is_integer) = match desc.Type {
            DEBUG_VALUE_INT8 => (1, true),
            DEBUG_VALUE_INT16 => (2, true),
            DEBUG_VALUE_INT32 => (4, true),
            DEBUG_VALUE_INT64 => (8, true),
            DEBUG_VALUE_FLOAT32 => (4, false),
            DEBUG_VALUE_FLOAT64 => (8, false),
            DEBUG_VALUE_FLOAT80 => (10, false),
            DEBUG_VALUE_FLOAT82 => (11, false),
            DEBUG_VALUE_FLOAT128 => (16, false),
            DEBUG_VALUE_VECTOR64 => (8, false),
            DEBUG_VALUE_VECTOR128 => (16, false),
            _ => (8, true),
        };
        let hex_value = if is_integer {
            format!(
                "0x{}",
                raw[..size]
                    .iter()
                    .rev()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>()
            )
        } else {
            format!(
                "0x{}",
                raw[..size]
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>()
            )
        };
        regs.push(models::RegisterValue {
            name,
            value: hex_value,
            size: size as u32,
        });
    }

    let arch = match unsafe { engine.control.0.GetEffectiveProcessorType() } {
        Ok(IMAGE_FILE_MACHINE_AMD64) => "x64",
        Ok(IMAGE_FILE_MACHINE_I386) => "x86",
        Ok(IMAGE_FILE_MACHINE_ARM64) => "arm64",
        _ => "unknown",
    };

    Ok(models::RegisterState {
        architecture: arch.to_string(),
        registers: regs,
    })
}

fn do_resolve_type(engine: &DebugEngine, type_name: &str) -> Result<models::TypeInfo> {
    let (type_id, module) = engine.symbols.get_symbol_type(type_name)?;
    let size = engine.symbols.get_type_size(module, type_id).unwrap_or(0);

    let mut fields = Vec::new();
    let mut index = 0u32;
    loop {
        let field_name = match engine.symbols.get_field_name(module, type_id, index) {
            Ok(name) if !name.is_empty() => name,
            _ => break,
        };
        let (field_type_id, offset) = engine
            .symbols
            .get_field_type_and_offset(module, type_id, &field_name)
            .unwrap_or((0, 0));
        let field_size = engine
            .symbols
            .get_type_size(module, field_type_id)
            .unwrap_or(0);
        let field_type = engine
            .symbols
            .get_type_name(module, field_type_id)
            .unwrap_or_default();
        fields.push(models::TypeField {
            name: field_name,
            offset,
            size: field_size,
            type_name: field_type,
        });
        index += 1;
        if index > 8192 {
            break;
        }
    }

    Ok(models::TypeInfo {
        name: type_name.to_string(),
        size,
        type_id,
        fields,
    })
}

#[cfg(target_os = "windows")]
fn get_process_name_from_pid(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::GetModuleBaseNameW;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 512];
        let len = GetModuleBaseNameW(handle, None, &mut buf);
        let _ = CloseHandle(handle);
        if len == 0 {
            return None;
        }
        let name = String::from_utf16_lossy(&buf[..len as usize]);
        Some(name)
    }
}

#[cfg(not(target_os = "windows"))]
fn get_process_name_from_pid(_pid: u32) -> Option<String> {
    None
}

fn read_unicode_string(engine: &DebugEngine, addr: u64) -> Option<String> {
    let length = engine.data_spaces.read_u16(addr).ok()?;
    if length == 0 {
        return None;
    }
    let buffer_ptr = engine.data_spaces.read_u64(addr + 8).ok()?;
    if buffer_ptr == 0 {
        return None;
    }
    let len = (length as usize).min(2048);
    let mut bytes = vec![0u8; len];
    let read = engine
        .data_spaces
        .read_virtual(buffer_ptr, &mut bytes)
        .ok()?;
    bytes.truncate(read as usize);
    let (pairs, _) = bytes.as_chunks::<2>();
    let utf16: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    let s = String::from_utf16_lossy(&utf16);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn do_list_drivers(engine: &DebugEngine) -> Result<Vec<models::DriverInfo>> {
    let list_head = engine.symbols.get_offset_by_name("nt!PsLoadedModuleList")?;
    let ty = "nt!_KLDR_DATA_TABLE_ENTRY";
    let off_links = engine
        .symbols
        .get_field_offset(ty, "InLoadOrderLinks")
        .unwrap_or(0) as u64;
    let is_x64 = engine.control.get_actual_processor_type().ok() == Some(IMAGE_FILE_MACHINE_AMD64);
    let (off_base, off_size, off_name) = match (
        engine.symbols.get_field_offset(ty, "DllBase"),
        engine.symbols.get_field_offset(ty, "SizeOfImage"),
        engine.symbols.get_field_offset(ty, "BaseDllName"),
    ) {
        (Ok(b), Ok(s), Ok(n)) => (b as u64, s as u64, n as u64),
        _ if is_x64 => (0x30, 0x40, 0x58),
        _ => {
            return Err(DebugError::Target {
                message: "driver enumeration requires nt!_KLDR_DATA_TABLE_ENTRY type info"
                    .to_string(),
            });
        }
    };

    let mut drivers = Vec::new();
    let mut cur = engine.data_spaces.read_u64(list_head)?;
    let mut guard = 0u32;
    while cur != 0 && cur != list_head {
        let entry = cur.wrapping_sub(off_links);
        let base = engine.data_spaces.read_u64(entry + off_base).unwrap_or(0);
        let size = engine.data_spaces.read_u32(entry + off_size).unwrap_or(0) as u64;
        let name = read_unicode_string(engine, entry + off_name)
            .unwrap_or_else(|| format!("driver_{:#x}", base));
        drivers.push(models::DriverInfo {
            name,
            base_address: base,
            size,
            flags: 0,
        });
        cur = engine.data_spaces.read_u64(cur)?;
        guard += 1;
        if guard > 8192 {
            break;
        }
    }
    Ok(drivers)
}

struct HandleCtx {
    off_typeindex: u64,
    off_body: u64,
    off_objtype_name: u64,
    cookie: u8,
    obtypeindextable: u64,
    pid: u32,
}

const HANDLE_ENTRY_SIZE: u64 = 16;
const HANDLE_PAGE_SIZE: u64 = 4096;
const HANDLES_PER_TABLE: u64 = HANDLE_PAGE_SIZE / HANDLE_ENTRY_SIZE;
const PTRS_PER_TABLE: u64 = HANDLE_PAGE_SIZE / 8;

fn decode_handle_entry(
    engine: &DebugEngine,
    ctx: &HandleCtx,
    entry_addr: u64,
    handle_val: u64,
) -> Option<models::HandleInfo> {
    let low = engine.data_spaces.read_u64(entry_addr).ok()?;
    if low == 0 {
        return None;
    }
    let object_pointer_bits = low >> 20;
    let header = (object_pointer_bits << 4) | 0xFFFF_0000_0000_0000;
    if header == 0xFFFF_0000_0000_0000 {
        return None;
    }
    let high = engine.data_spaces.read_u64(entry_addr + 8).unwrap_or(0);
    let granted_access = (high & 0x01FF_FFFF) as u32;

    let type_index = engine
        .data_spaces
        .read_u8(header + ctx.off_typeindex)
        .unwrap_or(0);
    let idx = type_index ^ (((header >> 8) & 0xFF) as u8) ^ ctx.cookie;
    let object_type = resolve_object_type_name(engine, ctx, idx)
        .unwrap_or_else(|| format!("<invalid type index {}>", idx));

    Some(models::HandleInfo {
        handle: handle_val,
        object_type,
        object: header.wrapping_add(ctx.off_body),
        granted_access,
        process_id: ctx.pid,
    })
}

fn resolve_object_type_name(engine: &DebugEngine, ctx: &HandleCtx, idx: u8) -> Option<String> {
    if idx < 2 {
        return None;
    }
    let ptr = engine
        .data_spaces
        .read_u64(ctx.obtypeindextable + (idx as u64) * 8)
        .ok()?;
    if ptr == 0 {
        return None;
    }
    read_unicode_string(engine, ptr + ctx.off_objtype_name)
}

fn walk_level0_table(
    engine: &DebugEngine,
    ctx: &HandleCtx,
    table_base: u64,
    base_handle: u64,
    out: &mut Vec<models::HandleInfo>,
) {
    for i in 0..HANDLES_PER_TABLE {
        let entry_addr = table_base + i * HANDLE_ENTRY_SIZE;
        let handle_val = base_handle + i * 4;
        if let Some(h) = decode_handle_entry(engine, ctx, entry_addr, handle_val) {
            out.push(h);
        }
    }
}

fn find_eprocess(
    engine: &DebugEngine,
    pid: u32,
    off_links: u64,
    off_unique_id: u64,
) -> Result<u64> {
    let head = engine
        .symbols
        .get_offset_by_name("nt!PsActiveProcessHead")?;
    let mut cur = engine.data_spaces.read_u64(head)?;
    let mut guard = 0u32;
    while cur != 0 && cur != head {
        let eproc = cur.wrapping_sub(off_links);
        let upid = engine
            .data_spaces
            .read_u64(eproc + off_unique_id)
            .unwrap_or(0);
        if upid as u32 == pid {
            return Ok(eproc);
        }
        cur = engine.data_spaces.read_u64(cur)?;
        guard += 1;
        if guard > 100_000 {
            break;
        }
    }
    Err(DebugError::Target {
        message: format!("process with pid {} not found in PsActiveProcessHead", pid),
    })
}

fn do_list_handles(engine: &DebugEngine, pid: u32) -> Result<Vec<models::HandleInfo>> {
    let sym = &engine.symbols;
    let off_links = sym.get_field_offset("nt!_EPROCESS", "ActiveProcessLinks")? as u64;
    let off_unique_id = sym.get_field_offset("nt!_EPROCESS", "UniqueProcessId")? as u64;
    let off_objtable = sym.get_field_offset("nt!_EPROCESS", "ObjectTable")? as u64;
    let off_tablecode = sym.get_field_offset("nt!_HANDLE_TABLE", "TableCode")? as u64;
    let off_typeindex = sym.get_field_offset("nt!_OBJECT_HEADER", "TypeIndex")? as u64;
    let off_body = sym
        .get_field_offset("nt!_OBJECT_HEADER", "Body")
        .unwrap_or(0x30) as u64;
    let off_objtype_name = sym.get_field_offset("nt!_OBJECT_TYPE", "Name")? as u64;

    let cookie_addr = sym.get_offset_by_name("nt!ObHeaderCookie")?;
    let cookie = engine.data_spaces.read_u8(cookie_addr)?;
    let obtypeindextable = sym.get_offset_by_name("nt!ObTypeIndexTable")?;

    let ctx = HandleCtx {
        off_typeindex,
        off_body,
        off_objtype_name,
        cookie,
        obtypeindextable,
        pid,
    };

    let eproc = find_eprocess(engine, pid, off_links, off_unique_id)?;
    let handle_table = engine.data_spaces.read_u64(eproc + off_objtable)?;
    if handle_table == 0 {
        return Ok(Vec::new());
    }
    let table_code = engine.data_spaces.read_u64(handle_table + off_tablecode)?;
    let level = table_code & 0x7;
    let base = table_code & !0x7u64;

    let mut out = Vec::new();
    match level {
        0 => {
            walk_level0_table(engine, &ctx, base, 0, &mut out);
        }
        1 => {
            for p in 0..PTRS_PER_TABLE {
                let t = engine.data_spaces.read_u64(base + p * 8).unwrap_or(0);
                let base_handle = p * HANDLES_PER_TABLE * 4;
                if t != 0 {
                    walk_level0_table(engine, &ctx, t, base_handle, &mut out);
                }
            }
        }
        2 => {
            for p1 in 0..PTRS_PER_TABLE {
                let mid = engine.data_spaces.read_u64(base + p1 * 8).unwrap_or(0);
                if mid == 0 {
                    continue;
                }
                for p0 in 0..PTRS_PER_TABLE {
                    let t = engine.data_spaces.read_u64(mid + p0 * 8).unwrap_or(0);
                    let base_handle = (p1 * PTRS_PER_TABLE + p0) * HANDLES_PER_TABLE * 4;
                    if t != 0 {
                        walk_level0_table(engine, &ctx, t, base_handle, &mut out);
                    }
                }
            }
        }
        other => {
            return Err(DebugError::NotSupported {
                message: format!("unexpected handle table level {}", other),
            });
        }
    }
    Ok(out)
}

fn handle_command(
    engine: &DebugEngine,
    interrupt_control: &DebugControl,
    cmd: EngineCommand,
) -> bool {
    match cmd {
        EngineCommand::Native {
            operation,
            deadline,
            request,
            respond,
        } => {
            if engine.kernel_execution.is_some() && respond.is_closed() {
                return false;
            }
            engine.kernel_deadline.set(deadline);
            *engine.kernel_request.borrow_mut() = request.clone();
            let watchdog = match (&engine.kernel_execution, request, deadline) {
                (Some(state), Some(request), Some(deadline)) => {
                    let interrupt = engine.interrupt.clone();
                    Some(
                        state.watchdog(request, deadline, engine.cancelled.clone(), move || {
                            interrupt.request_active()
                        }),
                    )
                }
                _ => None,
            };
            let result = if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                Err(DebugError::Timeout)
            } else {
                native::execute(engine, operation)
            };
            engine.kernel_deadline.set(None);
            drop(watchdog);
            *engine.kernel_request.borrow_mut() = None;
            if let Some(state) = &engine.kernel_execution {
                if let Ok(status) = native::status(engine) {
                    state.update_status(status);
                }
            }
            let _ = respond.send(result);
            false
        }
        EngineCommand::AttachProcess { pid, respond } => {
            let _ = engine
                .control
                .add_engine_options(DEBUG_ENGOPT_INITIAL_BREAK);
            let result = engine.client.attach_process(0, pid, 0);
            if result.is_ok() {
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_millis(ATTACH_WAIT_TIMEOUT_MS as u64);
                let mut wait_result = Ok(());
                let mut status = Ok(DEBUG_STATUS_BREAK);
                let _ = interrupt_control.set_interrupt(DEBUG_INTERRUPT_ACTIVE);
                while std::time::Instant::now() < deadline {
                    wait_result = engine.control.wait_for_event(0, 500);
                    status = engine.control.get_execution_status();
                    if matches!(status, Ok(DEBUG_STATUS_BREAK)) {
                        break;
                    }
                    if wait_result.is_err() {
                        break;
                    }
                    let _ = interrupt_control.set_interrupt(DEBUG_INTERRUPT_ACTIVE);
                }

                let result = match (wait_result, status) {
                    (Ok(()), Ok(DEBUG_STATUS_BREAK)) => Ok(()),
                    (Err(e), _) | (_, Err(e)) => Err(DebugError::Target {
                        message: format!("process {} attached but failed to break in: {}", pid, e),
                    }),
                    (Ok(()), Ok(other)) => Err(DebugError::Target {
                        message: format!(
                            "process {} attached but execution status is {} (expected break)",
                            pid, other
                        ),
                    }),
                };
                let result = result.and_then(|()| select_process_architecture(engine));
                let _ = respond.send(result);
            } else {
                let _ = respond.send(result);
            }
            false
        }
        EngineCommand::AttachKernel {
            connect_string,
            respond,
        } => {
            let result = engine
                .control
                .add_engine_options(DEBUG_ENGOPT_INITIAL_MODULE_BREAK)
                .and_then(|()| engine.client.attach_kernel(0, &connect_string));
            if result.is_ok() {
                match interrupt_target(engine, ATTACH_WAIT_TIMEOUT_MS) {
                    Ok(()) => {
                        let _ = engine
                            .control
                            .remove_engine_options(DEBUG_ENGOPT_INITIAL_MODULE_BREAK);
                        let _ = engine.symbols.reload("");
                    }
                    Err(e) => {
                        let _ = respond.send(Err(e));
                        return false;
                    }
                }
            }
            if let Some(state) = &engine.kernel_execution {
                if let Ok(status) = native::status(engine) {
                    state.update_status(status);
                }
                state.append_events(engine.poll_events());
            }
            let _ = respond.send(result);
            false
        }
        EngineCommand::OpenDumpFile { path, respond } => {
            let result = engine
                .client
                .open_dump_file(&path)
                .and_then(|()| engine.control.wait_for_event(0, ATTACH_WAIT_TIMEOUT_MS));
            let _ = respond.send(result);
            false
        }
        EngineCommand::Break { respond } => {
            let result = (|| -> Result<()> {
                if is_target_running(engine) {
                    interrupt_target(engine, 5_000)?;
                }
                require_target_stopped(engine)?;
                engine.cancelled.store(false, Ordering::SeqCst);
                Ok(())
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::Resume { respond } => {
            if is_target_running(engine) {
                let _ = respond.send(Err(DebugError::InvalidParameter {
                    message: "Target is already running".to_string(),
                }));
                return false;
            }
            let result = (|| -> Result<()> {
                require_target_stopped(engine)?;
                set_execution_status(engine, DEBUG_STATUS_GO)?;
                Ok(())
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::Step { respond } => {
            let result = native::execute(
                engine,
                models::native::NativeOperation::Step {
                    mode: models::native::StepMode::Into,
                    timeout_ms: 5000,
                },
            )
            .map(|_| ());
            let _ = respond.send(result);
            false
        }
        EngineCommand::WaitForEvent {
            timeout_ms,
            respond,
        } => {
            let result = if !is_target_running(engine) {
                require_target_stopped(engine)
            } else {
                native::wait_stopped(engine, timeout_ms).map(|_| ())
            };
            let _ = respond.send(result);
            false
        }
        EngineCommand::ReadMemory {
            address,
            size,
            respond,
        } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            if size > MAX_MEMORY_SIZE {
                let _ = respond.send(Err(DebugError::InvalidParameter {
                    message: format!(
                        "Memory read size {} exceeds maximum {}",
                        size, MAX_MEMORY_SIZE
                    ),
                }));
                return false;
            }
            let mut buffer = vec![0u8; size as usize];
            let result = engine
                .data_spaces
                .read_virtual(address, &mut buffer)
                .map(|read| {
                    buffer.truncate(read as usize);
                    buffer
                });
            let _ = respond.send(result);
            false
        }
        EngineCommand::WriteMemory {
            address,
            data,
            respond,
        } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            if data.len() > MAX_MEMORY_SIZE as usize {
                let _ = respond.send(Err(DebugError::InvalidParameter {
                    message: format!(
                        "Memory write size {} exceeds maximum {}",
                        data.len(),
                        MAX_MEMORY_SIZE
                    ),
                }));
                return false;
            }
            let result = engine
                .data_spaces
                .write_virtual(address, &data)
                .map(|w| w as usize);
            let _ = respond.send(result);
            false
        }
        EngineCommand::StackTrace {
            max_frames,
            respond,
        } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = do_stack_trace(engine, max_frames);
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListModules { respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = (|| -> Result<Vec<models::ModuleInfo>> {
                let count = engine.symbols.get_number_modules()?;
                let mut result = Vec::with_capacity(count as usize);
                for i in 0..count {
                    result.push(engine.symbols.get_module_info(i)?);
                }
                Ok(result)
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::GetRegisters { respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = do_get_registers(engine);
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListProcesses { respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let saved_pid = engine.system.get_current_process_id();
            let saved_tid = engine.system.get_current_thread_id();
            let result = (|| -> Result<Vec<models::ProcessInfo>> {
                let count = engine.system.get_number_processes()?;
                let mut result = Vec::with_capacity(count as usize);
                let query_live_os = engine.target_type == "process";
                for i in 0..count {
                    let engine_id = engine.system.get_process_id_by_index(i)?;
                    let (os_pid, peb) = match engine.system.set_current_process_id(engine_id) {
                        Ok(()) => (
                            engine
                                .system
                                .get_current_process_system_id()
                                .unwrap_or(engine_id),
                            engine.system.get_current_process_data_offset().ok(),
                        ),
                        Err(_) => (engine_id, None),
                    };
                    let name = if query_live_os {
                        get_process_name_from_pid(os_pid)
                            .unwrap_or_else(|| format!("process_{}", os_pid))
                    } else {
                        format!("process_{}", os_pid)
                    };
                    result.push(models::ProcessInfo {
                        pid: os_pid,
                        name,
                        base_address: peb,
                        peb,
                        threads: None,
                    });
                }
                Ok(result)
            })();
            if let Ok(pid) = saved_pid {
                let _ = engine.system.set_current_process_id(pid);
            }
            if let Ok(tid) = saved_tid {
                let _ = engine.system.set_current_thread_id(tid);
            }
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListThreads { respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let saved_tid = engine.system.get_current_thread_id();
            let result = (|| -> Result<Vec<models::ThreadInfo>> {
                let count = engine.system.get_number_threads()?;
                let mut result = Vec::with_capacity(count as usize);
                let owner_pid = engine.system.get_current_process_system_id().ok();
                for i in 0..count {
                    let engine_tid = engine.system.get_thread_id_by_index(i)?;
                    let (os_tid, teb) = match engine.system.set_current_thread_id(engine_tid) {
                        Ok(()) => (
                            engine
                                .system
                                .get_current_thread_system_id()
                                .unwrap_or(engine_tid),
                            engine.system.get_current_thread_teb().ok(),
                        ),
                        Err(_) => (engine_tid, None),
                    };
                    result.push(models::ThreadInfo {
                        tid: os_tid,
                        pid: owner_pid,
                        teb,
                        start_address: None,
                        state: "unknown".to_string(),
                        priority: None,
                    });
                }
                Ok(result)
            })();
            if let Ok(tid) = saved_tid {
                let _ = engine.system.set_current_thread_id(tid);
            }
            let _ = respond.send(result);
            false
        }
        EngineCommand::SetBreakpoint { address, respond } => {
            let result = (|| -> Result<models::BreakpointSetResult> {
                require_target_stopped(engine)?;
                let id = engine.control.add_breakpoint(address)?;
                Ok(models::BreakpointSetResult {
                    id,
                    address,
                    status: "set".to_string(),
                })
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::RemoveBreakpoint { id, respond } => {
            let result = require_target_stopped(engine)
                .and_then(|()| engine.control.remove_breakpoint(id))
                .map(|()| {
                    engine.conditions.borrow_mut().remove(&id);
                });
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListBreakpoints { respond } => {
            let result =
                require_target_stopped(engine).and_then(|()| engine.control.list_breakpoints());
            let _ = respond.send(result);
            false
        }
        EngineCommand::LookupSymbol { symbol, respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = (|| -> Result<models::SymbolInfo> {
                let address = engine.symbols.get_offset_by_name(&symbol)?;
                let module_base = engine.symbols.get_symbol_module_base(&symbol).ok();
                let module_name = module_base.and_then(|base| {
                    let count = engine.symbols.get_number_modules().ok()?;
                    for i in 0..count {
                        let mod_base = engine.symbols.get_module_by_index(i).ok()?;
                        if mod_base == base {
                            return Some(engine.symbols.get_module_info(i).ok()?.name);
                        }
                    }
                    None
                });
                let (type_id, type_module) =
                    engine.symbols.get_symbol_type(&symbol).unwrap_or((0, 0));
                let size = if type_id != 0 {
                    engine
                        .symbols
                        .get_type_size(type_module, type_id)
                        .ok()
                        .filter(|&s| s != 0)
                        .map(u64::from)
                } else {
                    None
                };
                Ok(models::SymbolInfo {
                    name: symbol,
                    address,
                    module: module_name,
                    size,
                    flags: None,
                })
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::ResolveType { type_name, respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = do_resolve_type(engine, &type_name);
            let _ = respond.send(result);
            false
        }
        EngineCommand::Disassemble {
            address,
            count,
            respond,
        } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = (|| -> Result<(Vec<models::Instruction>, bool)> {
                let proc_type = unsafe { engine.control.0.GetEffectiveProcessorType().ok() };
                if proc_type == Some(IMAGE_FILE_MACHINE_ARM64) {
                    return Err(DebugError::NotSupported {
                        message: "ARM64 disassembly is not supported; Zydis only handles x86/x64"
                            .to_string(),
                    });
                }
                let count = count.unwrap_or(16) as usize;
                let max_len = match proc_type {
                    Some(IMAGE_FILE_MACHINE_ARM64) => MAX_INSTRUCTION_LEN_ARM,
                    _ => MAX_INSTRUCTION_LEN_X86,
                };
                let read_size = ((count as u64).saturating_mul(max_len)) as u32;
                let max_read = MAX_MEMORY_SIZE.min(read_size);
                let mut buffer = vec![0u8; max_read as usize];
                let read = engine.data_spaces.read_virtual(address, &mut buffer)?;
                buffer.truncate(read as usize);
                let truncated = (read as u32) < max_read;
                let arch = if proc_type == Some(IMAGE_FILE_MACHINE_AMD64) {
                    disassembler::Arch::X64
                } else {
                    disassembler::Arch::X86
                };
                let instructions = disassembler::decode_instructions(&buffer, address, arch);
                Ok((instructions.into_iter().take(count).collect(), truncated))
            })();
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListDrivers { respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = do_list_drivers(engine);
            let _ = respond.send(result);
            false
        }
        EngineCommand::ListHandles { pid, respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = do_list_handles(engine, pid);
            let _ = respond.send(result);
            false
        }
        EngineCommand::LoadExtension { path, respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = extensions::load_extension(&engine.control, &path);
            let _ = respond.send(result);
            false
        }
        EngineCommand::InvokeExtension { command, respond } => {
            if let Err(e) = require_target_stopped(engine) {
                let _ = respond.send(Err(e));
                return false;
            }
            let result = extensions::invoke_command(&engine.control, &command);
            let _ = respond.send(result);
            false
        }
        EngineCommand::PollEvents { respond } => {
            let events = engine.poll_events();
            let _ = respond.send(Ok(events));
            false
        }
        EngineCommand::Shutdown { respond } => {
            engine.cancelled.store(false, Ordering::SeqCst);
            let stopped = ensure_stopped_for_session_end(engine, interrupt_control);
            let flags = if engine.target_type == "dump" {
                DEBUG_END_PASSIVE
            } else {
                DEBUG_END_ACTIVE_DETACH
            };
            let cleanup = engine.client.end_session(flags);
            if cleanup.is_ok() {
                engine.executing.set(false);
            }
            let result = cleanup.and(stopped);
            let finished = result.is_ok();
            let _ = respond.send(result);
            finished
        }
    }
}

fn engine_thread_loop(
    engine: DebugEngine,
    cmd_rx: mpsc::Receiver<EngineCommand>,
    interrupt_control: DebugControl,
) {
    fn publish(engine: &DebugEngine, result: Option<Result<()>>) {
        if let Some(state) = &engine.kernel_execution {
            state.append_events(engine.poll_events());
            let status = native::status(engine).unwrap_or_else(|_| {
                serde_json::json!({"state":"other","target_type":"kernel","instruction_pointer":null})
            });
            if let Some(result) = result {
                let _ = state.finish(status, result, &engine.cancelled);
            } else {
                state.update_status(status);
            }
        }
    }
    loop {
        let running = is_target_running(&engine);
        let command = if running {
            match cmd_rx.try_recv() {
                Ok(command) => Some(command),
                Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {
                    let result = wait_for_target_event(&engine, 25);
                    publish(&engine, Some(result));
                    None
                }
            }
        } else {
            match cmd_rx.recv() {
                Ok(command) => Some(command),
                Err(_) => break,
            }
        };
        if let Some(command) = command {
            if handle_command(&engine, &interrupt_control, command) {
                publish(&engine, Some(Err(DebugError::NotAttached)));
                break;
            }
            publish(&engine, None);
        }
    }
}

pub struct DebugSession {
    pub id: String,
    pub target_type: String,
    pub target: String,
    command_tx: mpsc::Sender<EngineCommand>,
    engine_thread_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    detached: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    interrupt: dbgeng::control::DebugInterrupt,
    shutdown_state: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<Result<()>>>>,
    shutdown_result: Mutex<Option<Result<()>>>,
    kernel_execution: Option<Arc<kernel_execution::KernelExecution>>,
}

impl DebugSession {
    fn require_available_stopped(&self) -> Result<()> {
        if let Some(state) = &self.kernel_execution {
            if self.detached.load(Ordering::SeqCst) {
                return Err(DebugError::NotAttached);
            }
            state.require_stopped()?;
        }
        Ok(())
    }

    pub async fn create(target_type: String, target: String) -> Result<Self> {
        let (setup_tx, setup_rx) =
            std::sync::mpsc::channel::<Result<dbgeng::control::DebugInterrupt>>();
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<EngineCommand>();
        let detached = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let kernel_execution =
            (target_type == "kernel").then(|| Arc::new(kernel_execution::KernelExecution::new()));

        let thread_handle = std::thread::spawn({
            let target_type = target_type.clone();
            let cancelled = cancelled.clone();
            let kernel_execution = kernel_execution.clone();
            move || {
                if let Err(e) = common::ensure_com_initialized() {
                    let _ = setup_tx.send(Err(e));
                    return;
                }

                let client_ptr = match dbgeng::create_client() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let client = DebugClient::new(client_ptr);
                let control = match client.query_control() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let system = match client.query_system_objects() {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let symbols = match client.query_symbols() {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let sym_path = std::env::var("_NT_SYMBOL_PATH").unwrap_or_else(|_| {
                    "srv*https://msdl.microsoft.com/download/symbols".to_string()
                });
                let _ = symbols.set_symbol_path(&sym_path);

                let registers = match client.query_registers() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let data_spaces = match client.query_data_spaces() {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };

                let events_rx = match extensions::register_event_callbacks_with_loss(&client.0) {
                    Ok(rx) => Some(Arc::new(Mutex::new(rx))),
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };

                let interrupt_client = match client.create_client() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };
                let interrupt_control = match interrupt_client.query_control() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = setup_tx.send(Err(e));
                        return;
                    }
                };

                let engine = DebugEngine {
                    client,
                    control,
                    system,
                    symbols,
                    registers,
                    data_spaces,
                    events: events_rx,
                    target_type,
                    executing: Cell::new(false),
                    requested_execution: Cell::new(DEBUG_STATUS_GO),
                    cancelled,
                    conditions: RefCell::new(HashMap::new()),
                    pending_events: RefCell::new(Vec::new()),
                    events_dropped: Cell::new(0),
                    kernel_execution,
                    kernel_deadline: Cell::new(None),
                    kernel_request: RefCell::new(None),
                    interrupt: interrupt_control.interrupt_handle(),
                };

                let _ = setup_tx.send(Ok(interrupt_control.interrupt_handle()));

                engine_thread_loop(engine, cmd_rx, interrupt_control);

                common::com_uninitialize();
            }
        });

        let setup_result = tokio::task::spawn_blocking(move || setup_rx.recv())
            .await
            .map_err(|e| DebugError::Com {
                message: format!("setup thread join: {}", e),
            })?
            .map_err(|_| DebugError::Com {
                message: "setup channel closed".to_string(),
            })?;
        let interrupt = setup_result?;

        Ok(Self {
            id: String::new(),
            target_type,
            target,
            command_tx: cmd_tx,
            engine_thread_handle: Mutex::new(Some(thread_handle)),
            detached,
            cancelled,
            interrupt,
            shutdown_state: tokio::sync::Mutex::new(None),
            shutdown_result: Mutex::new(None),
            kernel_execution,
        })
    }

    pub async fn native(
        &self,
        operation: models::native::NativeOperation,
    ) -> Result<serde_json::Value> {
        if self.detached.load(Ordering::SeqCst) {
            return Err(DebugError::NotAttached);
        }
        if let Some(state) = &self.kernel_execution {
            if matches!(&operation, models::native::NativeOperation::Status {}) {
                return Ok(state.status());
            }
            state.require_stopped()?;
        }
        let timeout = if self.kernel_execution.is_some() {
            match &operation {
                models::native::NativeOperation::Step { timeout_ms, .. }
                | models::native::NativeOperation::RunUntil { timeout_ms, .. } => {
                    native::validate_timeout(*timeout_ms)?;
                    Some(std::time::Duration::from_millis(*timeout_ms as u64))
                }
                _ => None,
            }
        } else {
            None
        };
        let execution_request =
            timeout.and_then(|_| self.kernel_execution.as_ref().map(|state| state.prepare()));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::Native {
                operation,
                deadline: timeout.map(|timeout| std::time::Instant::now() + timeout),
                request: execution_request.as_ref().map(|request| request.token()),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "native command channel closed".into(),
            })?;
        if let Some(timeout) = timeout {
            match tokio::time::timeout(timeout, &mut rx).await {
                Ok(result) => {
                    if let Some(request) = &execution_request {
                        request.complete();
                    }
                    return result.map_err(|_| DebugError::Com {
                        message: "native response channel closed".into(),
                    })?;
                }
                Err(_) => {
                    drop(rx);
                    let interrupt = self.interrupt.clone();
                    self.kernel_execution
                        .as_ref()
                        .unwrap()
                        .recover_request(&execution_request.as_ref().unwrap().token(), move || {
                            interrupt.request_active()
                        })
                        .await?;
                    if let Some(request) = &execution_request {
                        request.complete();
                    }
                    return Err(DebugError::Timeout);
                }
            }
        }
        rx.await.map_err(|_| DebugError::Com {
            message: "native response channel closed".into(),
        })?
    }

    pub fn request_interrupt(&self) {
        if let Some(state) = &self.kernel_execution {
            let interrupt = self.interrupt.clone();
            let _ = state.request_cancel(&self.cancelled, move || interrupt.request_active());
            return;
        }
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.interrupt.request_active();
    }

    pub async fn shutdown(&self) -> Result<()> {
        const SHUTDOWN_STEP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
        let mut pending = self.shutdown_state.lock().await;
        let previous = self
            .shutdown_result
            .lock()
            .map_err(|_| DebugError::Com {
                message: "shutdown result lock poisoned".into(),
            })?
            .clone();
        let finished = self
            .engine_thread_handle
            .lock()
            .map_err(|_| DebugError::Com {
                message: "engine thread handle lock poisoned".into(),
            })?
            .as_ref()
            .is_none_or(|handle| handle.is_finished());
        if !matches!(previous, Some(Ok(()))) {
            if pending.is_none() {
                if finished {
                    return previous.unwrap_or_else(|| {
                        Err(DebugError::Com {
                            message: "engine thread exited before shutdown completed".into(),
                        })
                    });
                }
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.command_tx
                    .send(EngineCommand::Shutdown { respond: tx })
                    .map_err(|_| DebugError::Com {
                        message: "shutdown command channel closed".into(),
                    })?;
                *pending = Some(rx);
                self.request_interrupt();
            }
            let result = match tokio::time::timeout(
                SHUTDOWN_STEP_TIMEOUT,
                pending.as_mut().unwrap(),
            )
            .await
            {
                Err(_) => return Err(DebugError::Timeout),
                Ok(Err(_)) => Err(DebugError::Com {
                    message: "shutdown response channel closed".into(),
                }),
                Ok(Ok(result)) => result,
            };
            *pending = None;
            *self.shutdown_result.lock().map_err(|_| DebugError::Com {
                message: "shutdown result lock poisoned".into(),
            })? = Some(result.clone());
            result?;
            self.detached.store(true, Ordering::SeqCst);
        }
        let deadline = tokio::time::Instant::now() + SHUTDOWN_STEP_TIMEOUT;
        loop {
            let finished = self
                .engine_thread_handle
                .lock()
                .map_err(|_| DebugError::Com {
                    message: "engine thread handle lock poisoned".into(),
                })?
                .as_ref()
                .is_none_or(|handle| handle.is_finished());
            if finished {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DebugError::Timeout);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let handle = self
            .engine_thread_handle
            .lock()
            .map_err(|_| DebugError::Com {
                message: "engine thread handle lock poisoned".into(),
            })?
            .take();
        if let Some(handle) = handle {
            if handle.join().is_err() {
                let error = DebugError::Com {
                    message: "debug engine thread panicked".into(),
                };
                *self.shutdown_result.lock().map_err(|_| DebugError::Com {
                    message: "shutdown result lock poisoned".into(),
                })? = Some(Err(error.clone()));
                return Err(error);
            }
        }
        Ok(())
    }

    pub async fn attach_process(&self, pid: u32) -> Result<()> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::AttachProcess { pid, respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "AttachProcess response channel closed".to_string(),
        })?
    }

    pub async fn attach_kernel(&self, connect_string: &str) -> Result<()> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::AttachKernel {
                connect_string: connect_string.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "AttachKernel response channel closed".to_string(),
        })?
    }

    pub async fn open_dump_file(&self, path: &str) -> Result<()> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::OpenDumpFile {
                path: path.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "OpenDumpFile response channel closed".to_string(),
        })?
    }

    pub async fn detach(&self) -> Result<()> {
        self.shutdown().await
    }

    pub async fn break_execution(&self) -> Result<()> {
        if let Some(state) = &self.kernel_execution {
            let interrupt = self.interrupt.clone();
            state.recover(move || interrupt.request_active()).await?;
        }
        if self.kernel_execution.is_none() && !self.cancelled.load(Ordering::SeqCst) {
            self.interrupt.request_active()?;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::Break { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        if self.kernel_execution.is_some() {
            return tokio::time::timeout(std::time::Duration::from_secs(8), rx)
                .await
                .map_err(|_| DebugError::Timeout)?
                .map_err(|_| DebugError::Com {
                    message: "Break response channel closed".into(),
                })?;
        }
        rx.await.map_err(|_| DebugError::Com {
            message: "Break response channel closed".to_string(),
        })?
    }

    pub async fn resume(&self) -> Result<()> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::Resume { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "Resume response channel closed".to_string(),
        })?
    }

    pub async fn step(&self) -> Result<()> {
        if self.kernel_execution.is_some() {
            return self
                .native(models::native::NativeOperation::Step {
                    mode: models::native::StepMode::Into,
                    timeout_ms: 5000,
                })
                .await
                .map(|_| ());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::Step { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "Step response channel closed".to_string(),
        })?
    }

    pub async fn wait_for_event(&self, timeout_ms: u32) -> Result<()> {
        if let Some(state) = &self.kernel_execution {
            if self.detached.load(Ordering::SeqCst) {
                return Err(DebugError::NotAttached);
            }
            let interrupt = self.interrupt.clone();
            return state
                .wait(timeout_ms, move || interrupt.request_active())
                .await;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::WaitForEvent {
                timeout_ms,
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "WaitForEvent response channel closed".to_string(),
        })?
    }

    pub async fn read_memory(&self, address: u64, size: u32) -> Result<Vec<u8>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ReadMemory {
                address,
                size,
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ReadMemory response channel closed".to_string(),
        })?
    }

    pub async fn write_memory(&self, address: u64, data: &[u8]) -> Result<usize> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::WriteMemory {
                address,
                data: data.to_vec(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "WriteMemory response channel closed".to_string(),
        })?
    }

    pub async fn stack_trace(&self, max_frames: u32) -> Result<Vec<models::StackFrame>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::StackTrace {
                max_frames,
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "StackTrace response channel closed".to_string(),
        })?
    }

    pub async fn list_modules(&self) -> Result<Vec<models::ModuleInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListModules { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListModules response channel closed".to_string(),
        })?
    }

    pub async fn get_registers(&self) -> Result<models::RegisterState> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::GetRegisters { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "GetRegisters response channel closed".to_string(),
        })?
    }

    pub async fn list_processes(&self) -> Result<Vec<models::ProcessInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListProcesses { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListProcesses response channel closed".to_string(),
        })?
    }

    pub async fn list_threads(&self) -> Result<Vec<models::ThreadInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListThreads { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListThreads response channel closed".to_string(),
        })?
    }

    pub async fn set_breakpoint(&self, address: u64) -> Result<models::BreakpointSetResult> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::SetBreakpoint {
                address,
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "SetBreakpoint response channel closed".to_string(),
        })?
    }

    pub async fn remove_breakpoint(&self, id: u32) -> Result<()> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::RemoveBreakpoint { id, respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "RemoveBreakpoint response channel closed".to_string(),
        })?
    }

    pub async fn list_breakpoints(&self) -> Result<Vec<models::BreakpointInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListBreakpoints { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListBreakpoints response channel closed".to_string(),
        })?
    }

    pub async fn lookup_symbol(&self, symbol: &str) -> Result<models::SymbolInfo> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::LookupSymbol {
                symbol: symbol.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "LookupSymbol response channel closed".to_string(),
        })?
    }

    pub async fn resolve_type(&self, type_name: &str) -> Result<models::TypeInfo> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ResolveType {
                type_name: type_name.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ResolveType response channel closed".to_string(),
        })?
    }

    pub async fn disassemble(
        &self,
        address: u64,
        count: Option<u32>,
    ) -> Result<(Vec<models::Instruction>, bool)> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::Disassemble {
                address,
                count,
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "Disassemble response channel closed".to_string(),
        })?
    }

    pub async fn list_drivers(&self) -> Result<Vec<models::DriverInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListDrivers { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListDrivers response channel closed".to_string(),
        })?
    }

    pub async fn list_handles(&self, pid: u32) -> Result<Vec<models::HandleInfo>> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::ListHandles { pid, respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "ListHandles response channel closed".to_string(),
        })?
    }

    pub async fn load_extension(&self, path: &str) -> Result<models::ExtensionResult> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::LoadExtension {
                path: path.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "LoadExtension response channel closed".to_string(),
        })?
    }

    pub async fn invoke_extension(&self, command: &str) -> Result<models::ExtensionResult> {
        self.require_available_stopped()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::InvokeExtension {
                command: command.to_string(),
                respond: tx,
            })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "InvokeExtension response channel closed".to_string(),
        })?
    }

    pub async fn poll_events(&self) -> Result<Vec<extensions::DebugEvent>> {
        if let Some(state) = &self.kernel_execution {
            return Ok(state.poll_events());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.command_tx
            .send(EngineCommand::PollEvents { respond: tx })
            .map_err(|_| DebugError::Com {
                message: "command channel closed".to_string(),
            })?;
        rx.await.map_err(|_| DebugError::Com {
            message: "PollEvents response channel closed".to_string(),
        })?
    }
}

impl Drop for DebugSession {
    fn drop(&mut self) {
        if self.detached.swap(true, Ordering::SeqCst) {
            return;
        }
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let _ = self
            .command_tx
            .send(EngineCommand::Shutdown { respond: tx });
        self.request_interrupt();
        if let Ok(mut h) = self.engine_thread_handle.lock() {
            let _ = h.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_retry_consumes_buffered_success_after_engine_thread_exits() {
        common::ensure_com_initialized().unwrap();
        let client = DebugClient::new(dbgeng::create_client().unwrap());
        let interrupt = client.query_control().unwrap().interrupt_handle();
        let (cmd_tx, cmd_rx) = mpsc::channel::<EngineCommand>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let thread_handle = std::thread::spawn(move || {
            if let Ok(EngineCommand::Shutdown { respond }) = cmd_rx.recv() {
                let _ = release_rx.recv();
                let _ = respond.send(Ok(()));
            }
        });

        let session = DebugSession {
            id: "shutdown-retry-test".into(),
            target_type: "process".into(),
            target: "test.exe".into(),
            command_tx: cmd_tx,
            engine_thread_handle: Mutex::new(Some(thread_handle)),
            detached: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            interrupt,
            shutdown_state: tokio::sync::Mutex::new(None),
            shutdown_result: Mutex::new(None),
            kernel_execution: None,
        };

        {
            let first = session.shutdown();
            tokio::pin!(first);
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), &mut first).await;
        }

        let _ = release_tx.send(());
        loop {
            let done = session
                .engine_thread_handle
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(|h| h.is_finished());
            if done {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        assert!(session.shutdown().await.is_ok());
        assert!(session.detached.load(Ordering::SeqCst));
        assert!(session.shutdown().await.is_ok());
    }
}
