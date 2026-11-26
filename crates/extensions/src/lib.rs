use common::{validate_command_arg, validate_debugger_command, DebugError, Result};
use dbgeng::DebugControl;
use models::ExtensionResult;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    IDebugBreakpoint, IDebugClient, IDebugEventCallbacks, IDebugEventCallbacks_Vtbl,
    IDebugOutputCallbacks, IDebugOutputCallbacks_Impl, DEBUG_EVENT_BREAKPOINT,
    DEBUG_EVENT_EXCEPTION,
};

const DEBUG_EVENT_CREATE_PROCESS: u32 = 0x00000010;
const DEBUG_EVENT_EXIT_PROCESS: u32 = 0x00000020;
const DEBUG_EVENT_LOAD_MODULE: u32 = 0x00000040;
const DEBUG_EVENT_UNLOAD_MODULE: u32 = 0x00000080;
const DEBUG_EVENT_SESSION_STATUS: u32 = 0x00000200;
use serde::Serialize;
use windows::core::{ComInterface, IUnknown_Vtbl, Interface, HRESULT, PCSTR};

#[derive(Debug, Clone, Serialize)]
pub enum DebugEvent {
    Breakpoint {
        #[serde(with = "models::hexfmt")]
        address: u64,
    },
    Exception {
        code: u32,
        first_chance: bool,
    },
    CreateProcess {
        image_name: String,
        #[serde(with = "models::hexfmt")]
        base: u64,
    },
    ExitProcess {
        exit_code: u32,
    },
    LoadModule {
        name: String,
        #[serde(with = "models::hexfmt")]
        base: u64,
    },
    UnloadModule {
        name: String,
        #[serde(with = "models::hexfmt")]
        base: u64,
    },
    SessionStatus {
        status: u32,
    },
    EventsDropped {
        count: u64,
    },
}

pub struct EventReceiver {
    receiver: Receiver<DebugEvent>,
    dropped: Arc<AtomicU64>,
}

impl EventReceiver {
    pub fn try_recv(&self) -> std::result::Result<DebugEvent, TryRecvError> {
        let count = self.dropped.swap(0, Ordering::Relaxed);
        if count != 0 {
            Ok(DebugEvent::EventsDropped { count })
        } else {
            self.receiver.try_recv()
        }
    }
}

struct EventSender {
    sender: SyncSender<DebugEvent>,
    dropped: Arc<AtomicU64>,
}

impl EventSender {
    fn send(&self, event: DebugEvent) {
        if matches!(self.sender.try_send(event), Err(TrySendError::Full(_))) {
            let _ = self
                .dropped
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    Some(count.saturating_add(1))
                });
        }
    }
}

fn event_channel(capacity: usize) -> (EventSender, EventReceiver) {
    let (sender, receiver) = std::sync::mpsc::sync_channel(capacity);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        EventSender {
            sender,
            dropped: Arc::clone(&dropped),
        },
        EventReceiver { receiver, dropped },
    )
}

#[windows::core::implement(IDebugOutputCallbacks)]
struct OutputCallbacks {
    output: Arc<Mutex<String>>,
}

impl OutputCallbacks {
    fn new() -> Self {
        Self {
            output: Arc::new(Mutex::new(String::new())),
        }
    }
}

impl IDebugOutputCallbacks_Impl for OutputCallbacks {
    fn Output(&self, _mask: u32, text: &PCSTR) -> windows::core::Result<()> {
        if !text.0.is_null() {
            unsafe {
                let cstr = std::ffi::CStr::from_ptr(text.0 as *const i8);
                if let Ok(s) = cstr.to_str() {
                    if let Ok(mut output) = self.output.lock() {
                        output.push_str(s);
                    }
                }
            }
        }
        Ok(())
    }
}

const DEBUG_STATUS_NO_CHANGE: u32 = 0;
const DEBUG_STATUS_BREAK: u32 = 6;
const E_NOINTERFACE: i32 = 0x80004002u32 as i32;

#[repr(C)]
struct EventCallbacksObject {
    vtable: *const IDebugEventCallbacks_Vtbl,
    refcount: AtomicU32,
    sender: EventSender,
}

impl EventCallbacksObject {
    fn new(sender: EventSender) -> *mut Self {
        let this = Box::into_raw(Box::new(Self {
            vtable: &Self::VTABLE,
            refcount: AtomicU32::new(1),
            sender,
        }));
        this
    }

    unsafe fn from_this(this: *mut std::ffi::c_void) -> *mut Self {
        this as *mut Self
    }

    fn send(&self, event: DebugEvent) {
        self.sender.send(event);
    }

    unsafe extern "system" fn query_interface(
        this: *mut std::ffi::c_void,
        iid: *const windows::core::GUID,
        interface: *mut *mut std::ffi::c_void,
    ) -> HRESULT {
        let iid = &*iid;
        if *iid == <windows::core::IUnknown as ComInterface>::IID
            || *iid == <IDebugEventCallbacks as ComInterface>::IID
        {
            (*interface) = this;
            Self::add_ref(this);
            HRESULT(0)
        } else {
            (*interface) = std::ptr::null_mut();
            HRESULT(E_NOINTERFACE)
        }
    }

    unsafe extern "system" fn add_ref(this: *mut std::ffi::c_void) -> u32 {
        let this = Self::from_this(this);
        (*this).refcount.fetch_add(1, Ordering::SeqCst) + 1
    }

    unsafe extern "system" fn release(this: *mut std::ffi::c_void) -> u32 {
        let this = Self::from_this(this);
        let remaining = (*this).refcount.fetch_sub(1, Ordering::SeqCst) - 1;
        if remaining == 0 {
            let _ = Box::from_raw(this);
        }
        remaining
    }

    unsafe extern "system" fn get_interest_mask(
        this: *mut std::ffi::c_void,
        mask: *mut u32,
    ) -> HRESULT {
        let this = Self::from_this(this);
        (*mask) = DEBUG_EVENT_BREAKPOINT
            | DEBUG_EVENT_EXCEPTION
            | DEBUG_EVENT_CREATE_PROCESS
            | DEBUG_EVENT_EXIT_PROCESS
            | DEBUG_EVENT_LOAD_MODULE
            | DEBUG_EVENT_UNLOAD_MODULE
            | DEBUG_EVENT_SESSION_STATUS;
        let _ = this;
        HRESULT(0)
    }

    unsafe extern "system" fn breakpoint(
        this: *mut std::ffi::c_void,
        bp: *mut std::ffi::c_void,
    ) -> HRESULT {
        let this = Self::from_this(this);
        let bp = IDebugBreakpoint::from_raw_borrowed(&bp);
        let address = bp.and_then(|b| b.GetOffset().ok()).unwrap_or(0);
        (*this).send(DebugEvent::Breakpoint { address });
        HRESULT(DEBUG_STATUS_BREAK as i32)
    }

    unsafe extern "system" fn exception(
        this: *mut std::ffi::c_void,
        exception: *const windows::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD64,
        firstchance: u32,
    ) -> HRESULT {
        let this = Self::from_this(this);
        let code = if exception.is_null() {
            0
        } else {
            (*exception).ExceptionCode.0
        };
        let first_chance = firstchance != 0;
        (*this).send(DebugEvent::Exception {
            code: code as u32,
            first_chance,
        });

        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn create_thread(
        this: *mut std::ffi::c_void,
        _handle: u64,
        _dataoffset: u64,
        _startoffset: u64,
    ) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn exit_thread(this: *mut std::ffi::c_void, _exitcode: u32) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn create_process_a(
        this: *mut std::ffi::c_void,
        _imagefilehandle: u64,
        _handle: u64,
        baseoffset: u64,
        _modulesize: u32,
        modulename: windows::core::PCSTR,
        _imagename: windows::core::PCSTR,
        _checksum: u32,
        _timedatestamp: u32,
        _initialthreadhandle: u64,
        _threaddataoffset: u64,
        _startoffset: u64,
    ) -> HRESULT {
        let this = Self::from_this(this);
        let name = if modulename.0.is_null() {
            String::new()
        } else {
            let cstr = std::ffi::CStr::from_ptr(modulename.0 as *const i8);
            cstr.to_str().unwrap_or("").to_string()
        };
        (*this).send(DebugEvent::CreateProcess {
            image_name: name,
            base: baseoffset,
        });
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn exit_process(this: *mut std::ffi::c_void, exitcode: u32) -> HRESULT {
        let this = Self::from_this(this);
        (*this).send(DebugEvent::ExitProcess {
            exit_code: exitcode,
        });
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn load_module(
        this: *mut std::ffi::c_void,
        _imagefilehandle: u64,
        baseoffset: u64,
        _modulesize: u32,
        modulename: windows::core::PCSTR,
        _imagename: windows::core::PCSTR,
        _checksum: u32,
        _timedatestamp: u32,
    ) -> HRESULT {
        let this = Self::from_this(this);
        let name = if modulename.0.is_null() {
            String::new()
        } else {
            let cstr = std::ffi::CStr::from_ptr(modulename.0 as *const i8);
            cstr.to_str().unwrap_or("").to_string()
        };
        (*this).send(DebugEvent::LoadModule {
            name,
            base: baseoffset,
        });
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn unload_module(
        this: *mut std::ffi::c_void,
        imagebasename: windows::core::PCSTR,
        baseoffset: u64,
    ) -> HRESULT {
        let this = Self::from_this(this);
        let name = if imagebasename.0.is_null() {
            String::new()
        } else {
            let cstr = std::ffi::CStr::from_ptr(imagebasename.0 as *const i8);
            cstr.to_str().unwrap_or("").to_string()
        };
        (*this).send(DebugEvent::UnloadModule {
            name,
            base: baseoffset,
        });
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn system_error(
        this: *mut std::ffi::c_void,
        _error: u32,
        _level: u32,
    ) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn session_status(this: *mut std::ffi::c_void, status: u32) -> HRESULT {
        let this = Self::from_this(this);
        (*this).send(DebugEvent::SessionStatus { status });
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn change_debuggee_state(
        this: *mut std::ffi::c_void,
        _flags: u32,
        _argument: u64,
    ) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn change_engine_state(
        this: *mut std::ffi::c_void,
        _flags: u32,
        _argument: u64,
    ) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    unsafe extern "system" fn change_symbol_state(
        this: *mut std::ffi::c_void,
        _flags: u32,
        _argument: u64,
    ) -> HRESULT {
        let _ = Self::from_this(this);
        HRESULT(DEBUG_STATUS_NO_CHANGE as i32)
    }

    const VTABLE: IDebugEventCallbacks_Vtbl = IDebugEventCallbacks_Vtbl {
        base__: IUnknown_Vtbl {
            QueryInterface: Self::query_interface,
            AddRef: Self::add_ref,
            Release: Self::release,
        },
        GetInterestMask: Self::get_interest_mask,
        Breakpoint: Self::breakpoint,
        Exception: Self::exception,
        CreateThread: Self::create_thread,
        ExitThread: Self::exit_thread,
        CreateProcessA: Self::create_process_a,
        ExitProcess: Self::exit_process,
        LoadModule: Self::load_module,
        UnloadModule: Self::unload_module,
        SystemError: Self::system_error,
        SessionStatus: Self::session_status,
        ChangeDebuggeeState: Self::change_debuggee_state,
        ChangeEngineState: Self::change_engine_state,
        ChangeSymbolState: Self::change_symbol_state,
    };
}

pub fn register_event_callbacks(
    client: &IDebugClient,
) -> Result<std::sync::mpsc::Receiver<DebugEvent>> {
    Ok(register_event_callbacks_with_loss(client)?.receiver)
}

pub fn register_event_callbacks_with_loss(client: &IDebugClient) -> Result<EventReceiver> {
    let (tx, rx) = event_channel(4096);
    let raw = EventCallbacksObject::new(tx);
    unsafe {
        let dbgeng_callbacks: IDebugEventCallbacks = std::mem::transmute(raw);
        client
            .SetEventCallbacks(&dbgeng_callbacks)
            .map_err(|e| DebugError::Com {
                message: format!("SetEventCallbacks: {}", e),
            })?;
        drop(dbgeng_callbacks);
    }
    Ok(rx)
}

fn command_succeeded(output: &str) -> bool {
    const FAILURE_MARKERS: &[&str] = &[
        "^ Syntax error",
        "^ Bad ",
        "^ No ",
        "^ Range error",
        "^ Operand",
        "^ Extra character",
        "^ Memory access error",
        "^ Symbol not found",
        "^ Illegal",
        "^ Numeric expression",
        "Couldn't resolve error",
        "Unable to load image",
        "Unable to find module",
        "Win32 error",
    ];
    !FAILURE_MARKERS.iter().any(|m| output.contains(m))
}

pub fn load_extension(control: &DebugControl, path: &str) -> Result<ExtensionResult> {
    let safe_path = validate_command_arg(path)?;
    let command = format!(".load \"{}\"", safe_path);

    let callbacks = OutputCallbacks::new();
    let output = callbacks.output.clone();
    let dbgeng_callbacks: IDebugOutputCallbacks = callbacks.into();

    let client = control
        .0
        .cast::<IDebugClient>()
        .map_err(|e| DebugError::Com {
            message: format!("cast to IDebugClient: {}", e),
        })?;

    unsafe {
        client
            .SetOutputCallbacks(&dbgeng_callbacks)
            .map_err(|e| DebugError::Com {
                message: format!("SetOutputCallbacks: {}", e),
            })?;
    }

    let result = control.execute(0, &command, 0);

    unsafe {
        let _ = client.SetOutputCallbacks(None::<&IDebugOutputCallbacks>);
    }

    let captured = output.lock().map(|s| s.clone()).unwrap_or_default();

    result?;
    let success = command_succeeded(&captured);
    Ok(ExtensionResult {
        output: captured,
        success,
    })
}

pub fn invoke_command(control: &DebugControl, command: &str) -> Result<ExtensionResult> {
    let safe_command = validate_debugger_command(command)?;

    let callbacks = OutputCallbacks::new();
    let output = callbacks.output.clone();
    let dbgeng_callbacks: IDebugOutputCallbacks = callbacks.into();

    let client = control
        .0
        .cast::<IDebugClient>()
        .map_err(|e| DebugError::Com {
            message: format!("cast to IDebugClient: {}", e),
        })?;

    unsafe {
        client
            .SetOutputCallbacks(&dbgeng_callbacks)
            .map_err(|e| DebugError::Com {
                message: format!("SetOutputCallbacks: {}", e),
            })?;
    }

    let result = control.execute(0, &safe_command, 0);

    unsafe {
        let _ = client.SetOutputCallbacks(None::<&IDebugOutputCallbacks>);
    }

    let captured = output.lock().map(|s| s.clone()).unwrap_or_default();

    result?;
    let success = command_succeeded(&captured);
    Ok(ExtensionResult {
        output: captured,
        success,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_fields_keep_full_precision_in_event_json() {
        let address = 0xffff_f804_5ae0_ff80;
        for (event, variant, field) in [
            (DebugEvent::Breakpoint { address }, "Breakpoint", "address"),
            (
                DebugEvent::CreateProcess {
                    image_name: String::new(),
                    base: address,
                },
                "CreateProcess",
                "base",
            ),
            (
                DebugEvent::LoadModule {
                    name: String::new(),
                    base: address,
                },
                "LoadModule",
                "base",
            ),
            (
                DebugEvent::UnloadModule {
                    name: String::new(),
                    base: address,
                },
                "UnloadModule",
                "base",
            ),
        ] {
            let value = serde_json::to_value(event).unwrap();
            assert_eq!(value[variant][field], "0xfffff8045ae0ff80");
        }
    }

    #[test]
    fn breakpoint_callback_requests_a_stop_and_reports_event() {
        let (sender, receiver) = event_channel(1);
        let raw = EventCallbacksObject::new(sender);
        let status = unsafe { EventCallbacksObject::breakpoint(raw.cast(), std::ptr::null_mut()) };
        assert_eq!(status.0, DEBUG_STATUS_BREAK as i32);
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::Breakpoint { address: 0 })
        ));
        unsafe {
            drop(Box::from_raw(raw));
        }
    }

    #[test]
    fn initial_breakpoint_exception_preserves_engine_filter_decision() {
        let (sender, receiver) = event_channel(1);
        let raw = EventCallbacksObject::new(sender);
        let exception = windows::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD64 {
            ExceptionCode: windows::Win32::Foundation::NTSTATUS(0x80000003u32 as i32),
            ..Default::default()
        };
        let status = unsafe { EventCallbacksObject::exception(raw.cast(), &exception, 1) };
        assert_eq!(status.0, DEBUG_STATUS_NO_CHANGE as i32);
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::Exception {
                code: 0x80000003,
                first_chance: true
            })
        ));
        unsafe {
            drop(Box::from_raw(raw));
        }
    }

    #[test]
    fn reports_all_overflow_without_a_later_event() {
        let (sender, receiver) = event_channel(2);
        for status in 0..5 {
            sender.send(DebugEvent::SessionStatus { status });
        }
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::EventsDropped { count: 3 })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::SessionStatus { status: 0 })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::SessionStatus { status: 1 })
        ));
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn reports_loss_before_disconnect_and_resets_each_report() {
        let (sender, receiver) = event_channel(1);
        sender.send(DebugEvent::SessionStatus { status: 0 });
        sender.send(DebugEvent::SessionStatus { status: 1 });
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::EventsDropped { count: 1 })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::SessionStatus { status: 0 })
        ));
        sender.send(DebugEvent::SessionStatus { status: 2 });
        sender.send(DebugEvent::SessionStatus { status: 3 });
        drop(sender);
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::EventsDropped { count: 1 })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(DebugEvent::SessionStatus { status: 2 })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
    }
}
