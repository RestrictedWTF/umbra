use common::{DebugError, Result};
use windows::core::{Interface, PCSTR};
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugControl;

#[derive(Clone)]
pub struct DebugControl(pub IDebugControl);

impl DebugControl {
    pub fn new(ptr: IDebugControl) -> Self {
        Self(ptr)
    }

    pub fn set_interrupt(&self, flags: u32) -> Result<()> {
        unsafe {
            self.0.SetInterrupt(flags).map_err(|e| DebugError::Com {
                message: format!("SetInterrupt: {}", e),
            })
        }
    }

    pub fn set_execution_status(&self, status: u32) -> Result<()> {
        unsafe {
            self.0
                .SetExecutionStatus(status)
                .map_err(|e| DebugError::Com {
                    message: format!("SetExecutionStatus: {}", e),
                })
        }
    }

    pub fn get_execution_status(&self) -> Result<u32> {
        unsafe {
            self.0.GetExecutionStatus().map_err(|e| DebugError::Com {
                message: format!("GetExecutionStatus: {}", e),
            })
        }
    }

    pub fn add_engine_options(&self, options: u32) -> Result<()> {
        unsafe {
            self.0
                .AddEngineOptions(options)
                .map_err(|e| DebugError::Com {
                    message: format!("AddEngineOptions: {}", e),
                })
        }
    }

    pub fn remove_engine_options(&self, options: u32) -> Result<()> {
        unsafe {
            self.0
                .RemoveEngineOptions(options)
                .map_err(|e| DebugError::Com {
                    message: format!("RemoveEngineOptions: {}", e),
                })
        }
    }

    pub fn wait_for_event(&self, flags: u32, timeout: u32) -> Result<()> {
        let result = unsafe {
            (Interface::vtable(&self.0).WaitForEvent)(Interface::as_raw(&self.0), flags, timeout)
        };
        match result.0 {
            0 => Ok(()),
            1 => Err(DebugError::Timeout),
            _ => result.ok().map_err(|error| DebugError::Com {
                message: format!("WaitForEvent: {}", error),
            }),
        }
    }

    pub fn interrupt_handle(&self) -> DebugInterrupt {
        DebugInterrupt(self.0.clone())
    }

    pub fn wait_for_bounded_event(&self, timeout_ms: u32) -> Result<()> {
        self.wait_with_watchdog(timeout_ms, false)
    }

    pub fn break_and_wait(&self, timeout_ms: u32) -> Result<()> {
        self.wait_with_watchdog(timeout_ms, true)
    }

    fn wait_with_watchdog(&self, timeout_ms: u32, request_break: bool) -> Result<()> {
        if timeout_ms == 0 || timeout_ms > 60_000 {
            return Err(DebugError::InvalidParameter {
                message: "wait timeout must be between 1 and 60000 milliseconds".into(),
            });
        }
        let interrupt = self.interrupt_handle();
        let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
        let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watchdog_timed_out = timed_out.clone();
        let watchdog = std::thread::spawn(move || -> Result<()> {
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
            if request_break {
                match cancel_rx.recv_timeout(std::time::Duration::from_millis(1)) {
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        interrupt.request_active()?
                    }
                    _ => return Ok(()),
                }
            }
            if matches!(
                cancel_rx
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                watchdog_timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                interrupt.request_exit()?;
            }
            Ok(())
        });
        let result = self.wait_for_event(0, u32::MAX);
        let _ = cancel_tx.send(());
        watchdog.join().map_err(|_| DebugError::Com {
            message: "event wait watchdog panicked".into(),
        })??;
        if timed_out.load(std::sync::atomic::Ordering::SeqCst) && result.is_err() {
            Err(DebugError::Timeout)
        } else {
            result
        }
    }

    pub fn execute(&self, output: u32, command: &str, flags: u32) -> Result<()> {
        unsafe {
            let cstr =
                std::ffi::CString::new(command).map_err(|e| DebugError::InvalidParameter {
                    message: e.to_string(),
                })?;
            let pcstr = PCSTR::from_raw(cstr.as_ptr() as *const u8);
            self.0
                .Execute(output, pcstr, flags)
                .map_err(|e| DebugError::Com {
                    message: format!("Execute: {}", e),
                })
        }
    }

    fn get_number_breakpoints(&self) -> Result<u32> {
        unsafe {
            self.0.GetNumberBreakpoints().map_err(|e| DebugError::Com {
                message: format!("GetNumberBreakpoints: {}", e),
            })
        }
    }

    unsafe fn remove_breakpoint_internal(
        &self,
        bp: windows::Win32::System::Diagnostics::Debug::Extensions::IDebugBreakpoint,
    ) -> Result<()> {
        let result = self.0.RemoveBreakpoint(&bp).map_err(|e| DebugError::Com {
            message: format!("RemoveBreakpoint: {}", e),
        });
        std::mem::forget(bp);
        result
    }

    pub fn add_breakpoint(&self, address: u64) -> Result<u32> {
        unsafe {
            let bp = self
                .0
                .AddBreakpoint(0, 0xffffffff)
                .map_err(|e| DebugError::Com {
                    message: format!("AddBreakpoint: {}", e),
                })?;
            if let Err(e) = bp.SetOffset(address) {
                let _ = self.remove_breakpoint_internal(bp);
                return Err(DebugError::Com {
                    message: format!("SetOffset: {}", e),
                });
            }
            if let Err(e) = bp.AddFlags(
                windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_BREAKPOINT_ENABLED,
            ) {
                let _ = self.remove_breakpoint_internal(bp);
                return Err(DebugError::Com {
                    message: format!("AddFlags: {}", e),
                });
            }
            let id = bp.GetId().map_err(|e| {
                let _ = self.remove_breakpoint_internal(bp);
                DebugError::Com {
                    message: format!("GetId: {}", e),
                }
            })?;
            Ok(id)
        }
    }

    pub fn remove_breakpoint(&self, id: u32) -> Result<()> {
        unsafe {
            let bp = self.0.GetBreakpointById(id).map_err(|e| DebugError::Com {
                message: format!("GetBreakpointById: {}", e),
            })?;
            self.remove_breakpoint_internal(bp)
        }
    }

    pub fn list_breakpoints(&self) -> Result<Vec<models::BreakpointInfo>> {
        unsafe {
            let count = self.get_number_breakpoints()?;
            if count == 0 {
                return Ok(vec![]);
            }
            let mut params = vec![windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_BREAKPOINT_PARAMETERS::default(); count as usize];
            self.0
                .GetBreakpointParameters(count, None, 0, params.as_mut_ptr())
                .map_err(|e| DebugError::Com {
                    message: format!("GetBreakpointParameters: {}", e),
                })?;

            let mut result = Vec::with_capacity(count as usize);
            for p in params {
                result.push(models::BreakpointInfo {
                    id: p.Id,
                    address: p.Offset,
                    enabled: (p.Flags & windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_BREAKPOINT_ENABLED) != 0,
                    pass_count: p.PassCount,
                    current_pass_count: p.CurrentPassCount,
                    flags: p.Flags,
                });
            }
            Ok(result)
        }
    }

    pub fn get_actual_processor_type(&self) -> Result<u32> {
        unsafe {
            self.0
                .GetActualProcessorType()
                .map_err(|e| DebugError::Com {
                    message: format!("GetActualProcessorType: {}", e),
                })
        }
    }

    pub fn get_stack_trace(
        &self,
        frame_offset: u64,
        stack_offset: u64,
        instruction_offset: u64,
        frames: &mut [windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_STACK_FRAME],
    ) -> Result<u32> {
        unsafe {
            let mut filled: u32 = 0;
            self.0
                .GetStackTrace(
                    frame_offset,
                    stack_offset,
                    instruction_offset,
                    frames,
                    Some(&mut filled),
                )
                .map_err(|e| DebugError::Com {
                    message: format!("GetStackTrace: {}", e),
                })?;
            Ok(filled)
        }
    }
}

#[derive(Clone)]
pub struct DebugInterrupt(IDebugControl);

unsafe impl Send for DebugInterrupt {}
unsafe impl Sync for DebugInterrupt {}

impl DebugInterrupt {
    pub fn request_active(&self) -> Result<()> {
        unsafe {
            self.0.SetInterrupt(
                windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_INTERRUPT_ACTIVE,
            )?;
        }
        Ok(())
    }

    fn request_exit(&self) -> Result<()> {
        unsafe {
            self.0.SetInterrupt(
                windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_INTERRUPT_EXIT,
            )?;
        }
        Ok(())
    }
}
