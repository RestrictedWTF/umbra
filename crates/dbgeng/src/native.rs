use crate::{
    DebugClient, DebugControl, DebugDataSpaces, DebugRegisters, DebugSymbols, DebugSystemObjects,
};
use common::{DebugError, Result};
use models::native::BreakpointKind;
use windows::core::{ComInterface, PCSTR, PCWSTR};
use windows::Win32::System::Diagnostics::Debug::Extensions::*;
use windows::Win32::System::Memory::MEMORY_BASIC_INFORMATION64;

fn wide(value: &str) -> Result<Vec<u16>> {
    if value.contains('\0') || value.encode_utf16().count() > 32767 {
        return Err(DebugError::InvalidParameter {
            message: "string contains NUL or exceeds 32767 UTF-16 units".into(),
        });
    }
    Ok(value.encode_utf16().chain(Some(0)).collect())
}

fn decode_wide(buffer: &[u16]) -> String {
    String::from_utf16_lossy(&buffer[..buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len())])
}

impl DebugClient {
    pub fn launch(&self, command_line: &str, directory: Option<&str>) -> Result<()> {
        let mut command = wide(command_line)?;
        let directory = directory.map(wide).transpose()?;
        let options = DEBUG_CREATE_PROCESS_OPTIONS {
            CreateFlags: 0x00000002 | 0x08000000,
            ..Default::default()
        };
        let client = self.0.cast::<IDebugClient5>()?;
        unsafe {
            client.CreateProcessAndAttach2Wide(
                0,
                PCWSTR(command.as_mut_ptr()),
                &options as *const _ as _,
                std::mem::size_of_val(&options) as u32,
                directory
                    .as_ref()
                    .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr())),
                PCWSTR::null(),
                0,
                0,
            )?;
        }
        Ok(())
    }

    pub fn terminate_current_process(&self) -> Result<()> {
        unsafe {
            self.0.cast::<IDebugClient2>()?.TerminateCurrentProcess()?;
        }
        Ok(())
    }

    pub fn open_dump_file_wide(&self, path: &str) -> Result<()> {
        let path = wide(path)?;
        unsafe {
            self.0
                .cast::<IDebugClient4>()?
                .OpenDumpFileWide(PCWSTR(path.as_ptr()), 0)?;
        }
        Ok(())
    }

    pub fn write_dump(&self, path: &str, full: bool) -> Result<()> {
        let path = wide(path)?;
        unsafe {
            self.0.cast::<IDebugClient4>()?.WriteDumpFileWide(
                PCWSTR(path.as_ptr()),
                0,
                DEBUG_DUMP_SMALL,
                if full {
                    DEBUG_FORMAT_USER_SMALL_FULL_MEMORY
                } else {
                    0
                },
                PCWSTR::null(),
            )?;
        }
        Ok(())
    }
}

impl DebugControl {
    pub fn return_offset(&self) -> Result<u64> {
        unsafe { Ok(self.0.GetReturnOffset()?) }
    }

    pub fn create_native_breakpoint(
        &self,
        address: Option<u64>,
        expression: Option<&str>,
        kind: BreakpointKind,
        data_size: Option<u32>,
        pass_count: u32,
        one_shot: bool,
    ) -> Result<u32> {
        unsafe {
            let bp = self.0.AddBreakpoint(
                if matches!(kind, BreakpointKind::Code) {
                    DEBUG_BREAKPOINT_CODE
                } else {
                    DEBUG_BREAKPOINT_DATA
                },
                u32::MAX,
            )?;
            let result = (|| -> Result<u32> {
                if let Some(address) = address {
                    bp.SetOffset(address)?;
                }
                if let Some(expression) = expression {
                    let expression = wide(expression)?;
                    bp.cast::<IDebugBreakpoint2>()?
                        .SetOffsetExpressionWide(PCWSTR(expression.as_ptr()))?;
                }
                if !matches!(kind, BreakpointKind::Code) {
                    let access = match kind {
                        BreakpointKind::Write => DEBUG_BREAK_WRITE,
                        BreakpointKind::ReadWrite => DEBUG_BREAK_READ | DEBUG_BREAK_WRITE,
                        BreakpointKind::Execute => DEBUG_BREAK_EXECUTE,
                        BreakpointKind::Code => 0,
                    };
                    bp.SetDataParameters(data_size.unwrap_or(1), access)?;
                }
                bp.SetPassCount(pass_count)?;
                bp.AddFlags(
                    DEBUG_BREAKPOINT_ENABLED
                        | if one_shot {
                            DEBUG_BREAKPOINT_ONE_SHOT
                        } else {
                            0
                        },
                )?;
                Ok(bp.GetId()?)
            })();
            if result.is_err() {
                let cleanup = self.0.RemoveBreakpoint(&bp);
                std::mem::forget(bp);
                if let Err(cleanup) = cleanup {
                    return Err(DebugError::Target {
                        message: format!(
                            "breakpoint setup failed: {}; cleanup failed: {}",
                            result.unwrap_err(),
                            cleanup
                        ),
                    });
                }
            }
            result
        }
    }

    pub fn update_native_breakpoint(
        &self,
        id: u32,
        enabled: Option<bool>,
        pass_count: Option<u32>,
    ) -> Result<()> {
        unsafe {
            let bp = self.0.GetBreakpointById(id)?;
            if let Some(count) = pass_count {
                bp.SetPassCount(count)?;
            }
            if let Some(enabled) = enabled {
                if enabled {
                    bp.AddFlags(DEBUG_BREAKPOINT_ENABLED)?;
                } else {
                    bp.RemoveFlags(DEBUG_BREAKPOINT_ENABLED)?;
                }
            }
        }
        Ok(())
    }
}

impl DebugDataSpaces {
    pub fn query_virtual(&self, address: u64) -> Result<MEMORY_BASIC_INFORMATION64> {
        #[repr(align(16))]
        struct AlignedRegion(MEMORY_BASIC_INFORMATION64);
        let mut region = AlignedRegion(MEMORY_BASIC_INFORMATION64::default());
        unsafe {
            self.0
                .cast::<IDebugDataSpaces2>()?
                .QueryVirtual(address, &mut region.0)?;
        }
        Ok(region.0)
    }
}

impl DebugRegisters {
    pub fn read_integer(&self, name: &str) -> Result<u64> {
        let name = std::ffi::CString::new(name).map_err(|e| DebugError::InvalidParameter {
            message: e.to_string(),
        })?;
        unsafe {
            let index = self.0.GetIndexByName(PCSTR(name.as_ptr() as _))?;
            let (_, description) = self.get_description(index)?;
            let size = match description.Type {
                DEBUG_VALUE_INT8 => 1,
                DEBUG_VALUE_INT16 => 2,
                DEBUG_VALUE_INT32 => 4,
                DEBUG_VALUE_INT64 => 8,
                _ => {
                    return Err(DebugError::NotSupported {
                        message: "condition requires an integer register".into(),
                    })
                }
            };
            let mut value = DEBUG_VALUE::default();
            self.0.GetValue(index, &mut value)?;
            let mut bytes = [0u8; 8];
            bytes[..size].copy_from_slice(&value.Anonymous.RawBytes[..size]);
            Ok(u64::from_le_bytes(bytes))
        }
    }

    pub fn write_integer(&self, name: &str, value: u64) -> Result<()> {
        let name = std::ffi::CString::new(name).map_err(|e| DebugError::InvalidParameter {
            message: e.to_string(),
        })?;
        unsafe {
            let index = self.0.GetIndexByName(PCSTR(name.as_ptr() as _))?;
            let (_, description) = self.get_description(index)?;
            let bits = match description.Type {
                DEBUG_VALUE_INT8 => 8,
                DEBUG_VALUE_INT16 => 16,
                DEBUG_VALUE_INT32 => 32,
                DEBUG_VALUE_INT64 => 64,
                _ => {
                    return Err(DebugError::NotSupported {
                        message: "register_write supports integer registers only".into(),
                    })
                }
            };
            if bits != 64 && value >= (1u64 << bits) {
                return Err(DebugError::InvalidParameter {
                    message: format!("value does not fit the {}-bit register", bits),
                });
            }
            let mut debug_value = DEBUG_VALUE {
                Type: description.Type,
                ..Default::default()
            };
            debug_value.Anonymous.RawBytes[..8].copy_from_slice(&value.to_le_bytes());
            self.0.SetValue(index, &debug_value)?;
        }
        Ok(())
    }
}

impl DebugSystemObjects {
    pub fn select_thread_system_id(&self, tid: u32) -> Result<()> {
        unsafe {
            self.0
                .SetCurrentThreadId(self.0.GetThreadIdBySystemId(tid)?)?;
        }
        Ok(())
    }
    pub fn select_process_system_id(&self, pid: u32) -> Result<()> {
        unsafe {
            self.0
                .SetCurrentProcessId(self.0.GetProcessIdBySystemId(pid)?)?;
        }
        Ok(())
    }
}

impl DebugSymbols {
    pub fn symbol_path_wide(&self, path: Option<&str>) -> Result<String> {
        let symbols = self.0.cast::<IDebugSymbols3>()?;
        unsafe {
            if let Some(path) = path {
                let path = wide(path)?;
                symbols.SetSymbolPathWide(PCWSTR(path.as_ptr()))?;
            }
            let mut buffer = vec![0u16; 32768];
            let mut needed = 0;
            symbols.GetSymbolPathWide(Some(&mut buffer), Some(&mut needed))?;
            if needed as usize > buffer.len() {
                return Err(DebugError::Target {
                    message: "symbol path exceeds 32767 UTF-16 units".into(),
                });
            }
            Ok(decode_wide(&buffer))
        }
    }

    pub fn symbol_at_wide(&self, address: u64) -> Result<(String, u64)> {
        let mut buffer = vec![0u16; 32768];
        let mut needed = 0;
        let mut displacement = 0;
        unsafe {
            self.0.cast::<IDebugSymbols3>()?.GetNameByOffsetWide(
                address,
                Some(&mut buffer),
                Some(&mut needed),
                Some(&mut displacement),
            )?;
        }
        if needed as usize > buffer.len() {
            return Err(DebugError::Target {
                message: "symbol name exceeds 32767 UTF-16 units".into(),
            });
        }
        Ok((decode_wide(&buffer), displacement))
    }

    pub fn reload_wide(&self, module: &str) -> Result<()> {
        let module = wide(module)?;
        unsafe {
            self.0
                .cast::<IDebugSymbols3>()?
                .ReloadWide(PCWSTR(module.as_ptr()))?;
        }
        Ok(())
    }
}

impl DebugControl {
    pub fn exception_filters(&self) -> Result<Vec<DEBUG_EXCEPTION_FILTER_PARAMETERS>> {
        unsafe {
            let mut events = 0;
            let mut exceptions = 0;
            let mut arbitrary = 0;
            self.0
                .GetNumberEventFilters(&mut events, &mut exceptions, &mut arbitrary)?;
            let count = exceptions
                .checked_add(arbitrary)
                .filter(|&count| count <= 4096)
                .ok_or_else(|| DebugError::Target {
                    message: "exception filter count exceeds 4096".into(),
                })?;
            let mut filters = vec![DEBUG_EXCEPTION_FILTER_PARAMETERS::default(); count as usize];
            if count != 0 {
                self.0
                    .GetExceptionFilterParameters(count, None, events, filters.as_mut_ptr())?;
            }
            Ok(filters)
        }
    }

    pub fn set_exception_filter(&self, code: u32, execution: u32, continuation: u32) -> Result<()> {
        let filter = DEBUG_EXCEPTION_FILTER_PARAMETERS {
            ExceptionCode: code,
            ExecutionOption: execution,
            ContinueOption: continuation,
            ..Default::default()
        };
        unsafe {
            self.0.SetExceptionFilterParameters(&[filter])?;
        }
        Ok(())
    }

    pub fn last_event(&self) -> Result<(u32, u32, u32, Vec<u8>, String)> {
        let mut event_type = 0;
        let mut process = 0;
        let mut thread = 0;
        let mut extra = vec![0u8; 4096];
        let mut extra_used = 0;
        let mut description = vec![0u8; 4096];
        let mut description_used = 0;
        unsafe {
            self.0.GetLastEventInformation(
                &mut event_type,
                &mut process,
                &mut thread,
                Some(extra.as_mut_ptr() as _),
                extra.len() as u32,
                Some(&mut extra_used),
                Some(&mut description),
                Some(&mut description_used),
            )?;
        }
        if extra_used as usize > extra.len() || description_used as usize > description.len() {
            return Err(DebugError::Target {
                message: "last event exceeds bounded information buffer".into(),
            });
        }
        extra.truncate(extra_used as usize);
        description.truncate(description_used as usize);
        let length = description
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(description.len());
        let description = String::from_utf8_lossy(&description[..length]).into_owned();
        Ok((event_type, process, thread, extra, description))
    }
}
