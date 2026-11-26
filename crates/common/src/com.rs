#[cfg(target_os = "windows")]
use crate::DebugError;
use crate::Result;
#[cfg(target_os = "windows")]
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

#[cfg(target_os = "windows")]
thread_local! {
    static COM_INITIALIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "windows")]
pub fn ensure_com_initialized() -> Result<()> {
    COM_INITIALIZED.with(|initialized| {
        if !initialized.get() {
            unsafe {
                CoInitializeEx(None, COINIT_MULTITHREADED).map_err(|e| {
                    let code = e.code().0;
                    if code == 0x80010106u32 as i32 {
                        DebugError::Com {
                            message: format!(
                                "COM initialized with wrong apartment model on this thread (HRESULT: 0x{:08X}). \
                                 dbgeng requires MTA. A library or runtime may have initialized STA first.",
                                code as u32
                            ),
                        }
                    } else {
                        DebugError::Com {
                            message: e.to_string(),
                        }
                    }
                })?;
            }
            initialized.set(true);
        }
        Ok(())
    })
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_com_initialized() -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn com_uninitialize() {
    COM_INITIALIZED.with(|initialized| {
        if initialized.get() {
            unsafe {
                CoUninitialize();
            }
            initialized.set(false);
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn com_uninitialize() {}
