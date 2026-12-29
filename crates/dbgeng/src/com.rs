use common::{DebugError, Result};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::OnceLock;
use windows::core::{ComInterface, Interface, GUID, HRESULT, PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugClient;
use windows::Win32::System::Diagnostics::Debug::{
    SetThreadErrorMode, SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, THREAD_ERROR_MODE,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};

type CreateClient = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

struct EngineLibrary {
    _module: HMODULE,
    create: CreateClient,
    path: String,
}

static ENGINE: OnceLock<Result<EngineLibrary>> = OnceLock::new();

struct LoaderErrorMode(THREAD_ERROR_MODE);

impl LoaderErrorMode {
    fn suppress_dialogs() -> Result<Self> {
        let mut previous = THREAD_ERROR_MODE::default();
        unsafe {
            SetThreadErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX,
                Some(&mut previous),
            )?;
        }
        Ok(Self(previous))
    }
}

impl Drop for LoaderErrorMode {
    fn drop(&mut self) {
        unsafe {
            let _ = SetThreadErrorMode(self.0, None);
        }
    }
}

fn unavailable(message: impl Into<String>) -> DebugError {
    DebugError::NotSupported {
        message: message.into(),
    }
}

fn configured_path() -> Result<Option<PathBuf>> {
    if let Some(directory) = std::env::var_os("UMBRA_DBGENG_DIR") {
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() {
            return Err(unavailable(
                "UMBRA_DBGENG_DIR must be an absolute Debugging Tools directory",
            ));
        }
        return Ok(Some(directory.join("dbgeng.dll")));
    }
    let executable = std::env::current_exe()?;
    let mut candidates = vec![executable.with_file_name("dbgeng.dll")];
    let architecture = if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "x64"
    };
    for variable in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(directory) = std::env::var_os(variable) {
            candidates.push(
                PathBuf::from(directory)
                    .join("Windows Kits/10/Debuggers")
                    .join(architecture)
                    .join("dbgeng.dll"),
            );
        }
    }
    Ok(candidates.into_iter().find(|path| path.is_file()))
}

fn load_engine() -> Result<EngineLibrary> {
    let _error_mode = LoaderErrorMode::suppress_dialogs()?;
    let path = configured_path()?;
    let module = if let Some(path) = path {
        path.metadata().map_err(|error| unavailable(format!("DbgEng runtime {} is unavailable: {error}", path.display())))?;
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        if wide[..wide.len() - 1].contains(&0) {
            return Err(unavailable("DbgEng runtime path contains NUL"));
        }
        unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }
    } else {
        unsafe { LoadLibraryExW(windows::core::w!("dbgeng.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
    }.map_err(|error| unavailable(format!("Cannot load DbgEng ({error}). Install Debugging Tools for Windows or set UMBRA_DBGENG_DIR.")))?;
    let create = unsafe { GetProcAddress(module, PCSTR(c"DebugCreate".as_ptr().cast())) };
    let Some(create) = create else {
        unsafe {
            let _ = FreeLibrary(module);
        }
        return Err(unavailable(
            "Selected dbgeng.dll does not export DebugCreate",
        ));
    };
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetModuleFileNameW(module, &mut buffer) } as usize;
    if length == 0 || length >= buffer.len() {
        unsafe {
            let _ = FreeLibrary(module);
        }
        return Err(unavailable(
            "Cannot retrieve the loaded DbgEng runtime path",
        ));
    }
    let path = String::from_utf16_lossy(&buffer[..length]);
    Ok(EngineLibrary {
        _module: module,
        create: unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateClient>(create)
        },
        path,
    })
}

fn engine() -> Result<&'static EngineLibrary> {
    ENGINE
        .get_or_init(load_engine)
        .as_ref()
        .map_err(Clone::clone)
}

pub fn runtime_path() -> Result<&'static str> {
    Ok(&engine()?.path)
}

pub fn create_client() -> Result<IDebugClient> {
    let engine = engine()?;
    let mut client = std::ptr::null_mut();
    unsafe {
        (engine.create)(&IDebugClient::IID, &mut client).ok()?;
        if client.is_null() {
            return Err(unavailable("DebugCreate returned a null client"));
        }
        Ok(IDebugClient::from_raw(client))
    }
}
