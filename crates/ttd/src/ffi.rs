use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::sync::OnceLock;

use base64::Engine as _;
use common::{DebugError, Result};
use sha2::{Digest, Sha256};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::csts;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Position {
    pub major: u64,
    pub minor: u64,
}

type ProcInitiate = unsafe extern "C" fn(seed: *const c_char, b64rand_out: *mut u8) -> u32;
type ProcCreate = unsafe extern "C" fn(
    handshake: *const c_char,
    engine_out: *mut *mut c_void,
    guid: *mut u8,
) -> u32;

const IDX_ENGINE_GET_FIRST_POSITION: usize = 4;
const IDX_ENGINE_GET_LAST_POSITION: usize = 5;
const IDX_ENGINE_NEW_CURSOR: usize = 42;
const IDX_ENGINE_INITIALIZE: usize = 51;
const IDX_CURSOR_GET_POSITION: usize = 10;
const IDX_CURSOR_SET_POSITION: usize = 37;

unsafe fn vslot(obj: *mut c_void, index: usize) -> *const c_void {
    let vtbl = *(obj as *const *const c_void);
    *((vtbl as *const *const c_void).add(index))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn not_supported(msg: impl Into<String>) -> DebugError {
    DebugError::NotSupported {
        message: msg.into(),
    }
}

fn build_handshake_input(seed: &[u8; 48]) -> Vec<u8> {
    fn append_cstr(dst: &mut Vec<u8>, arr: &[u8], off: usize, maxlen: usize) {
        if off >= arr.len() {
            return;
        }
        let end = (off + maxlen).min(arr.len());
        for &b in &arr[off..end] {
            if b == 0 {
                break;
            }
            dst.push(b);
        }
    }

    let mut dest = Vec::new();
    for &b in seed.iter().take(0x2F) {
        if b == 0 {
            break;
        }
        dest.push(b);
    }
    for i in 0..2 {
        let idx = ((seed[i] as i64 - 48) as u64 % 0x11) as usize * 0x66;
        append_cstr(&mut dest, &csts::ASCOPEOFLICENSE, idx, 0x65);
    }
    let idx = ((seed[2] as i64 - 48) as u64 % 0x0B) as usize * 79;
    append_cstr(&mut dest, &csts::AVYHVAX4GUKZ8WV, idx, 0x4E);
    dest
}

static TTD_PROCS: OnceLock<(ProcInitiate, ProcCreate)> = OnceLock::new();

unsafe fn load_ttd_procs() -> Result<(ProcInitiate, ProcCreate)> {
    if let Some(procs) = TTD_PROCS.get() {
        return Ok(*procs);
    }
    let _ = LoadLibraryW(PCWSTR(to_wide_nul("TTDReplayCPU.dll").as_ptr()));
    let module = LoadLibraryW(PCWSTR(to_wide_nul("TTDReplay.dll").as_ptr())).map_err(|e| {
        not_supported(format!(
            "TTDReplay.dll could not be loaded ({e}). Install the WinDbg/TTD components."
        ))
    })?;

    let initiate = GetProcAddress(
        module,
        PCSTR(c"InitiateReplayEngineHandshake".as_ptr() as *const u8),
    )
    .ok_or_else(|| not_supported("InitiateReplayEngineHandshake export not found"))?;
    let create = GetProcAddress(
        module,
        PCSTR(c"CreateReplayEngineWithHandshake".as_ptr() as *const u8),
    )
    .ok_or_else(|| not_supported("CreateReplayEngineWithHandshake export not found"))?;
    let procs: (ProcInitiate, ProcCreate) =
        (std::mem::transmute(initiate), std::mem::transmute(create));
    let _ = TTD_PROCS.set(procs);
    Ok(procs)
}

unsafe fn create_engine() -> Result<*mut c_void> {
    let (initiate, create) = load_ttd_procs()?;

    let mut seed = [0u8; 48];
    let dbgeng = CString::new("DbgEng").unwrap();
    let rc = initiate(dbgeng.as_ptr(), seed.as_mut_ptr());
    if rc != 0 {
        return Err(not_supported(format!(
            "InitiateReplayEngineHandshake failed (rc={rc}); cannot derive the license handshake"
        )));
    }

    let input = build_handshake_input(&seed);
    let mut hasher = Sha256::new();
    hasher.update(&input);
    let digest = hasher.finalize();
    let token = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    let token = CString::new(token)
        .map_err(|e| not_supported(format!("handshake token contained NUL: {e}")))?;

    let mut engine: *mut c_void = std::ptr::null_mut();
    let mut guid = csts::VERSION_GUID;
    let rc = create(token.as_ptr(), &mut engine, guid.as_mut_ptr());
    if engine.is_null() {
        return Err(not_supported(format!(
            "CreateReplayEngineWithHandshake failed (rc={rc}); the installed TTDReplay.dll \
             version likely does not match the vendored handshake constants"
        )));
    }
    Ok(engine)
}

pub struct TtdTrace {
    engine: *mut c_void,
    cursor: *mut c_void,
}

unsafe impl Send for TtdTrace {}

const IDX_IUNKNOWN_RELEASE: usize = 2;

impl Drop for TtdTrace {
    fn drop(&mut self) {
        unsafe {
            if !self.cursor.is_null() {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(vslot(self.cursor, IDX_IUNKNOWN_RELEASE));
                release(self.cursor);
            }
            if !self.engine.is_null() {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(vslot(self.engine, IDX_IUNKNOWN_RELEASE));
                release(self.engine);
            }
        }
    }
}

impl TtdTrace {
    pub fn open(trace_path: &str) -> Result<Self> {
        unsafe {
            let engine = create_engine()?;

            let path = to_wide_nul(trace_path);
            let initialize: unsafe extern "system" fn(*mut c_void, *const u16) -> bool =
                std::mem::transmute(vslot(engine, IDX_ENGINE_INITIALIZE));
            if !initialize(engine, path.as_ptr()) {
                return Err(not_supported(format!(
                    "ReplayEngine::Initialize failed for trace '{trace_path}'"
                )));
            }

            let new_cursor: unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void =
                std::mem::transmute(vslot(engine, IDX_ENGINE_NEW_CURSOR));
            let cursor = new_cursor(engine, csts::GUID_CURSOR.as_ptr());
            if cursor.is_null() {
                return Err(not_supported("ReplayEngine::NewCursor returned null"));
            }

            let trace = TtdTrace { engine, cursor };
            let first = trace.first_position();
            trace.set_position(first);
            Ok(trace)
        }
    }

    fn read_position(&self, index: usize) -> Position {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> *const Position =
                std::mem::transmute(vslot(self.engine, index));
            let p = f(self.engine);
            if p.is_null() {
                Position::default()
            } else {
                *p
            }
        }
    }

    pub fn first_position(&self) -> Position {
        self.read_position(IDX_ENGINE_GET_FIRST_POSITION)
    }

    pub fn last_position(&self) -> Position {
        self.read_position(IDX_ENGINE_GET_LAST_POSITION)
    }

    pub fn set_position(&self, pos: Position) {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Position) =
                std::mem::transmute(vslot(self.cursor, IDX_CURSOR_SET_POSITION));
            f(self.cursor, &pos);
        }
    }

    pub fn current_position(&self) -> Position {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32) -> *const Position =
                std::mem::transmute(vslot(self.cursor, IDX_CURSOR_GET_POSITION));
            let p = f(self.cursor, 0);
            if p.is_null() {
                Position::default()
            } else {
                *p
            }
        }
    }
}
