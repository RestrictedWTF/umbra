use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine as _;
use common::{DebugError, Result};
use sha2::{Digest, Sha256};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

use crate::csts;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Position {
    pub major: u64,
    pub minor: u64,
}

type ReplayExport = unsafe extern "system" fn() -> isize;
type ProcCreateDirect = unsafe extern "C" fn(engine_out: *mut *mut c_void, guid: *const u8) -> u32;
type ProcInitiate = unsafe extern "C" fn(seed: *const c_char, b64rand_out: *mut u8) -> u32;
type ProcCreate = unsafe extern "C" fn(
    handshake: *const c_char,
    engine_out: *mut *mut c_void,
    guid: *mut u8,
) -> u32;

const IDX_ENGINE_GET_FIRST_POSITION: usize = 4;
const IDX_ENGINE_GET_LAST_POSITION: usize = 5;
const IDX_ENGINE_NEW_CURSOR: usize = 42;
const IDX_ENGINE_DESTROY: usize = 50;
const IDX_ENGINE_INITIALIZE: usize = 51;
const IDX_CURSOR_GET_POSITION: usize = 10;
const IDX_CURSOR_SET_POSITION: usize = 37;
const IDX_CURSOR_DESTROY: usize = 55;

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
    for &byte in &seed[..2] {
        let idx = ((byte as i64 - 48) as u64 % 0x11) as usize * 0x66;
        append_cstr(&mut dest, &csts::ASCOPEOFLICENSE, idx, 0x65);
    }
    let idx = ((seed[2] as i64 - 48) as u64 % 0x0B) as usize * 79;
    append_cstr(&mut dest, &csts::AVYHVAX4GUKZ8WV, idx, 0x4E);
    dest
}

#[derive(Copy, Clone)]
struct TtdProcs {
    create_direct: Option<ProcCreateDirect>,
    handshake: Option<(ProcInitiate, ProcCreate)>,
}

static TTD_PROCS: OnceLock<TtdProcs> = OnceLock::new();

fn resolve_ttd_dir() -> Result<Option<PathBuf>> {
    let Some(raw) = std::env::var_os("UMBRA_TTD_DIR") else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let dir = PathBuf::from(raw);
    if !dir.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "UMBRA_TTD_DIR points to missing or invalid directory '{}'",
                dir.display()
            ),
        });
    }
    Ok(Some(dir))
}

unsafe fn load_ttd_procs() -> Result<TtdProcs> {
    if let Some(procs) = TTD_PROCS.get() {
        return Ok(*procs);
    }
    let module = if let Some(dir) = resolve_ttd_dir()? {
        let cpu_path = dir.join("TTDReplayCPU.dll");
        if cpu_path.is_file() {
            let _ = LoadLibraryExW(
                PCWSTR(to_wide_nul(&cpu_path.to_string_lossy()).as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            );
        }
        let replay_path = dir.join("TTDReplay.dll");
        LoadLibraryExW(
            PCWSTR(to_wide_nul(&replay_path.to_string_lossy()).as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
        .map_err(|e| {
            let detail = format!("{e}");
            if detail.contains("0x80070005")
                || detail.contains("Access is denied")
                || dir.to_string_lossy().contains("WindowsApps")
            {
                not_supported(format!(
                    "TTDReplay.dll could not be loaded from '{}' ({detail}). Microsoft Store/MSIX WindowsApps packages restrict direct DLL loading even when elevated; extract TTD-x64.msix from TTD.msixbundle (aka.ms/ttd/download) and point UMBRA_TTD_DIR at the extracted directory.",
                    dir.display()
                ))
            } else {
                not_supported(format!(
                    "TTDReplay.dll could not be loaded from '{}' ({detail}).",
                    dir.display()
                ))
            }
        })?
    } else {
        let _ = LoadLibraryW(PCWSTR(to_wide_nul("TTDReplayCPU.dll").as_ptr()));
        LoadLibraryW(PCWSTR(to_wide_nul("TTDReplay.dll").as_ptr())).map_err(|e| {
            not_supported(format!(
                "TTDReplay.dll could not be loaded ({e}). Set UMBRA_TTD_DIR or add extracted TTD binaries to PATH."
            ))
        })?
    };

    let create_direct = GetProcAddress(module, PCSTR(c"CreateReplayEngine".as_ptr() as *const u8))
        .map(|f| std::mem::transmute::<ReplayExport, ProcCreateDirect>(f));

    let initiate = GetProcAddress(
        module,
        PCSTR(c"InitiateReplayEngineHandshake".as_ptr() as *const u8),
    );
    let create_hs = GetProcAddress(
        module,
        PCSTR(c"CreateReplayEngineWithHandshake".as_ptr() as *const u8),
    );
    let handshake = match (initiate, create_hs) {
        (Some(i), Some(c)) => Some((
            std::mem::transmute::<ReplayExport, ProcInitiate>(i),
            std::mem::transmute::<ReplayExport, ProcCreate>(c),
        )),
        _ => None,
    };

    if create_direct.is_none() && handshake.is_none() {
        return Err(not_supported(
            "TTDReplay.dll is missing CreateReplayEngine and handshake factory exports",
        ));
    }

    let procs = TtdProcs {
        create_direct,
        handshake,
    };
    let _ = TTD_PROCS.set(procs);
    Ok(procs)
}

unsafe fn create_engine() -> Result<*mut c_void> {
    let procs = load_ttd_procs()?;

    if let Some(create_direct) = procs.create_direct {
        let mut engine: *mut c_void = std::ptr::null_mut();
        let rc = create_direct(&mut engine, csts::VERSION_GUID.as_ptr());
        if !engine.is_null() {
            return Ok(engine);
        }
        if procs.handshake.is_none() {
            return Err(not_supported(format!(
                "CreateReplayEngine failed (rc={rc}) for TTDReplay.dll"
            )));
        }
    }

    let (initiate, create) = procs
        .handshake
        .ok_or_else(|| not_supported("CreateReplayEngineWithHandshake export not found"))?;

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

struct DestroyGuard {
    ptr: *mut c_void,
    destroy_idx: usize,
}

impl DestroyGuard {
    fn new(ptr: *mut c_void, destroy_idx: usize) -> Self {
        Self { ptr, destroy_idx }
    }

    fn take(mut self) -> *mut c_void {
        let ptr = self.ptr;
        self.ptr = std::ptr::null_mut();
        ptr
    }
}

impl Drop for DestroyGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let destroy: unsafe extern "system" fn(*mut c_void) =
                    std::mem::transmute(vslot(self.ptr, self.destroy_idx));
                destroy(self.ptr);
            }
        }
    }
}

impl Drop for TtdTrace {
    fn drop(&mut self) {
        unsafe {
            if !self.cursor.is_null() {
                let destroy: unsafe extern "system" fn(*mut c_void) =
                    std::mem::transmute(vslot(self.cursor, IDX_CURSOR_DESTROY));
                destroy(self.cursor);
            }
            if !self.engine.is_null() {
                let destroy: unsafe extern "system" fn(*mut c_void) =
                    std::mem::transmute(vslot(self.engine, IDX_ENGINE_DESTROY));
                destroy(self.engine);
            }
        }
    }
}

impl TtdTrace {
    pub fn open(trace_path: &str) -> Result<Self> {
        let trimmed = trace_path.trim();
        if trimmed.is_empty() || trace_path.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "trace_path must be non-empty without NUL".into(),
            });
        }
        if !Path::new(trace_path).is_file() {
            return Err(DebugError::InvalidParameter {
                message: format!("TTD trace file not found: {trace_path}"),
            });
        }
        unsafe {
            let engine_guard = DestroyGuard::new(create_engine()?, IDX_ENGINE_DESTROY);

            let path = to_wide_nul(trace_path);
            let initialize: unsafe extern "system" fn(*mut c_void, *const u16) -> bool =
                std::mem::transmute(vslot(engine_guard.ptr, IDX_ENGINE_INITIALIZE));
            if !initialize(engine_guard.ptr, path.as_ptr()) {
                return Err(not_supported(format!(
                    "ReplayEngine::Initialize failed for trace '{trace_path}'"
                )));
            }

            let new_cursor: unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void =
                std::mem::transmute(vslot(engine_guard.ptr, IDX_ENGINE_NEW_CURSOR));
            let cursor = new_cursor(engine_guard.ptr, csts::GUID_CURSOR.as_ptr());
            if cursor.is_null() {
                return Err(not_supported("ReplayEngine::NewCursor returned null"));
            }
            let cursor_guard = DestroyGuard::new(cursor, IDX_CURSOR_DESTROY);

            let trace = TtdTrace {
                engine: engine_guard.take(),
                cursor: cursor_guard.take(),
            };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_rejects_empty_and_missing_trace_before_dll_load() {
        assert!(matches!(
            TtdTrace::open(""),
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            TtdTrace::open("trace\0.run"),
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            TtdTrace::open("C:\\nonexistent_umbra_trace_12345.run"),
            Err(DebugError::InvalidParameter { .. })
        ));
    }

    #[test]
    fn build_handshake_input_is_deterministic_and_bounded() {
        let seed = [b'0'; 48];
        let out = build_handshake_input(&seed);
        assert!(out.starts_with(&seed[..0x2F]));
        assert!(out.len() > 0x2F);
    }

    #[test]
    fn destroy_guard_and_trace_drop_use_official_destroy_vtable_slots() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static ORDER: AtomicUsize = AtomicUsize::new(0);
        static CURSOR_ORDER: AtomicUsize = AtomicUsize::new(0);
        static ENGINE_ORDER: AtomicUsize = AtomicUsize::new(0);
        static WRONG_SLOT_HITS: AtomicUsize = AtomicUsize::new(0);

        #[repr(C)]
        struct MockObj {
            vtbl: *const *const c_void,
        }

        unsafe extern "system" fn unexpected(_: *mut c_void) {
            WRONG_SLOT_HITS.fetch_add(1, Ordering::SeqCst);
        }

        unsafe extern "system" fn destroy_cursor(_: *mut c_void) {
            let seq = ORDER.fetch_add(1, Ordering::SeqCst) + 1;
            CURSOR_ORDER.store(seq, Ordering::SeqCst);
        }

        unsafe extern "system" fn destroy_engine(_: *mut c_void) {
            let seq = ORDER.fetch_add(1, Ordering::SeqCst) + 1;
            ENGINE_ORDER.store(seq, Ordering::SeqCst);
        }

        ORDER.store(0, Ordering::SeqCst);
        CURSOR_ORDER.store(0, Ordering::SeqCst);
        ENGINE_ORDER.store(0, Ordering::SeqCst);
        WRONG_SLOT_HITS.store(0, Ordering::SeqCst);

        let mut eng_vtbl = [unexpected as *const c_void; 56];
        eng_vtbl[IDX_ENGINE_DESTROY] = destroy_engine as *const c_void;
        let mut cur_vtbl = [unexpected as *const c_void; 56];
        cur_vtbl[IDX_CURSOR_DESTROY] = destroy_cursor as *const c_void;

        let mut eng_early = MockObj {
            vtbl: eng_vtbl.as_ptr(),
        };
        {
            let _guard = DestroyGuard::new(
                &mut eng_early as *mut MockObj as *mut c_void,
                IDX_ENGINE_DESTROY,
            );
        }
        assert_eq!(ENGINE_ORDER.load(Ordering::SeqCst), 1);

        ENGINE_ORDER.store(0, Ordering::SeqCst);
        let mut eng = MockObj {
            vtbl: eng_vtbl.as_ptr(),
        };
        let mut cur = MockObj {
            vtbl: cur_vtbl.as_ptr(),
        };
        {
            let eg = DestroyGuard::new(&mut eng as *mut MockObj as *mut c_void, IDX_ENGINE_DESTROY);
            let cg = DestroyGuard::new(&mut cur as *mut MockObj as *mut c_void, IDX_CURSOR_DESTROY);
            let _trace = TtdTrace {
                engine: eg.take(),
                cursor: cg.take(),
            };
        }
        assert_eq!(WRONG_SLOT_HITS.load(Ordering::SeqCst), 0);
        assert_eq!(
            CURSOR_ORDER.load(Ordering::SeqCst),
            2,
            "cursor must be destroyed before engine"
        );
        assert_eq!(ENGINE_ORDER.load(Ordering::SeqCst), 3);
    }
}
