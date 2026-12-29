use crate::catalogue::{
    DiaInspectArgs, DiaLinesArgs, DiaResolveTypeArgs, DiaSearchSymbolsArgs, DiaSymbolAtArgs,
    MAX_LINES_LENGTH, MAX_PAGE_LIMIT,
};
use common::{DebugError, Result};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const ALLOWED_KINDS: &[&str] = &[
    "all",
    "function",
    "public",
    "data",
    "udt",
    "enum",
    "compiland",
];

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn scan_vs_dia_sdks(root: &Path) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.reverse();
    let arch_subdir = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_pointer_width = "64") {
        "amd64"
    } else {
        ""
    };
    for year_dir in dirs {
        if let Ok(editions) = fs::read_dir(&year_dir) {
            let mut ed_list: Vec<PathBuf> = editions
                .filter_map(|e| e.ok().map(|entry| entry.path()))
                .filter(|p| p.is_dir())
                .collect();
            ed_list.sort();
            ed_list.reverse();
            for ed in ed_list {
                let dia_bin = ed.join("DIA SDK").join("bin");
                let preferred = if arch_subdir.is_empty() {
                    dia_bin.join("msdia140.dll")
                } else {
                    dia_bin.join(arch_subdir).join("msdia140.dll")
                };
                if preferred.is_file() {
                    return Some(preferred);
                }
                let ide = ed.join("Common7").join("IDE").join("msdia140.dll");
                if ide.is_file() && cfg!(target_pointer_width = "32") {
                    return Some(ide);
                }
            }
        }
    }
    None
}

pub fn resolve_dia_dll(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("msdia140.dll not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os("UMBRA_DIA_DLL") {
        let p = PathBuf::from(raw);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("UMBRA_DIA_DLL points to missing file '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    #[cfg(windows)]
    {
        for root in [
            r"C:\Program Files\Microsoft Visual Studio",
            r"C:\Program Files (x86)\Microsoft Visual Studio",
        ] {
            if let Some(found) = scan_vs_dia_sdks(Path::new(root)) {
                return Ok(found);
            }
        }
        for direct in [
            r"C:\Dev\umbra-x64dbg-runtime\msdia140.dll",
            r"C:\Dev\umbra-x64dbg\deps\x64\msdia140.dll",
        ] {
            let p = PathBuf::from(direct);
            if p.is_file() {
                return Ok(p);
            }
        }
        if let Some(found) = find_in_path("msdia140.dll") {
            return Ok(found);
        }
        Err(DebugError::NotSupported {
            message: "msdia140.dll not found; set UMBRA_DIA_DLL, pass dia_dll_path, or install Visual Studio DIA SDK".to_string(),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = scan_vs_dia_sdks;
        let _ = find_in_path;
        Err(unsupported_platform())
    }
}

#[cfg(not(windows))]
fn unsupported_platform() -> DebugError {
    DebugError::NotSupported {
        message: "symbols.dia requires Windows and msdia140.dll".to_string(),
    }
}

fn validate_existing_file(path: &str, label: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be non-empty without NUL"),
        });
    }
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found: '{}'", p.display()),
        });
    }
    Ok(p)
}

#[cfg(windows)]
mod win_dia {
    use super::*;
    use serde_json::json;
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{self, NonNull};
    use std::sync::{Mutex, OnceLock};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const CLSID_DIA_SOURCE: Guid = Guid {
        data1: 0xe6756135,
        data2: 0x1e65,
        data3: 0x4d17,
        data4: [0x85, 0x76, 0x61, 0x07, 0x61, 0x39, 0x8c, 0x3c],
    };
    const IID_ICLASS_FACTORY: Guid = Guid {
        data1: 0x00000001,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IDIA_DATA_SOURCE: Guid = Guid {
        data1: 0x79f1bb5f,
        data2: 0xb66e,
        data3: 0x48e5,
        data4: [0xb6, 0xa9, 0x15, 0x45, 0xc3, 0x23, 0xca, 0x3d],
    };

    const COINIT_MULTITHREADED: u32 = 0x0;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;
    const RPC_E_CHANGED_MODE: i32 = -2147417850_i32;

    const SYM_TAG_NULL: u32 = 0;
    const SYM_TAG_COMPILAND: u32 = 2;
    const SYM_TAG_FUNCTION: u32 = 5;
    const SYM_TAG_DATA: u32 = 7;
    const SYM_TAG_PUBLIC_SYMBOL: u32 = 10;
    const SYM_TAG_UDT: u32 = 11;
    const SYM_TAG_ENUM: u32 = 12;
    const SYM_TAG_POINTER_TYPE: u32 = 14;
    const SYM_TAG_ARRAY_TYPE: u32 = 15;
    const SYM_TAG_BASE_TYPE: u32 = 16;
    const SYM_TAG_TYPEDEF: u32 = 17;
    const SYM_TAG_BASE_CLASS: u32 = 18;
    const SYM_TAG_INLINE_SITE: u32 = 32;

    const NSF_FNAME_EXT: u32 = 0x4;
    const NSF_UNDECORATED_NAME: u32 = 0x10;

    type HResult = i32;
    type DllGetClassObjectFn = unsafe extern "system" fn(
        rclsid: *const Guid,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> HResult;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> HResult;
        fn CoUninitialize();
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn SysFreeString(bstr_string: *mut u16);
        fn SysStringLen(pbstr: *const u16) -> u32;
    }

    struct ComInitGuard {
        should_uninit: bool,
    }

    impl ComInitGuard {
        fn enter() -> Result<Self> {
            let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(DebugError::Com {
                    message: format!("CoInitializeEx failed: 0x{:08x}", hr as u32),
                })
            }
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComPtr(NonNull<c_void>);

    impl ComPtr {
        unsafe fn from_raw(ptr: *mut c_void) -> Option<Self> {
            NonNull::new(ptr).map(Self)
        }

        fn as_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }

        unsafe fn vtable_slot<F: Copy>(&self, slot: usize) -> F {
            let vt = *(self.0.as_ptr() as *const *const *const c_void);
            let fn_ptr = *vt.add(slot);
            std::mem::transmute_copy(&fn_ptr)
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            unsafe {
                let release: unsafe extern "system" fn(*mut c_void) -> u32 = self.vtable_slot(2);
                release(self.0.as_ptr());
            }
        }
    }

    struct BstrGuard(*mut u16);

    impl BstrGuard {
        fn to_string_opt(&self) -> Option<String> {
            if self.0.is_null() {
                return None;
            }
            let len = unsafe { SysStringLen(self.0) } as usize;
            let slice = unsafe { std::slice::from_raw_parts(self.0, len) };
            Some(String::from_utf16_lossy(slice))
        }
    }

    impl Drop for BstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { SysFreeString(self.0) };
            }
        }
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn to_wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    static DIA_MODULES: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

    fn get_dll_get_class_object(dll_path: &Path) -> Result<DllGetClassObjectFn> {
        let cache = DIA_MODULES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = cache.lock().map_err(|_| DebugError::Com {
            message: "DIA module cache mutex poisoned".to_string(),
        })?;
        let module = if let Some(&addr) = map.get(dll_path) {
            addr as *mut c_void
        } else {
            let wide = to_wide_nul(dll_path);
            let loaded = unsafe { LoadLibraryW(wide.as_ptr()) };
            if loaded.is_null() {
                return Err(DebugError::NotSupported {
                    message: format!("failed to load DIA DLL '{}'", dll_path.display()),
                });
            }
            map.insert(dll_path.to_path_buf(), loaded as usize);
            loaded
        };
        let proc = unsafe { GetProcAddress(module, c"DllGetClassObject".as_ptr().cast()) };
        if proc.is_null() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "DllGetClassObject export missing in '{}'",
                    dll_path.display()
                ),
            });
        }
        Ok(unsafe { std::mem::transmute::<*const c_void, DllGetClassObjectFn>(proc) })
    }

    fn create_dia_data_source(dll_path: &Path) -> Result<ComPtr> {
        let get_class_obj = get_dll_get_class_object(dll_path)?;
        let mut factory_raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { get_class_obj(&CLSID_DIA_SOURCE, &IID_ICLASS_FACTORY, &mut factory_raw) };
        if hr < 0 {
            return Err(DebugError::Com {
                message: format!("DllGetClassObject(DiaSource) failed: 0x{:08x}", hr as u32),
            });
        }
        let factory = unsafe { ComPtr::from_raw(factory_raw) }.ok_or_else(|| DebugError::Com {
            message: "DllGetClassObject returned null IClassFactory".to_string(),
        })?;
        let create_instance: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const Guid,
            *mut *mut c_void,
        ) -> HResult = unsafe { factory.vtable_slot(3) };
        let mut source_raw: *mut c_void = ptr::null_mut();
        let hr2 = unsafe {
            create_instance(
                factory.as_ptr(),
                ptr::null_mut(),
                &IID_IDIA_DATA_SOURCE,
                &mut source_raw,
            )
        };
        if hr2 < 0 {
            return Err(DebugError::Com {
                message: format!(
                    "IClassFactory::CreateInstance(IDiaDataSource) failed: 0x{:08x}",
                    hr2 as u32
                ),
            });
        }
        unsafe { ComPtr::from_raw(source_raw) }.ok_or_else(|| DebugError::Com {
            message: "IDiaDataSource pointer was null".to_string(),
        })
    }

    struct DiaContext {
        _com: ComInitGuard,
        _source: ComPtr,
        session: ComPtr,
        global: ComPtr,
    }

    fn open_dia_session(
        dll_path: &Path,
        target_path: &Path,
        search_path: Option<&str>,
    ) -> Result<DiaContext> {
        let com = ComInitGuard::enter()?;
        let source = create_dia_data_source(dll_path)?;
        let ext = target_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let wide_target = to_wide_nul(target_path);
        let hr = if ext == "pdb" {
            let load_pdb: unsafe extern "system" fn(*mut c_void, *const u16) -> HResult =
                unsafe { source.vtable_slot(4) };
            unsafe { load_pdb(source.as_ptr(), wide_target.as_ptr()) }
        } else {
            let load_exe: unsafe extern "system" fn(
                *mut c_void,
                *const u16,
                *const u16,
                *mut c_void,
            ) -> HResult = unsafe { source.vtable_slot(6) };
            let wide_search = search_path.map(to_wide_str);
            let sp_ptr = wide_search.as_ref().map_or(ptr::null(), |v| v.as_ptr());
            unsafe {
                load_exe(
                    source.as_ptr(),
                    wide_target.as_ptr(),
                    sp_ptr,
                    ptr::null_mut(),
                )
            }
        };
        if hr < 0 {
            return Err(DebugError::Target {
                message: format!(
                    "DIA failed to load '{}': HRESULT 0x{:08x}",
                    target_path.display(),
                    hr as u32
                ),
            });
        }

        let open_session: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            unsafe { source.vtable_slot(8) };
        let mut sess_raw: *mut c_void = ptr::null_mut();
        let hr_sess = unsafe { open_session(source.as_ptr(), &mut sess_raw) };
        if hr_sess < 0 {
            return Err(DebugError::Com {
                message: format!(
                    "IDiaDataSource::openSession failed: 0x{:08x}",
                    hr_sess as u32
                ),
            });
        }
        let session = unsafe { ComPtr::from_raw(sess_raw) }.ok_or_else(|| DebugError::Com {
            message: "IDiaSession pointer was null".to_string(),
        })?;

        let get_global: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            unsafe { session.vtable_slot(5) };
        let mut global_raw: *mut c_void = ptr::null_mut();
        let hr_glob = unsafe { get_global(session.as_ptr(), &mut global_raw) };
        if hr_glob < 0 {
            return Err(DebugError::Com {
                message: format!(
                    "IDiaSession::get_globalScope failed: 0x{:08x}",
                    hr_glob as u32
                ),
            });
        }
        let global = unsafe { ComPtr::from_raw(global_raw) }.ok_or_else(|| DebugError::Com {
            message: "IDiaSymbol global scope pointer was null".to_string(),
        })?;

        Ok(DiaContext {
            _com: com,
            _source: source,
            session,
            global,
        })
    }

    fn sym_get_u32(sym: &ComPtr, slot: usize) -> Option<u32> {
        let mut val = 0u32;
        let func: unsafe extern "system" fn(*mut c_void, *mut u32) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut val) };
        if hr == S_OK {
            Some(val)
        } else {
            None
        }
    }

    fn sym_get_i32(sym: &ComPtr, slot: usize) -> Option<i32> {
        let mut val = 0i32;
        let func: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut val) };
        if hr == S_OK {
            Some(val)
        } else {
            None
        }
    }

    fn sym_get_u64(sym: &ComPtr, slot: usize) -> Option<u64> {
        let mut val = 0u64;
        let func: unsafe extern "system" fn(*mut c_void, *mut u64) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut val) };
        if hr == S_OK {
            Some(val)
        } else {
            None
        }
    }

    fn sym_get_bool(sym: &ComPtr, slot: usize) -> Option<bool> {
        sym_get_i32(sym, slot).map(|v| v != 0)
    }

    fn sym_get_bstr(sym: &ComPtr, slot: usize) -> Option<String> {
        let mut raw: *mut u16 = ptr::null_mut();
        let func: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut raw) };
        let guard = BstrGuard(raw);
        if hr == S_OK {
            guard.to_string_opt()
        } else {
            None
        }
    }

    fn sym_get_guid(sym: &ComPtr, slot: usize) -> Option<String> {
        let mut g = Guid {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let func: unsafe extern "system" fn(*mut c_void, *mut Guid) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut g) };
        if hr == S_OK {
            Some(format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                g.data1,
                g.data2,
                g.data3,
                g.data4[0],
                g.data4[1],
                g.data4[2],
                g.data4[3],
                g.data4[4],
                g.data4[5],
                g.data4[6],
                g.data4[7]
            ))
        } else {
            None
        }
    }

    fn sym_get_com(sym: &ComPtr, slot: usize) -> Option<ComPtr> {
        let mut raw: *mut c_void = ptr::null_mut();
        let func: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult =
            unsafe { sym.vtable_slot(slot) };
        let hr = unsafe { func(sym.as_ptr(), &mut raw) };
        if hr == S_OK {
            unsafe { ComPtr::from_raw(raw) }
        } else {
            None
        }
    }

    fn sym_find_children(
        sym: &ComPtr,
        sym_tag: u32,
        name: Option<&str>,
        compare_flags: u32,
    ) -> Result<ComPtr> {
        let find: unsafe extern "system" fn(
            *mut c_void,
            u32,
            *const u16,
            u32,
            *mut *mut c_void,
        ) -> HResult = unsafe { sym.vtable_slot(85) };
        let wide = name.map(to_wide_str);
        let n_ptr = wide.as_ref().map_or(ptr::null(), |v| v.as_ptr());
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { find(sym.as_ptr(), sym_tag, n_ptr, compare_flags, &mut raw) };
        if hr < 0 {
            return Err(DebugError::Com {
                message: format!("IDiaSymbol::findChildren failed: 0x{:08x}", hr as u32),
            });
        }
        unsafe { ComPtr::from_raw(raw) }.ok_or_else(|| DebugError::Com {
            message: "IDiaEnumSymbols was null".to_string(),
        })
    }

    fn enum_get_count(enm: &ComPtr) -> i32 {
        let mut cnt = 0i32;
        let func: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult =
            unsafe { enm.vtable_slot(4) };
        if unsafe { func(enm.as_ptr(), &mut cnt) } == S_OK {
            cnt
        } else {
            0
        }
    }

    fn enum_next(enm: &ComPtr) -> Option<ComPtr> {
        let mut raw: *mut c_void = ptr::null_mut();
        let mut fetched = 0u32;
        let next: unsafe extern "system" fn(
            *mut c_void,
            u32,
            *mut *mut c_void,
            *mut u32,
        ) -> HResult = unsafe { enm.vtable_slot(6) };
        let hr = unsafe { next(enm.as_ptr(), 1, &mut raw, &mut fetched) };
        if hr == S_OK && fetched == 1 {
            unsafe { ComPtr::from_raw(raw) }
        } else {
            None
        }
    }

    fn sym_tag_name(tag: u32) -> &'static str {
        match tag {
            SYM_TAG_NULL => "null",
            1 => "exe",
            SYM_TAG_COMPILAND => "compiland",
            SYM_TAG_FUNCTION => "function",
            SYM_TAG_DATA => "data",
            SYM_TAG_PUBLIC_SYMBOL => "public",
            SYM_TAG_UDT => "udt",
            SYM_TAG_ENUM => "enum",
            SYM_TAG_POINTER_TYPE => "pointer",
            SYM_TAG_ARRAY_TYPE => "array",
            SYM_TAG_BASE_TYPE => "base_type",
            SYM_TAG_TYPEDEF => "typedef",
            SYM_TAG_BASE_CLASS => "base_class",
            SYM_TAG_INLINE_SITE => "inline_site",
            other => match other {
                3 => "compiland_details",
                4 => "compiland_env",
                6 => "block",
                8 => "annotation",
                9 => "label",
                13 => "function_type",
                19 => "friend",
                20 => "function_arg_type",
                27 => "thunk",
                _ => "other",
            },
        }
    }

    fn udt_kind_name(kind: u32) -> &'static str {
        match kind {
            0 => "struct",
            1 => "class",
            2 => "union",
            3 => "interface",
            4 => "tagged_union",
            _ => "udt",
        }
    }

    fn location_type_name(loc: u32) -> &'static str {
        match loc {
            0 => "null",
            1 => "static",
            2 => "tls",
            3 => "reg_rel",
            4 => "this_rel",
            5 => "enregistered",
            6 => "bitfield",
            7 => "slot",
            8 => "il_rel",
            9 => "metadata",
            10 => "constant",
            _ => "other",
        }
    }

    fn base_type_name(bt: u32, len: u64) -> String {
        match (bt, len) {
            (1, _) => "void".into(),
            (2, 1) => "i8".into(),
            (3, 2) => "wchar_t".into(),
            (6, 1) => "i8".into(),
            (6, 2) => "i16".into(),
            (6, 4) => "i32".into(),
            (6, 8) => "i64".into(),
            (7, 1) => "u8".into(),
            (7, 2) => "u16".into(),
            (7, 4) => "u32".into(),
            (7, 8) => "u64".into(),
            (8, 4) => "f32".into(),
            (8, 8) => "f64".into(),
            (10, _) => "bool".into(),
            (13, 4) => "long".into(),
            (14, 4) => "ulong".into(),
            (31, _) => "HRESULT".into(),
            (other, _) => format!("base({other},{len})"),
        }
    }

    fn format_dia_type(sym: &ComPtr, depth: usize) -> String {
        if depth > 6 {
            return "...".into();
        }
        let tag = sym_get_u32(sym, 4).unwrap_or(0);
        match tag {
            SYM_TAG_BASE_TYPE => {
                let bt = sym_get_u32(sym, 43).unwrap_or(0);
                let len = sym_get_u64(sym, 17).unwrap_or(0);
                base_type_name(bt, len)
            }
            SYM_TAG_POINTER_TYPE => {
                if let Some(inner) = sym_get_com(sym, 8) {
                    format!("*mut {}", format_dia_type(&inner, depth + 1))
                } else {
                    "*mut void".into()
                }
            }
            SYM_TAG_ARRAY_TYPE => {
                let total = sym_get_u64(sym, 17).unwrap_or(0);
                if let Some(elem) = sym_get_com(sym, 8) {
                    let elem_len = sym_get_u64(&elem, 17).unwrap_or(1).max(1);
                    let elem_name = format_dia_type(&elem, depth + 1);
                    format!("[{elem_name}; {}]", total / elem_len)
                } else {
                    format!("[u8; {total}]")
                }
            }
            SYM_TAG_UDT | SYM_TAG_ENUM | SYM_TAG_TYPEDEF => {
                sym_get_bstr(sym, 5).unwrap_or_else(|| sym_tag_name(tag).to_string())
            }
            13 => "fn(...)".into(),
            _ => sym_get_bstr(sym, 5).unwrap_or_else(|| sym_tag_name(tag).to_string()),
        }
    }

    fn machine_name(machine: u32) -> String {
        match machine {
            0x8664 => "x64 (AMD64)".into(),
            0x014c => "x86 (I386)".into(),
            0xaa64 => "ARM64".into(),
            0x01c4 => "ARMNT".into(),
            other => format!("0x{other:x}"),
        }
    }

    fn collect_enum_source_files_count(session: &ComPtr, global: &ComPtr) -> usize {
        let find_file: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const u16,
            u32,
            *mut *mut c_void,
        ) -> HResult = unsafe { session.vtable_slot(21) };
        let _ = global;
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { find_file(session.as_ptr(), ptr::null_mut(), ptr::null(), 0, &mut raw) };
        if hr == S_OK {
            if let Some(enm) = unsafe { ComPtr::from_raw(raw) } {
                return enum_get_count(&enm).max(0) as usize;
            }
        }
        0
    }

    fn line_to_json(line: &ComPtr) -> Value {
        let line_num = sym_get_u32(line, 5).unwrap_or(0);
        let line_end = sym_get_u32(line, 6).unwrap_or(line_num);
        let col = sym_get_u32(line, 7).unwrap_or(0);
        let rva = sym_get_u32(line, 11).unwrap_or(0);
        let len = sym_get_u32(line, 13).unwrap_or(0);
        let stmt = sym_get_bool(line, 15).unwrap_or(false);
        let src = sym_get_com(line, 4).and_then(|sf| sym_get_bstr(&sf, 4));
        json!({
            "source_file": src,
            "line": line_num,
            "line_end": line_end,
            "column": col,
            "rva": format!("0x{rva:x}"),
            "length": len,
            "statement": stmt,
        })
    }

    pub fn inspect(dll: &Path, pdb: &Path, search_path: Option<&str>) -> Result<Value> {
        let ctx = open_dia_session(dll, pdb, search_path)?;
        let guid = sym_get_guid(&ctx.global, 46);
        let age = sym_get_u32(&ctx.global, 75);
        let signature = sym_get_u32(&ctx.global, 76);
        let machine = sym_get_u32(&ctx.global, 94).map(machine_name);
        let is_stripped = sym_get_bool(&ctx.global, 134);
        let name = sym_get_bstr(&ctx.global, 5);
        let symbols_file = sym_get_bstr(&ctx.global, 47);

        let compilands =
            enum_get_count(&sym_find_children(&ctx.global, SYM_TAG_COMPILAND, None, 0)?);
        let functions = enum_get_count(&sym_find_children(&ctx.global, SYM_TAG_FUNCTION, None, 0)?);
        let publics = enum_get_count(&sym_find_children(
            &ctx.global,
            SYM_TAG_PUBLIC_SYMBOL,
            None,
            0,
        )?);
        let udts = enum_get_count(&sym_find_children(&ctx.global, SYM_TAG_UDT, None, 0)?);
        let enums = enum_get_count(&sym_find_children(&ctx.global, SYM_TAG_ENUM, None, 0)?);
        let data_syms = enum_get_count(&sym_find_children(&ctx.global, SYM_TAG_DATA, None, 0)?);
        let source_files = collect_enum_source_files_count(&ctx.session, &ctx.global);

        Ok(json!({
            "dia_dll_path": dll.display().to_string(),
            "pdb_path": pdb.display().to_string(),
            "name": name,
            "symbols_file_name": symbols_file,
            "guid": guid,
            "age": age,
            "signature": signature.map(|s| format!("0x{s:08x}")),
            "machine": machine,
            "is_stripped": is_stripped,
            "compilands": compilands,
            "functions": functions,
            "publics": publics,
            "udts": udts,
            "enums": enums,
            "data_symbols": data_syms,
            "source_files": source_files,
        }))
    }

    fn symbol_summary_json(sym: &ComPtr) -> Value {
        let tag = sym_get_u32(sym, 4).unwrap_or(0);
        let name = sym_get_bstr(sym, 5).unwrap_or_default();
        let undecorated = sym_get_bstr(sym, 74);
        let rva = sym_get_u32(sym, 13).unwrap_or(0);
        let section = sym_get_u32(sym, 11).unwrap_or(0);
        let sec_offset = sym_get_u32(sym, 12).unwrap_or(0);
        let length = sym_get_u64(sym, 17).unwrap_or(0);
        json!({
            "sym_id": sym_get_u32(sym, 3),
            "tag": sym_tag_name(tag),
            "name": name,
            "undecorated_name": undecorated,
            "rva": format!("0x{rva:x}"),
            "section": section,
            "section_offset": format!("0x{sec_offset:x}"),
            "length": length,
        })
    }

    pub fn symbol_at(
        dll: &Path,
        pdb: &Path,
        rva_u64: u64,
        search_path: Option<&str>,
    ) -> Result<Value> {
        let rva = u32::try_from(rva_u64).map_err(|_| DebugError::InvalidParameter {
            message: format!("rva 0x{rva_u64:x} exceeds 32-bit RVA range"),
        })?;
        let ctx = open_dia_session(dll, pdb, search_path)?;
        let find_by_rva_ex: unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *mut *mut c_void,
            *mut i32,
        ) -> HResult = unsafe { ctx.session.vtable_slot(19) };

        let mut sym_raw: *mut c_void = ptr::null_mut();
        let mut disp = 0i32;
        let hr = unsafe {
            find_by_rva_ex(
                ctx.session.as_ptr(),
                rva,
                SYM_TAG_NULL,
                &mut sym_raw,
                &mut disp,
            )
        };
        let matched = if hr == S_OK {
            unsafe { ComPtr::from_raw(sym_raw) }
        } else {
            None
        };

        let mut line_entry = Value::Null;
        let find_lines_by_rva: unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *mut *mut c_void,
        ) -> HResult = unsafe { ctx.session.vtable_slot(25) };
        let mut lines_raw: *mut c_void = ptr::null_mut();
        if unsafe { find_lines_by_rva(ctx.session.as_ptr(), rva, 16, &mut lines_raw) } == S_OK {
            if let Some(enm) = unsafe { ComPtr::from_raw(lines_raw) } {
                if let Some(line) = enum_next(&enm) {
                    line_entry = line_to_json(&line);
                }
            }
        }

        let mut inlines = Vec::new();
        if let Some(ref sym) = matched {
            let find_inlines: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> HResult = unsafe { sym.vtable_slot(201) };
            let mut inl_raw: *mut c_void = ptr::null_mut();
            if unsafe { find_inlines(sym.as_ptr(), rva, &mut inl_raw) } == S_OK {
                if let Some(enm) = unsafe { ComPtr::from_raw(inl_raw) } {
                    while let Some(frame) = enum_next(&enm) {
                        inlines.push(symbol_summary_json(&frame));
                        if inlines.len() >= 32 {
                            break;
                        }
                    }
                }
            }
        }

        match matched {
            Some(sym) => {
                let mut obj = symbol_summary_json(&sym);
                obj["found"] = json!(true);
                obj["queried_rva"] = json!(format!("0x{rva:x}"));
                obj["displacement"] = json!(disp);
                obj["line"] = line_entry;
                obj["inline_frames"] = json!(inlines);
                Ok(obj)
            }
            None => Ok(json!({
                "found": false,
                "queried_rva": format!("0x{rva:x}"),
                "line": line_entry,
                "inline_frames": inlines,
            })),
        }
    }

    pub fn lines(dll: &Path, pdb: &Path, args: &DiaLinesArgs) -> Result<Value> {
        let ctx = open_dia_session(dll, pdb, args.search_path.as_deref())?;
        let mut collected = Vec::new();

        if let Some(rva_u64) = args.rva.map(|a| a.0) {
            let rva_u32 = u32::try_from(rva_u64).map_err(|_| DebugError::InvalidParameter {
                message: format!("rva 0x{rva_u64:x} exceeds 32-bit RVA range"),
            })?;
            let find_lines_by_rva: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                *mut *mut c_void,
            ) -> HResult = unsafe { ctx.session.vtable_slot(25) };
            let mut raw: *mut c_void = ptr::null_mut();
            let hr =
                unsafe { find_lines_by_rva(ctx.session.as_ptr(), rva_u32, args.length, &mut raw) };
            if hr >= 0 {
                if let Some(enm) = unsafe { ComPtr::from_raw(raw) } {
                    while let Some(item) = enum_next(&enm) {
                        collected.push(line_to_json(&item));
                        if collected.len() >= 10_000 {
                            break;
                        }
                    }
                }
            }
        } else if let Some(sf_pat) = args.source_file.as_deref() {
            let find_file: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *const u16,
                u32,
                *mut *mut c_void,
            ) -> HResult = unsafe { ctx.session.vtable_slot(21) };
            let wide_sf = to_wide_str(sf_pat);
            let mut sf_enum_raw: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                find_file(
                    ctx.session.as_ptr(),
                    ptr::null_mut(),
                    wide_sf.as_ptr(),
                    NSF_FNAME_EXT | 0x2,
                    &mut sf_enum_raw,
                )
            };
            let mut sf_objs = Vec::new();
            if hr >= 0 {
                if let Some(sf_enum) = unsafe { ComPtr::from_raw(sf_enum_raw) } {
                    while let Some(sf_obj) = enum_next(&sf_enum) {
                        sf_objs.push(sf_obj);
                    }
                }
            }
            if sf_objs.is_empty() {
                let mut all_raw: *mut c_void = ptr::null_mut();
                if unsafe {
                    find_file(
                        ctx.session.as_ptr(),
                        ptr::null_mut(),
                        ptr::null(),
                        0,
                        &mut all_raw,
                    )
                } >= 0
                {
                    if let Some(all_enum) = unsafe { ComPtr::from_raw(all_raw) } {
                        let pat_lower = sf_pat.to_ascii_lowercase();
                        while let Some(sf_obj) = enum_next(&all_enum) {
                            if let Some(fname) = sym_get_bstr(&sf_obj, 4) {
                                if fname.to_ascii_lowercase().contains(&pat_lower) {
                                    sf_objs.push(sf_obj);
                                }
                            }
                        }
                    }
                }
            }

            for sf_obj in sf_objs {
                let mut comp_raw: *mut c_void = ptr::null_mut();
                let get_compilands: unsafe extern "system" fn(
                    *mut c_void,
                    *mut *mut c_void,
                ) -> HResult = unsafe { sf_obj.vtable_slot(6) };
                let mut compilands: Vec<Option<ComPtr>> = Vec::new();
                if unsafe { get_compilands(sf_obj.as_ptr(), &mut comp_raw) } >= 0 {
                    if let Some(comp_enum) = unsafe { ComPtr::from_raw(comp_raw) } {
                        while let Some(comp) = enum_next(&comp_enum) {
                            compilands.push(Some(comp));
                        }
                    }
                }
                if compilands.is_empty() {
                    compilands.push(None);
                }

                for comp in compilands {
                    let comp_ptr = comp.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr());
                    let enum_lines: Option<ComPtr> = if let Some(lnum) = args.line_number {
                        let find_by_num: unsafe extern "system" fn(
                            *mut c_void,
                            *mut c_void,
                            *mut c_void,
                            u32,
                            u32,
                            *mut *mut c_void,
                        )
                            -> HResult = unsafe { ctx.session.vtable_slot(27) };
                        let mut raw: *mut c_void = ptr::null_mut();
                        let hr_l = unsafe {
                            find_by_num(
                                ctx.session.as_ptr(),
                                comp_ptr,
                                sf_obj.as_ptr(),
                                lnum,
                                0,
                                &mut raw,
                            )
                        };
                        if hr_l >= 0 {
                            unsafe { ComPtr::from_raw(raw) }
                        } else {
                            None
                        }
                    } else {
                        let find_all: unsafe extern "system" fn(
                            *mut c_void,
                            *mut c_void,
                            *mut c_void,
                            *mut *mut c_void,
                        )
                            -> HResult = unsafe { ctx.session.vtable_slot(23) };
                        let mut raw: *mut c_void = ptr::null_mut();
                        let hr_l = unsafe {
                            find_all(ctx.session.as_ptr(), comp_ptr, sf_obj.as_ptr(), &mut raw)
                        };
                        if hr_l >= 0 {
                            unsafe { ComPtr::from_raw(raw) }
                        } else {
                            None
                        }
                    };
                    if let Some(enm) = enum_lines {
                        while let Some(item) = enum_next(&enm) {
                            collected.push(line_to_json(&item));
                            if collected.len() >= 10_000 {
                                break;
                            }
                        }
                    }
                    if collected.len() >= 10_000 {
                        break;
                    }
                }
                if collected.len() >= 10_000 {
                    break;
                }
            }
        }

        let total = collected.len();
        let (offset, limit) = (args.offset, args.limit);
        let page_end = offset.saturating_add(limit).min(total);
        let page = if offset >= total {
            Vec::new()
        } else {
            collected[offset..page_end].to_vec()
        };
        Ok(json!({
            "pdb_path": pdb.display().to_string(),
            "total": total,
            "lines": page,
            "offset": offset,
            "limit": limit,
            "has_more": page_end < total,
            "next_offset": if page_end < total { Some(page_end) } else { None },
        }))
    }

    pub fn search_symbols(
        dll: &Path,
        pdb: &Path,
        query: Option<&str>,
        kind: &str,
        offset: usize,
        limit: usize,
        search_path: Option<&str>,
    ) -> Result<Value> {
        let ctx = open_dia_session(dll, pdb, search_path)?;
        let sym_tag = match kind {
            "all" => SYM_TAG_NULL,
            "function" => SYM_TAG_FUNCTION,
            "public" => SYM_TAG_PUBLIC_SYMBOL,
            "data" => SYM_TAG_DATA,
            "udt" => SYM_TAG_UDT,
            "enum" => SYM_TAG_ENUM,
            "compiland" => SYM_TAG_COMPILAND,
            _ => SYM_TAG_NULL,
        };
        let q_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        let enm = sym_find_children(&ctx.global, sym_tag, None, 0)?;
        let mut matched = Vec::new();
        let mut seen = HashSet::new();
        while let Some(sym) = enum_next(&enm) {
            let name = sym_get_bstr(&sym, 5).unwrap_or_default();
            let undec = sym_get_bstr(&sym, 74);
            if name.is_empty() && undec.is_none() {
                continue;
            }
            if let Some(ref pat) = q_lower {
                let hit_name = name.to_ascii_lowercase().contains(pat);
                let hit_undec = undec
                    .as_ref()
                    .map(|u| u.to_ascii_lowercase().contains(pat))
                    .unwrap_or(false);
                if !hit_name && !hit_undec {
                    continue;
                }
            }
            let rva = sym_get_u32(&sym, 13).unwrap_or(0);
            let tag = sym_get_u32(&sym, 4).unwrap_or(0);
            if !seen.insert((tag, rva, name.clone())) {
                continue;
            }
            matched.push(symbol_summary_json(&sym));
            if matched.len() >= 5_000 {
                break;
            }
        }
        let total = matched.len();
        let page_end = offset.saturating_add(limit).min(total);
        let page = if offset >= total {
            Vec::new()
        } else {
            matched[offset..page_end].to_vec()
        };
        Ok(json!({
            "pdb_path": pdb.display().to_string(),
            "kind": kind,
            "query": query,
            "total": total,
            "symbols": page,
            "offset": offset,
            "limit": limit,
            "has_more": page_end < total,
            "next_offset": if page_end < total { Some(page_end) } else { None },
        }))
    }

    pub fn resolve_type(
        dll: &Path,
        pdb: &Path,
        type_name: &str,
        search_path: Option<&str>,
    ) -> Result<Value> {
        let ctx = open_dia_session(dll, pdb, search_path)?;
        let target_sym = {
            let mut found: Option<ComPtr> = None;
            for tag in [SYM_TAG_UDT, SYM_TAG_ENUM, SYM_TAG_TYPEDEF] {
                let enm =
                    sym_find_children(&ctx.global, tag, Some(type_name), NSF_UNDECORATED_NAME)?;
                while let Some(sym) = enum_next(&enm) {
                    let len = sym_get_u64(&sym, 17).unwrap_or(0);
                    found = Some(sym);
                    if len > 0 {
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            found.ok_or_else(|| DebugError::InvalidParameter {
                message: format!("type '{}' not found in PDB via DIA", type_name),
            })?
        };

        let tag = sym_get_u32(&target_sym, 4).unwrap_or(0);
        let actual_name = sym_get_bstr(&target_sym, 5).unwrap_or_else(|| type_name.to_string());
        let size = sym_get_u64(&target_sym, 17).unwrap_or(0);
        let udt_kind = if tag == SYM_TAG_UDT {
            sym_get_u32(&target_sym, 100).map(udt_kind_name)
        } else {
            None
        };

        let children = sym_find_children(&target_sym, SYM_TAG_NULL, None, 0)?;
        let mut fields = Vec::new();
        let mut base_classes = Vec::new();
        while let Some(child) = enum_next(&children) {
            let ctag = sym_get_u32(&child, 4).unwrap_or(0);
            if ctag == SYM_TAG_DATA {
                let fname = sym_get_bstr(&child, 5).unwrap_or_default();
                let loc = sym_get_u32(&child, 10).unwrap_or(0);
                let offset = sym_get_i32(&child, 16).unwrap_or(0);
                let bit_pos = if loc == 6 {
                    sym_get_u32(&child, 50)
                } else {
                    None
                };
                let ftype = sym_get_com(&child, 8);
                let fsize = ftype.as_ref().and_then(|t| sym_get_u64(t, 17)).unwrap_or(0);
                let ftype_name = ftype
                    .as_ref()
                    .map(|t| format_dia_type(t, 0))
                    .unwrap_or_else(|| "unknown".into());
                fields.push(json!({
                    "name": fname,
                    "offset": offset,
                    "size": fsize,
                    "type_name": ftype_name,
                    "location": location_type_name(loc),
                    "bit_position": bit_pos,
                }));
            } else if ctag == SYM_TAG_BASE_CLASS {
                base_classes.push(json!({
                    "name": sym_get_bstr(&child, 5),
                    "offset": sym_get_i32(&child, 16).unwrap_or(0),
                    "size": sym_get_u64(&child, 17).unwrap_or(0),
                }));
            }
        }

        Ok(json!({
            "pdb_path": pdb.display().to_string(),
            "type_id": sym_get_u32(&target_sym, 3),
            "name": actual_name,
            "tag": sym_tag_name(tag),
            "udt_kind": udt_kind,
            "size": size,
            "fields": fields,
            "base_classes": base_classes,
        }))
    }
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "inspect" => {
            let args: DiaInspectArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!("invalid symbols.dia.inspect arguments: {e}"),
                })?;
            let pdb = validate_existing_file(&args.pdb_path, "pdb_path")?;
            #[cfg(windows)]
            {
                let dll = resolve_dia_dll(args.dia_dll_path.as_deref())?;
                tokio::task::spawn_blocking(move || {
                    win_dia::inspect(&dll, &pdb, args.search_path.as_deref())
                })
                .await
                .map_err(|e| DebugError::Com {
                    message: format!("DIA inspect task failed: {e}"),
                })?
            }
            #[cfg(not(windows))]
            {
                let _ = pdb;
                Err(unsupported_platform())
            }
        }
        "symbol_at" => {
            let args: DiaSymbolAtArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!("invalid symbols.dia.symbol_at arguments: {e}"),
                })?;
            let pdb = validate_existing_file(&args.pdb_path, "pdb_path")?;
            #[cfg(windows)]
            {
                let dll = resolve_dia_dll(args.dia_dll_path.as_deref())?;
                tokio::task::spawn_blocking(move || {
                    win_dia::symbol_at(&dll, &pdb, args.rva.0, args.search_path.as_deref())
                })
                .await
                .map_err(|e| DebugError::Com {
                    message: format!("DIA symbol_at task failed: {e}"),
                })?
            }
            #[cfg(not(windows))]
            {
                let _ = pdb;
                Err(unsupported_platform())
            }
        }
        "lines" => {
            let mut args: DiaLinesArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!("invalid symbols.dia.lines arguments: {e}"),
                })?;
            let pdb = validate_existing_file(&args.pdb_path, "pdb_path")?;
            args.source_file = args
                .source_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if args.rva.is_some() == args.source_file.is_some() {
                return Err(DebugError::InvalidParameter {
                    message: "provide exactly one of rva or source_file".to_string(),
                });
            }
            if args.length == 0 || args.length > MAX_LINES_LENGTH {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "length must be within 1..={MAX_LINES_LENGTH}, got {}",
                        args.length
                    ),
                });
            }
            if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                        args.limit
                    ),
                });
            }
            #[cfg(windows)]
            {
                let dll = resolve_dia_dll(args.dia_dll_path.as_deref())?;
                tokio::task::spawn_blocking(move || win_dia::lines(&dll, &pdb, &args))
                    .await
                    .map_err(|e| DebugError::Com {
                        message: format!("DIA lines task failed: {e}"),
                    })?
            }
            #[cfg(not(windows))]
            {
                let _ = pdb;
                Err(unsupported_platform())
            }
        }
        "search_symbols" => {
            let args: DiaSearchSymbolsArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!("invalid symbols.dia.search_symbols arguments: {e}"),
                })?;
            let pdb = validate_existing_file(&args.pdb_path, "pdb_path")?;
            if !ALLOWED_KINDS.contains(&args.kind.as_str()) {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "unsupported kind '{}' (expected one of: {})",
                        args.kind,
                        ALLOWED_KINDS.join(", ")
                    ),
                });
            }
            if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                        args.limit
                    ),
                });
            }
            #[cfg(windows)]
            {
                let dll = resolve_dia_dll(args.dia_dll_path.as_deref())?;
                tokio::task::spawn_blocking(move || {
                    win_dia::search_symbols(
                        &dll,
                        &pdb,
                        args.query.as_deref(),
                        &args.kind,
                        args.offset,
                        args.limit,
                        args.search_path.as_deref(),
                    )
                })
                .await
                .map_err(|e| DebugError::Com {
                    message: format!("DIA search_symbols task failed: {e}"),
                })?
            }
            #[cfg(not(windows))]
            {
                let _ = pdb;
                Err(unsupported_platform())
            }
        }
        "resolve_type" => {
            let args: DiaResolveTypeArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!("invalid symbols.dia.resolve_type arguments: {e}"),
                })?;
            let pdb = validate_existing_file(&args.pdb_path, "pdb_path")?;
            let clean_type = args.type_name.trim().to_string();
            if clean_type.is_empty() {
                return Err(DebugError::InvalidParameter {
                    message: "type_name cannot be empty".to_string(),
                });
            }
            #[cfg(windows)]
            {
                let dll = resolve_dia_dll(args.dia_dll_path.as_deref())?;
                tokio::task::spawn_blocking(move || {
                    win_dia::resolve_type(&dll, &pdb, &clean_type, args.search_path.as_deref())
                })
                .await
                .map_err(|e| DebugError::Com {
                    message: format!("DIA resolve_type task failed: {e}"),
                })?
            }
            #[cfg(not(windows))]
            {
                let _ = pdb;
                Err(unsupported_platform())
            }
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown symbols.dia operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(not(windows))]
    #[tokio::test]
    async fn existing_dll_path_cannot_enable_dia_on_other_platforms() {
        let file = std::env::current_exe().unwrap();
        for (operation, mut arguments) in [
            ("inspect", json!({})),
            ("symbol_at", json!({"rva": 0})),
            ("lines", json!({"rva": 0})),
            ("search_symbols", json!({})),
            ("resolve_type", json!({"type_name": "Example"})),
        ] {
            arguments["pdb_path"] = json!(file);
            arguments["dia_dll_path"] = json!(file);
            let error = crate::call_dia(operation, arguments).await.unwrap_err();
            assert!(matches!(error, DebugError::NotSupported { message }
                if message == "symbols.dia requires Windows and msdia140.dll"));
        }
    }

    #[tokio::test]
    async fn line_selector_validation_treats_blank_source_as_absent() {
        let file = std::env::current_exe().unwrap();
        let missing_dll = file.join("missing.dll");
        for (rva, source_file, valid) in [
            (None, "   ", false),
            (None, " file.cpp ", true),
            (Some(0), "   ", true),
            (Some(0), " file.cpp ", false),
        ] {
            let error = dispatch(
                "lines",
                json!({
                    "pdb_path": file,
                    "dia_dll_path": missing_dll,
                    "rva": rva,
                    "source_file": source_file,
                }),
            )
            .await
            .unwrap_err();
            if valid {
                assert!(matches!(error, DebugError::NotSupported { .. }));
            } else {
                assert!(matches!(error, DebugError::InvalidParameter { message }
                    if message == "provide exactly one of rva or source_file"));
            }
        }
    }

    #[test]
    fn validates_dia_dll_path_lines_xor_and_kind() {
        let err = resolve_dia_dll(Some("Z:\\missing\\msdia140.dll")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp =
                std::env::temp_dir().join(format!("umbra-dia-guard-{}.pdb", std::process::id()));
            std::fs::write(&tmp, b"dummy").unwrap();
            let err_kind = dispatch(
                "search_symbols",
                json!({
                    "pdb_path": tmp.display().to_string(),
                    "kind": "invalid_kind"
                }),
            )
            .await
            .unwrap_err();
            let err_lines = dispatch(
                "lines",
                json!({
                    "pdb_path": tmp.display().to_string()
                }),
            )
            .await
            .unwrap_err();
            let _ = std::fs::remove_file(&tmp);
            assert!(matches!(err_kind, DebugError::InvalidParameter { .. }));
            assert!(matches!(err_lines, DebugError::InvalidParameter { .. }));
        });
    }
}
