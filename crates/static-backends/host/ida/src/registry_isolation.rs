use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::process;
use std::ptr::{null, null_mut};

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCopyTreeW, RegCreateKeyExW, RegDeleteKeyW, RegDeleteTreeW, RegEnumKeyExW,
    RegOverridePredefKey, HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
};

const IDA_REGISTRY_PATH: &str = r"Software\Hex-Rays\IDA";
const ISOLATION_ROOT: &str = r"Software\Umbra\IdaRegistryIsolation";
const MAX_REGISTRY_KEY_NAME_LEN: usize = 255;

fn wide_null(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

fn registry_error(operation: &str, status: u32) -> String {
    format!("{operation} failed with Windows registry status {status}")
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn create(parent: HKEY, path: &str) -> Result<Self, String> {
        let path = wide_null(path);
        let mut key: HKEY = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                parent,
                path.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                null(),
                &mut key,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(registry_error("creating isolated registry key", status));
        }
        Ok(Self(key))
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

fn snapshot_name(pid: u32, id: Uuid) -> String {
    format!("{pid}-{}", id.simple())
}

fn snapshot_owner_pid(name: &str) -> Option<u32> {
    let (pid_str, id) = name.split_once('-')?;
    let pid = pid_str.parse::<u32>().ok()?;
    if Uuid::parse_str(id).is_err() {
        return None;
    }
    Some(pid)
}

fn process_is_running(pid: u32) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
    }
    let handle = ProcessHandle(handle);
    let status = unsafe { WaitForSingleObject(handle.0, 0) };
    matches!(status, WAIT_TIMEOUT) || status != WAIT_OBJECT_0
}

fn delete_registry_tree(parent: HKEY, path: &str) -> bool {
    let path_wide = wide_null(path);
    let tree_status = unsafe { RegDeleteTreeW(parent, path_wide.as_ptr()) };
    if tree_status != ERROR_SUCCESS && tree_status != ERROR_FILE_NOT_FOUND {
        return false;
    }
    let key_status = unsafe { RegDeleteKeyW(parent, path_wide.as_ptr()) };
    key_status == ERROR_SUCCESS || key_status == ERROR_FILE_NOT_FOUND
}

fn reap_stale_snapshots(root: &RegistryKey) {
    let mut index = 0;
    loop {
        let mut name = [0u16; MAX_REGISTRY_KEY_NAME_LEN + 1];
        let mut name_len = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                root.0,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS || status != ERROR_SUCCESS {
            break;
        }
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        if snapshot_owner_pid(&name).is_some_and(|pid| !process_is_running(pid))
            && delete_registry_tree(root.0, &name)
        {
            continue;
        }
        index += 1;
    }
}

pub struct IsolatedWindowsRegistry {
    root: RegistryKey,
    path: String,
    active: bool,
}

impl IsolatedWindowsRegistry {
    pub fn prepare() -> Result<Self, String> {
        let isolation_root = RegistryKey::create(HKEY_CURRENT_USER, ISOLATION_ROOT)?;
        reap_stale_snapshots(&isolation_root);
        let name = snapshot_name(process::id(), Uuid::new_v4());
        let path = format!(r"{ISOLATION_ROOT}\{name}");
        let root = RegistryKey::create(isolation_root.0, &name)?;
        drop(isolation_root);
        let mut isolated = Self {
            root,
            path,
            active: false,
        };
        let ida = RegistryKey::create(isolated.root.0, IDA_REGISTRY_PATH)?;
        let source = wide_null(IDA_REGISTRY_PATH);
        let copy_status = unsafe { RegCopyTreeW(HKEY_CURRENT_USER, source.as_ptr(), ida.0) };
        if copy_status != ERROR_SUCCESS && copy_status != ERROR_FILE_NOT_FOUND {
            return Err(registry_error(
                "copying IDA registry settings into the isolated tree",
                copy_status,
            ));
        }
        drop(ida);
        let override_status = unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, isolated.root.0) };
        if override_status != ERROR_SUCCESS {
            return Err(registry_error(
                "enabling process-local IDA registry isolation",
                override_status,
            ));
        }
        isolated.active = true;
        Ok(isolated)
    }
}

impl Drop for IsolatedWindowsRegistry {
    fn drop(&mut self) {
        if self.active {
            let _ = unsafe { RegOverridePredefKey(HKEY_CURRENT_USER, null_mut()) };
            self.active = false;
        }
        let root = std::mem::replace(&mut self.root, RegistryKey(null_mut()));
        drop(root);
        delete_registry_tree(HKEY_CURRENT_USER, &self.path);
    }
}
