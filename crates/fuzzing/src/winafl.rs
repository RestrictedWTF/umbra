use crate::afl_output::inspect_afl_dir;
use crate::catalogue::{
    AflInspectOutputArgs, WinAflDebugTargetArgs, WinAflFuzzArgs, WinAflInfoArgs,
    WinAflMinimizeArgs, MAX_DEBUG_ITERATIONS, MAX_EXEC_TIMEOUT_MS, MAX_FUZZ_DURATION_SECS,
    MAX_FUZZ_ITERATIONS, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
use serde_json::json;
#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use std::process::Stdio;
#[cfg(windows)]
use std::sync::{Arc, Mutex as StdMutex};
#[cfg(windows)]
use std::time::{Instant, SystemTime};
#[cfg(windows)]
use tokio::io::AsyncReadExt;
#[cfg(windows)]
use tokio::process::Command;
#[cfg(windows)]
use tokio::time;

const ALLOWED_CALLCONVS: &[&str] = &["stdcall", "fastcall", "thiscall", "ms64"];

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const MAX_LOG_BYTES: usize = 32 * 1024;

pub fn validate_timeout_ms(timeout_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={MAX_TIMEOUT_MS}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(timeout_ms as u64))
}

fn validate_arch(raw: &str) -> Result<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("x64")
        || trimmed.eq_ignore_ascii_case("amd64")
        || trimmed == "64"
    {
        return Ok("x64");
    }
    if trimmed.eq_ignore_ascii_case("x86")
        || trimmed.eq_ignore_ascii_case("i386")
        || trimmed == "32"
    {
        return Ok("x86");
    }
    Err(DebugError::InvalidParameter {
        message: format!("unsupported WinAFL arch '{raw}' (expected x64 or x86)"),
    })
}

fn validate_no_ctrl(value: &str, label: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be non-empty without NUL or newline characters"),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_existing_file(raw: &str, label: &str) -> Result<PathBuf> {
    let trimmed = validate_no_ctrl(raw, label)?;
    let path = PathBuf::from(&trimmed);
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found: '{}'", path.display()),
        });
    }
    Ok(path)
}

fn validate_method_or_offset(
    method: Option<&str>,
    offset: Option<&str>,
) -> Result<(Option<String>, Option<String>)> {
    let clean_method = method
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_offset = offset
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if clean_method.is_some() == clean_offset.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "specify exactly one of target_method or target_offset".to_string(),
        });
    }
    if let Some(ref m) = clean_method {
        if m.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
            return Err(DebugError::InvalidParameter {
                message: "target_method cannot contain whitespace or NUL".to_string(),
            });
        }
    }
    if let Some(ref off) = clean_offset {
        let hex_digits = off
            .strip_prefix("0x")
            .or_else(|| off.strip_prefix("0X"))
            .unwrap_or(off);
        if hex_digits.is_empty() || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DebugError::InvalidParameter {
                message: format!("invalid hex target_offset '{off}'"),
            });
        }
        return Ok((None, Some(format!("0x{hex_digits}"))));
    }
    Ok((clean_method, None))
}

fn validate_callconv(raw: Option<&str>) -> Result<Option<String>> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !ALLOWED_CALLCONVS.contains(&val) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported callconv '{val}' (expected one of: {})",
                ALLOWED_CALLCONVS.join(", ")
            ),
        });
    }
    Ok(Some(val.to_string()))
}

#[cfg(windows)]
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

#[cfg(windows)]
fn resolve_winafl_dir(explicit: Option<&str>, arch: &str) -> Result<PathBuf> {
    let valid_dir = |dir: &Path| -> bool {
        dir.is_dir() && dir.join("afl-fuzz.exe").is_file() && dir.join("winafl.dll").is_file()
    };
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !valid_dir(&path) {
            return Err(DebugError::NotSupported {
                message: format!(
                    "fuzzing.winafl binaries (afl-fuzz.exe + winafl.dll) not found in '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_WINAFL_DIR") {
        let path = PathBuf::from(raw);
        if !valid_dir(&path) {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_WINAFL_DIR missing afl-fuzz.exe or winafl.dll: '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    let candidates: &[&str] = if arch == "x86" {
        &[
            r"C:\Dev\winafl\build32\bin\Release",
            r"C:\Dev\winafl\bin32",
            r"C:\Dev\winafl",
        ]
    } else {
        &[
            r"C:\Dev\winafl\build64\bin\Release",
            r"C:\Dev\winafl\bin64",
            r"C:\Dev\winafl",
        ]
    };
    for c in candidates {
        let p = PathBuf::from(c);
        if valid_dir(&p) {
            return Ok(p);
        }
    }
    if let Some(fuzz) = find_in_path("afl-fuzz.exe") {
        if let Some(parent) = fuzz.parent() {
            if valid_dir(parent) {
                return Ok(parent.to_path_buf());
            }
        }
    }
    Err(DebugError::NotSupported {
        message: "WinAFL binaries (afl-fuzz.exe + winafl.dll) not found. Build WinAFL in C:\\Dev\\winafl or set UMBRA_WINAFL_DIR.".to_string(),
    })
}

#[cfg(not(windows))]
fn resolve_winafl_dir(_explicit: Option<&str>, _arch: &str) -> Result<PathBuf> {
    Err(DebugError::NotSupported {
        message: "fuzzing.winafl live execution is only supported on Windows".to_string(),
    })
}

#[cfg(windows)]
fn resolve_dynamorio_bin_dir(explicit: Option<&str>, arch: &str) -> Result<PathBuf> {
    let bin_sub = if arch == "x86" { "bin32" } else { "bin64" };
    let pick_bin = |root: &Path| -> Option<PathBuf> {
        let preferred = root.join(bin_sub);
        if preferred.join("drrun.exe").is_file() {
            return Some(preferred);
        }
        if root.join("drrun.exe").is_file() {
            return Some(root.to_path_buf());
        }
        None
    };
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let root = PathBuf::from(raw);
        if let Some(found) = pick_bin(&root) {
            return Ok(found);
        }
        return Err(DebugError::NotSupported {
            message: format!("DynamoRIO drrun.exe not found under '{}'", root.display()),
        });
    }
    if let Some(raw) = std::env::var_os("UMBRA_DYNAMORIO_DIR") {
        let root = PathBuf::from(raw);
        if let Some(found) = pick_bin(&root) {
            return Ok(found);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "UMBRA_DYNAMORIO_DIR missing drrun.exe: '{}'",
                root.display()
            ),
        });
    }
    let dev_root = Path::new(r"C:\Dev\dynamorio");
    if dev_root.is_dir() {
        let mut versions = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dev_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Some(bin_dir) = pick_bin(&p) {
                        versions.push((entry.file_name().to_string_lossy().into_owned(), bin_dir));
                    }
                }
            }
        }
        versions.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, best)) = versions.into_iter().next() {
            return Ok(best);
        }
    }
    if let Some(drrun) = find_in_path("drrun.exe") {
        if let Some(parent) = drrun.parent() {
            return Ok(parent.to_path_buf());
        }
    }
    Err(DebugError::NotSupported {
        message: "DynamoRIO drrun.exe not found. Install DynamoRIO under C:\\Dev\\dynamorio or set UMBRA_DYNAMORIO_DIR.".to_string(),
    })
}

#[cfg(windows)]
async fn drain_tail<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    buf: Arc<StdMutex<Vec<u8>>>,
) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Ok(mut guard) = buf.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                    if guard.len() > MAX_OUTPUT_BYTES {
                        let excess = guard.len() - MAX_OUTPUT_BYTES;
                        guard.drain(..excess);
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub struct WinJob(*mut c_void);

    unsafe impl Send for WinJob {}
    unsafe impl Sync for WinJob {}

    impl WinJob {
        pub fn create_and_assign(process_handle: *mut c_void) -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
                if job.is_null() {
                    return None;
                }
                if AssignProcessToJobObject(job, process_handle) == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }
    }

    impl Drop for WinJob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    TerminateJobObject(self.0, 1);
                    CloseHandle(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }
}

#[cfg(windows)]
async fn kill_process_tree(pid: u32) {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = time::timeout(Duration::from_secs(5), cmd.status()).await;
}

#[cfg(windows)]
async fn run_bounded_cli(
    exe: &Path,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    label: &str,
) -> Result<(Option<i32>, String)> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env("DYNAMORIO_OPTIONS", "-msgbox_mask 0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("failed to launch {label} ('{}'): {e}", exe.display()),
    })?;
    let _job = child
        .raw_handle()
        .and_then(win_job::WinJob::create_and_assign);
    let buf = Arc::new(StdMutex::new(Vec::new()));
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(drain_tail(stdout, Arc::clone(&buf)));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(drain_tail(stderr, Arc::clone(&buf)));
    }
    let pid = child.id();
    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Com {
            message: format!("error waiting for {label}: {e}"),
        })?,
        Err(_) => {
            if let Some(p) = pid {
                kill_process_tree(p).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(DebugError::Timeout);
        }
    };
    time::sleep(Duration::from_millis(50)).await;
    let out = buf
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    Ok((status.code(), out))
}

#[cfg(windows)]
struct ClientArgs<'a> {
    target_module: &'a str,
    method: Option<&'a str>,
    offset: Option<&'a str>,
    coverage_modules: &'a [String],
    fuzz_iterations: Option<u32>,
    nargs: Option<u32>,
    callconv: Option<&'a str>,
}

#[cfg(windows)]
fn append_winafl_client_args(dst: &mut Vec<String>, args: ClientArgs<'_>) {
    let ClientArgs {
        target_module,
        method,
        offset,
        coverage_modules,
        fuzz_iterations,
        nargs,
        callconv,
    } = args;
    if coverage_modules.is_empty() {
        dst.push("-coverage_module".to_string());
        dst.push(target_module.to_string());
    } else {
        for m in coverage_modules {
            dst.push("-coverage_module".to_string());
            dst.push(m.clone());
        }
    }
    dst.push("-target_module".to_string());
    dst.push(target_module.to_string());
    if let Some(m) = method {
        dst.push("-target_method".to_string());
        dst.push(m.to_string());
    }
    if let Some(off) = offset {
        dst.push("-target_offset".to_string());
        dst.push(off.to_string());
    }
    if let Some(iters) = fuzz_iterations {
        dst.push("-fuzz_iterations".to_string());
        dst.push(iters.to_string());
    }
    if let Some(n) = nargs {
        dst.push("-nargs".to_string());
        dst.push(n.to_string());
    }
    if let Some(cc) = callconv {
        dst.push("-call_convention".to_string());
        dst.push(cc.to_string());
    }
}

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: WinAflInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.winafl.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let arch = validate_arch(&args.arch)?;
    let winafl_dir = resolve_winafl_dir(args.winafl_dir.as_deref(), arch)?;
    #[cfg(windows)]
    {
        let dynamorio_dir = resolve_dynamorio_bin_dir(args.dynamorio_dir.as_deref(), arch).ok();
        let afl_fuzz = winafl_dir.join("afl-fuzz.exe");
        let winafl_dll = winafl_dir.join("winafl.dll");
        let afl_tmin = winafl_dir.join("afl-tmin.exe");
        let (_, ver_out) = run_bounded_cli(
            &afl_fuzz,
            &["--version".to_string()],
            None,
            timeout,
            "afl-fuzz",
        )
        .await
        .unwrap_or((None, String::new()));
        let version = ver_out
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string);
        Ok(json!({
            "arch": arch,
            "winafl_dir": winafl_dir,
            "afl_fuzz": afl_fuzz,
            "winafl_dll": winafl_dll,
            "afl_tmin": if afl_tmin.is_file() { json!(afl_tmin) } else { Value::Null },
            "dynamorio_bin_dir": dynamorio_dir,
            "drrun": dynamorio_dir.as_ref().map(|d| d.join("drrun.exe")),
            "version": version,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (timeout, winafl_dir);
        unreachable!()
    }
}

async fn handle_inspect_output(arguments: Value) -> Result<Value> {
    let args: AflInspectOutputArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.winafl.inspect_output arguments: {e}"),
        })?;
    tokio::task::spawn_blocking(move || inspect_afl_dir(&args))
        .await
        .map_err(|e| DebugError::Com {
            message: format!("inspect_output task panicked: {e}"),
        })?
}

async fn handle_debug_target(arguments: Value) -> Result<Value> {
    let args: WinAflDebugTargetArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.winafl.debug_target arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let arch = validate_arch(&args.arch)?;
    let target = validate_existing_file(&args.target_path, "target_path")?;
    let target_module = validate_no_ctrl(&args.target_module, "target_module")?;
    let (method, offset) =
        validate_method_or_offset(args.target_method.as_deref(), args.target_offset.as_deref())?;
    let callconv = validate_callconv(args.callconv.as_deref())?;
    if args.fuzz_iterations == 0 || args.fuzz_iterations > MAX_DEBUG_ITERATIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "fuzz_iterations must be within 1..={MAX_DEBUG_ITERATIONS}, got {}",
                args.fuzz_iterations
            ),
        });
    }
    let winafl_dir = resolve_winafl_dir(args.winafl_dir.as_deref(), arch)?;
    #[cfg(windows)]
    {
        let dr_bin = resolve_dynamorio_bin_dir(args.dynamorio_dir.as_deref(), arch)?;
        let drrun = dr_bin.join("drrun.exe");
        let winafl_dll = winafl_dir.join("winafl.dll");
        let log_dir = match args.log_dir.as_deref() {
            Some(d) if !d.trim().is_empty() => {
                let p = PathBuf::from(validate_no_ctrl(d, "log_dir")?);
                std::fs::create_dir_all(&p)?;
                p
            }
            _ => {
                let p =
                    std::env::temp_dir().join(format!("umbra_winafl_dbg_{}", std::process::id()));
                std::fs::create_dir_all(&p)?;
                p
            }
        };
        let started = SystemTime::now();
        let mut cli = vec![
            "-ops".to_string(),
            "-msgbox_mask 0".to_string(),
            "-c".to_string(),
            winafl_dll.to_string_lossy().into_owned(),
            "-debug".to_string(),
        ];
        append_winafl_client_args(
            &mut cli,
            ClientArgs {
                target_module: &target_module,
                method: method.as_deref(),
                offset: offset.as_deref(),
                coverage_modules: &args.coverage_modules,
                fuzz_iterations: Some(args.fuzz_iterations),
                nargs: args.nargs,
                callconv: callconv.as_deref(),
            },
        );
        cli.push("--".to_string());
        cli.push(target.to_string_lossy().into_owned());
        cli.extend(args.target_args.clone());

        let (exit_code, output) =
            run_bounded_cli(&drrun, &cli, Some(&log_dir), timeout, "drrun winafl -debug").await?;
        let mut log_candidates = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&log_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if p.is_file() && name.starts_with("afl.") && name.ends_with(".log") {
                    if let Ok(meta) = entry.metadata() {
                        let mtime = meta.modified().ok();
                        if mtime.is_some_and(|t| t >= started) || log_candidates.is_empty() {
                            log_candidates.push((mtime, p));
                        }
                    }
                }
            }
        }
        log_candidates.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let log_path = log_candidates.into_iter().next().map(|(_, p)| p);
        let log_excerpt = log_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .map(|bytes| {
                let marker = b"Coverage map follows:";
                let cut = bytes
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .unwrap_or(bytes.len())
                    .min(MAX_LOG_BYTES);
                String::from_utf8_lossy(&bytes[..cut])
                    .trim_end()
                    .to_string()
            })
            .unwrap_or_default();
        Ok(json!({
            "target_path": target,
            "target_module": target_module,
            "target_method": method,
            "target_offset": offset,
            "fuzz_iterations": args.fuzz_iterations,
            "exit_code": exit_code,
            "log_dir": log_dir,
            "log_path": log_path,
            "log_excerpt": log_excerpt,
            "output_tail": output.trim(),
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (
            timeout,
            target,
            target_module,
            method,
            offset,
            callconv,
            winafl_dir,
        );
        unreachable!()
    }
}

async fn handle_fuzz(arguments: Value) -> Result<Value> {
    let args: WinAflFuzzArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.winafl.fuzz arguments: {e}"),
        })?;
    let _timeout = validate_timeout_ms(args.timeout_ms)?;
    let arch = validate_arch(&args.arch)?;
    if args.duration_seconds == 0 || args.duration_seconds > MAX_FUZZ_DURATION_SECS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "duration_seconds must be within 1..={MAX_FUZZ_DURATION_SECS}, got {}",
                args.duration_seconds
            ),
        });
    }
    if args.exec_timeout_ms == 0 || args.exec_timeout_ms > MAX_EXEC_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "exec_timeout_ms must be within 1..={MAX_EXEC_TIMEOUT_MS}, got {}",
                args.exec_timeout_ms
            ),
        });
    }
    if args.fuzz_iterations == 0 || args.fuzz_iterations > MAX_FUZZ_ITERATIONS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "fuzz_iterations must be within 1..={MAX_FUZZ_ITERATIONS}, got {}",
                args.fuzz_iterations
            ),
        });
    }
    let input_str = validate_no_ctrl(&args.input_dir, "input_dir")?;
    let input_dir = PathBuf::from(&input_str);
    if !input_dir.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("input_dir not found: '{}'", input_dir.display()),
        });
    }
    let output_str = validate_no_ctrl(&args.output_dir, "output_dir")?;
    let output_dir = PathBuf::from(&output_str);
    if output_dir.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("output_dir '{}' is an existing file", output_dir.display()),
        });
    }
    if output_dir.is_dir() && !args.overwrite {
        let mut iter = std::fs::read_dir(&output_dir)?;
        if iter.next().is_some() {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_dir '{}' already exists and is non-empty (pass overwrite=true)",
                    output_dir.display()
                ),
            });
        }
    }
    let target = validate_existing_file(&args.target_path, "target_path")?;
    let target_module = validate_no_ctrl(&args.target_module, "target_module")?;
    let (method, offset) =
        validate_method_or_offset(args.target_method.as_deref(), args.target_offset.as_deref())?;
    let callconv = validate_callconv(args.callconv.as_deref())?;
    let dict = match args.dictionary_path.as_deref() {
        Some(p) if !p.trim().is_empty() => Some(validate_existing_file(p, "dictionary_path")?),
        _ => None,
    };
    let winafl_dir = resolve_winafl_dir(args.winafl_dir.as_deref(), arch)?;
    #[cfg(windows)]
    {
        let dr_bin = resolve_dynamorio_bin_dir(args.dynamorio_dir.as_deref(), arch)?;
        if output_dir.is_dir() && args.overwrite {
            let _ = std::fs::remove_dir_all(&output_dir);
        }
        std::fs::create_dir_all(&output_dir)?;
        let afl_fuzz = winafl_dir.join("afl-fuzz.exe");
        let mut cli = vec![
            "-i".to_string(),
            input_dir.to_string_lossy().into_owned(),
            "-o".to_string(),
            output_dir.to_string_lossy().into_owned(),
            "-D".to_string(),
            dr_bin.to_string_lossy().into_owned(),
            "-t".to_string(),
            args.exec_timeout_ms.to_string(),
        ];
        if let Some(ref d) = dict {
            cli.push("-x".to_string());
            cli.push(d.to_string_lossy().into_owned());
        }
        if let Some(ref mem) = args.memory_limit_mb {
            let clean_mem = validate_no_ctrl(mem, "memory_limit_mb")?;
            cli.push("-m".to_string());
            cli.push(clean_mem);
        }
        cli.push("--".to_string());
        append_winafl_client_args(
            &mut cli,
            ClientArgs {
                target_module: &target_module,
                method: method.as_deref(),
                offset: offset.as_deref(),
                coverage_modules: &args.coverage_modules,
                fuzz_iterations: Some(args.fuzz_iterations),
                nargs: args.nargs,
                callconv: callconv.as_deref(),
            },
        );
        cli.push("--".to_string());
        cli.push(target.to_string_lossy().into_owned());
        cli.extend(args.target_args.clone());

        let mut cmd = Command::new(&afl_fuzz);
        cmd.args(&cli)
            .current_dir(&winafl_dir)
            .env("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
            .env("AFL_NO_UI", "1")
            .env("DYNAMORIO_OPTIONS", "-msgbox_mask 0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
            message: format!("failed spawning afl-fuzz.exe: {e}"),
        })?;
        let job = child
            .raw_handle()
            .and_then(win_job::WinJob::create_and_assign);
        let pid = child.id();
        let buf = Arc::new(StdMutex::new(Vec::new()));
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(drain_tail(stdout, Arc::clone(&buf)));
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(drain_tail(stderr, Arc::clone(&buf)));
        }

        let started = Instant::now();
        let deadline = started + Duration::from_secs(args.duration_seconds as u64);
        let mut early_exit = None;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                early_exit = status.code();
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            time::sleep(Duration::from_millis(250)).await;
        }
        drop(job);
        if early_exit.is_none() {
            if let Some(p) = pid {
                kill_process_tree(p).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        time::sleep(Duration::from_millis(100)).await;
        let out_tail = buf
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default();
        if let Some(code) = early_exit {
            if code != 0 && !output_dir.join("fuzzer_stats").is_file() {
                return Err(DebugError::Com {
                    message: format!("WinAFL afl-fuzz exited early ({code}): {}", out_tail.trim()),
                });
            }
        }
        let inspect_args = AflInspectOutputArgs {
            output_dir: output_dir.to_string_lossy().into_owned(),
            instance: None,
            artifact_kind: "crashes".to_string(),
            offset: 0,
            limit: 50,
            plot_tail: 10,
            include_preview_hex: false,
        };
        let mut summary = inspect_afl_dir(&inspect_args)?;
        summary["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
        summary["duration_seconds"] = json!(args.duration_seconds);
        summary["early_exit_code"] = json!(early_exit);
        summary["output_tail"] = json!(out_tail.trim());
        Ok(summary)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            target,
            target_module,
            method,
            offset,
            callconv,
            dict,
            winafl_dir,
        );
        unreachable!()
    }
}

async fn handle_minimize(arguments: Value) -> Result<Value> {
    let args: WinAflMinimizeArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.winafl.minimize arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let arch = validate_arch(&args.arch)?;
    if args.exec_timeout_ms == 0 || args.exec_timeout_ms > MAX_EXEC_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "exec_timeout_ms must be within 1..={MAX_EXEC_TIMEOUT_MS}, got {}",
                args.exec_timeout_ms
            ),
        });
    }
    let input_file = validate_existing_file(&args.input_file, "input_file")?;
    let output_str = validate_no_ctrl(&args.output_file, "output_file")?;
    let output_file = PathBuf::from(&output_str);
    if output_file.exists() && !args.overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "output_file '{}' already exists (pass overwrite=true)",
                output_file.display()
            ),
        });
    }
    if let Some(parent) = output_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let target = validate_existing_file(&args.target_path, "target_path")?;
    let target_module = validate_no_ctrl(&args.target_module, "target_module")?;
    let (method, offset) =
        validate_method_or_offset(args.target_method.as_deref(), args.target_offset.as_deref())?;
    let callconv = validate_callconv(args.callconv.as_deref())?;
    let winafl_dir = resolve_winafl_dir(args.winafl_dir.as_deref(), arch)?;
    #[cfg(windows)]
    {
        let afl_tmin = winafl_dir.join("afl-tmin.exe");
        if !afl_tmin.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("afl-tmin.exe not found in '{}'", winafl_dir.display()),
            });
        }
        let dr_bin = resolve_dynamorio_bin_dir(args.dynamorio_dir.as_deref(), arch)?;
        let mut cli = vec![
            "-i".to_string(),
            input_file.to_string_lossy().into_owned(),
            "-o".to_string(),
            output_file.to_string_lossy().into_owned(),
            "-D".to_string(),
            dr_bin.to_string_lossy().into_owned(),
            "-t".to_string(),
            args.exec_timeout_ms.to_string(),
            "--".to_string(),
        ];
        append_winafl_client_args(
            &mut cli,
            ClientArgs {
                target_module: &target_module,
                method: method.as_deref(),
                offset: offset.as_deref(),
                coverage_modules: &args.coverage_modules,
                fuzz_iterations: None,
                nargs: args.nargs,
                callconv: callconv.as_deref(),
            },
        );
        cli.push("--".to_string());
        cli.push(target.to_string_lossy().into_owned());
        cli.extend(args.target_args.clone());

        let (exit_code, output) =
            run_bounded_cli(&afl_tmin, &cli, Some(&winafl_dir), timeout, "afl-tmin").await?;
        if exit_code != Some(0) || !output_file.is_file() {
            return Err(DebugError::Com {
                message: format!("afl-tmin failed ({exit_code:?}): {}", output.trim()),
            });
        }
        let input_bytes = std::fs::metadata(&input_file).map(|m| m.len()).unwrap_or(0);
        let output_bytes = std::fs::metadata(&output_file)
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(json!({
            "input_file": input_file,
            "output_file": output_file,
            "input_bytes": input_bytes,
            "output_bytes": output_bytes,
            "exit_code": exit_code,
            "output_tail": output.trim(),
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (
            timeout,
            input_file,
            output_file,
            target,
            target_module,
            method,
            offset,
            callconv,
            winafl_dir,
        );
        unreachable!()
    }
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "inspect_output" => handle_inspect_output(arguments).await,
        "debug_target" => handle_debug_target(arguments).await,
        "fuzz" => handle_fuzz(arguments).await,
        "minimize" => handle_minimize(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown fuzzing.winafl operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn validates_missing_dirs_xor_bounds_and_offline_inspect() {
        let missing = dispatch(
            "info",
            json!({
                "winafl_dir": "Z:/does/not/exist/winafl"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(missing, DebugError::NotSupported { .. }));

        let temp = std::env::temp_dir().join(format!("umbra_winafl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        let out_dir = temp.join("out");
        let crashes_dir = out_dir.join("crashes");
        let queue_dir = out_dir.join("queue");
        let hangs_dir = out_dir.join("hangs");
        std::fs::create_dir_all(&crashes_dir).unwrap();
        std::fs::create_dir_all(&queue_dir).unwrap();
        std::fs::create_dir_all(&hangs_dir).unwrap();
        let dummy_exe = temp.join("target.exe");
        std::fs::write(&dummy_exe, b"MZ").unwrap();
        std::fs::write(
            out_dir.join("fuzzer_stats"),
            "start_time : 100\nexecs_done : 42\nbitmap_cvg : 12.50%\n",
        )
        .unwrap();
        std::fs::write(
            out_dir.join("plot_data"),
            "# unix_time, cycles_done\n100, 0\n101, 1\n",
        )
        .unwrap();
        std::fs::write(crashes_dir.join("README.txt"), "readme").unwrap();
        std::fs::write(crashes_dir.join("id_000000"), b"\x41\x42\x43").unwrap();
        std::fs::write(queue_dir.join("id_000000"), b"seed").unwrap();

        let inspected = dispatch(
            "inspect_output",
            json!({
                "output_dir": out_dir.to_string_lossy(),
                "artifact_kind": "crashes",
                "include_preview_hex": true
            }),
        )
        .await
        .unwrap();
        assert_eq!(inspected["fuzzer_stats"]["execs_done"], 42);
        assert_eq!(inspected["counts"]["crashes"], 1);
        assert_eq!(inspected["counts"]["queue"], 1);
        assert_eq!(inspected["total"], 1);
        assert_eq!(inspected["artifacts"][0]["preview_hex"], "414243");
        assert_eq!(inspected["plot_tail"].as_array().unwrap().len(), 2);

        let xor_err = dispatch(
            "debug_target",
            json!({
                "target_path": dummy_exe.to_string_lossy(),
                "target_module": "target.exe",
                "target_method": "fuzz_target",
                "target_offset": "0x1000"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(xor_err, DebugError::InvalidParameter { .. }));

        let cc_err = dispatch(
            "debug_target",
            json!({
                "target_path": dummy_exe.to_string_lossy(),
                "target_module": "target.exe",
                "target_method": "fuzz_target",
                "callconv": "bogus_cc"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(cc_err, DebugError::InvalidParameter { .. }));

        let fuzz_overwrite = dispatch(
            "fuzz",
            json!({
                "input_dir": queue_dir.to_string_lossy(),
                "output_dir": out_dir.to_string_lossy(),
                "target_path": dummy_exe.to_string_lossy(),
                "target_module": "target.exe",
                "target_offset": "0x1000",
                "overwrite": false
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            fuzz_overwrite,
            DebugError::InvalidParameter { .. }
        ));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
