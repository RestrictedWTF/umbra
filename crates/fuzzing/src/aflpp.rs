use crate::afl_output::inspect_afl_dir;
use crate::catalogue::{
    AflInspectOutputArgs, AflppFuzzArgs, AflppInfoArgs, AflppMinimizeArgs, AflppShowmapArgs,
    MAX_EXEC_TIMEOUT_MS, MAX_FUZZ_DURATION_SECS, MAX_SHOWMAP_LIMIT,
};
use crate::winafl::validate_timeout_ms;
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_EXTRA_ENV: usize = 32;
const ALLOWED_MINIMIZE_MODES: &[&str] = &["tmin", "cmin"];
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

fn validate_wsl_distro(distro: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = distro.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b == 0 || b == b'/' || b == b'\\')
    {
        return Err(DebugError::InvalidParameter {
            message: format!("invalid wsl_distro '{raw}'"),
        });
    }
    Ok(Some(raw.to_string()))
}

fn validate_extra_env(env: Option<&BTreeMap<String, String>>) -> Result<Vec<(String, String)>> {
    let Some(map) = env else {
        return Ok(Vec::new());
    };
    if map.len() > MAX_EXTRA_ENV {
        return Err(DebugError::InvalidParameter {
            message: format!("extra_env accepts at most {MAX_EXTRA_ENV} entries"),
        });
    }
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        let key = k.trim();
        let valid_key = !key.is_empty()
            && (key.as_bytes()[0].is_ascii_alphabetic() || key.as_bytes()[0] == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_key {
            return Err(DebugError::InvalidParameter {
                message: format!("invalid extra_env key '{k}'"),
            });
        }
        if v.contains('\0') || v.contains('\r') || v.contains('\n') {
            return Err(DebugError::InvalidParameter {
                message: format!("extra_env value for '{key}' contains NUL or newline"),
            });
        }
        out.push((key.to_string(), v.clone()));
    }
    Ok(out)
}

pub fn to_wsl_path(raw: &str) -> Result<String> {
    let clean = validate_no_ctrl(raw, "path")?;
    if clean.starts_with('/') {
        return Ok(clean);
    }
    let normalized = clean
        .strip_prefix(r"\\?\")
        .unwrap_or(&clean)
        .replace('\\', "/");
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = normalized[2..].trim_start_matches('/');
        return Ok(if rest.is_empty() {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}/{rest}")
        });
    }
    let abs = std::env::current_dir()
        .map_err(|e| DebugError::Com {
            message: format!("failed reading cwd for WSL path translation: {e}"),
        })?
        .join(&clean);
    let abs_str = abs.to_string_lossy().replace('\\', "/");
    let stripped = abs_str.strip_prefix("//?/").unwrap_or(&abs_str);
    let b = stripped.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        let drive = (b[0] as char).to_ascii_lowercase();
        let rest = stripped[2..].trim_start_matches('/');
        return Ok(format!("/mnt/{drive}/{rest}"));
    }
    Ok(stripped.to_string())
}

enum ExecutionMode {
    Native {
        bin_dir: Option<PathBuf>,
    },
    Wsl {
        distro: Option<String>,
        posix_bin_dir: Option<String>,
    },
}

fn resolve_wsl_exe() -> PathBuf {
    if let Some(p) = find_in_path("wsl.exe") {
        return p;
    }
    #[cfg(windows)]
    {
        let modern_path = PathBuf::from(r"C:\Program Files\WSL\wsl.exe");
        if modern_path.is_file() {
            return modern_path;
        }
        if let Some(sysroot) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        {
            let candidate = PathBuf::from(sysroot).join("System32").join("wsl.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
        let default_path = PathBuf::from(r"C:\Windows\System32\wsl.exe");
        if default_path.is_file() {
            return default_path;
        }
    }
    PathBuf::from("wsl.exe")
}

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

fn select_execution_mode(
    aflpp_dir: Option<&str>,
    use_wsl: Option<bool>,
    wsl_distro: Option<&str>,
) -> Result<ExecutionMode> {
    let distro = validate_wsl_distro(wsl_distro)?;
    if let Some(raw_dir) = aflpp_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = validate_no_ctrl(raw_dir, "aflpp_dir")?;
        if cfg!(windows) && use_wsl.unwrap_or(false) {
            let posix = to_wsl_path(&clean)?;
            return Ok(ExecutionMode::Wsl {
                distro,
                posix_bin_dir: Some(posix),
            });
        }
        let dir = PathBuf::from(&clean);
        if !dir.is_dir() {
            return Err(DebugError::NotSupported {
                message: format!("fuzzing.aflpp directory not found: '{}'", dir.display()),
            });
        }
        let has_tool = dir.join("afl-fuzz").is_file()
            || dir.join("afl-fuzz.exe").is_file()
            || dir.join("afl-showmap").is_file();
        if !has_tool {
            return Err(DebugError::NotSupported {
                message: format!("fuzzing.aflpp tools not found in '{}'", dir.display()),
            });
        }
        return Ok(ExecutionMode::Native { bin_dir: Some(dir) });
    }
    if let Some(env_dir) = std::env::var_os("UMBRA_AFLPP_DIR") {
        let s = env_dir.to_string_lossy().into_owned();
        if cfg!(windows) && use_wsl.unwrap_or(false) {
            return Ok(ExecutionMode::Wsl {
                distro,
                posix_bin_dir: Some(to_wsl_path(&s)?),
            });
        }
        let dir = PathBuf::from(&s);
        if !dir.is_dir() {
            return Err(DebugError::NotSupported {
                message: format!("UMBRA_AFLPP_DIR points to missing dir '{}'", dir.display()),
            });
        }
        return Ok(ExecutionMode::Native { bin_dir: Some(dir) });
    }
    let wsl_default = cfg!(windows);
    if use_wsl.unwrap_or(wsl_default) {
        #[cfg(windows)]
        {
            if find_in_path("wsl.exe").is_none()
                && !Path::new(r"C:\Program Files\WSL\wsl.exe").is_file()
                && !Path::new(r"C:\Windows\System32\wsl.exe").is_file()
            {
                return Err(DebugError::NotSupported {
                    message: "WSL (`wsl.exe`) not found for fuzzing.aflpp".to_string(),
                });
            }
        }
        return Ok(ExecutionMode::Wsl {
            distro,
            posix_bin_dir: None,
        });
    }
    if find_in_path("afl-fuzz").is_none() && find_in_path("afl-showmap").is_none() {
        return Err(DebugError::NotSupported {
            message: "AFL++ (`afl-fuzz` / `afl-showmap`) not found in PATH or UMBRA_AFLPP_DIR"
                .to_string(),
        });
    }
    Ok(ExecutionMode::Native { bin_dir: None })
}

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

async fn run_afl_cmd(
    mode: &ExecutionMode,
    tool: &str,
    tool_args: &[String],
    extra_env: &[(String, String)],
    stdin_file: Option<&Path>,
    timeout: Duration,
) -> Result<(Option<i32>, String)> {
    let mut cmd = match mode {
        ExecutionMode::Native { bin_dir } => {
            let exe = match bin_dir {
                Some(dir) => dir.join(tool),
                None => PathBuf::from(tool),
            };
            let mut c = Command::new(exe);
            c.args(tool_args);
            c.env("AFL_SKIP_CPUFREQ", "1");
            c.env("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1");
            c.env("AFL_NO_UI", "1");
            for (k, v) in extra_env {
                c.env(k, v);
            }
            c
        }
        ExecutionMode::Wsl {
            distro,
            posix_bin_dir,
        } => {
            let mut c = Command::new(resolve_wsl_exe());
            if let Some(d) = distro {
                c.arg("-d").arg(d);
            }
            c.arg("--")
                .arg("env")
                .arg("AFL_SKIP_CPUFREQ=1")
                .arg("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1")
                .arg("AFL_NO_UI=1");
            for (k, v) in extra_env {
                c.arg(format!("{k}={v}"));
            }
            let tool_cmd = match posix_bin_dir {
                Some(dir) => format!("{}/{tool}", dir.trim_end_matches('/')),
                None => tool.to_string(),
            };
            c.arg(tool_cmd);
            c.args(tool_args);
            c
        }
    };

    if let Some(stdin_path) = stdin_file {
        let f = std::fs::File::open(stdin_path).map_err(|e| DebugError::InvalidParameter {
            message: format!("failed opening input_file '{}': {e}", stdin_path.display()),
        })?;
        cmd.stdin(Stdio::from(f));
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("failed to launch {tool}: {e}"),
    })?;
    let buf = Arc::new(StdMutex::new(Vec::new()));
    let out_task = child
        .stdout
        .take()
        .map(|stdout| tokio::spawn(drain_tail(stdout, Arc::clone(&buf))));
    let err_task = child
        .stderr
        .take()
        .map(|stderr| tokio::spawn(drain_tail(stderr, Arc::clone(&buf))));
    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Com {
            message: format!("error waiting for {tool}: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(t) = out_task {
                t.abort();
            }
            if let Some(t) = err_task {
                t.abort();
            }
            return Err(DebugError::Timeout);
        }
    };
    if let Some(t) = out_task {
        let _ = time::timeout(Duration::from_secs(2), t).await;
    }
    if let Some(t) = err_task {
        let _ = time::timeout(Duration::from_secs(2), t).await;
    }
    let output = buf
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    Ok((status.code(), output))
}

async fn resolve_tool_location(
    mode: &ExecutionMode,
    tool: &str,
    timeout: Duration,
) -> Option<String> {
    match mode {
        ExecutionMode::Native { bin_dir } => {
            if let Some(dir) = bin_dir {
                let p = dir.join(tool);
                if p.is_file() {
                    return Some(p.to_string_lossy().into_owned());
                }
                return None;
            }
            find_in_path(tool).map(|p| p.to_string_lossy().into_owned())
        }
        ExecutionMode::Wsl { .. } => {
            let probe = vec![
                "-c".to_string(),
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:\"$PATH\" command -v \"$1\"".to_string(),
                "_".to_string(),
                tool.to_string(),
            ];
            let (code, out) = run_afl_cmd(mode, "sh", &probe, &[], None, timeout)
                .await
                .ok()?;
            if code == Some(0) {
                if let Some(found) = out
                    .lines()
                    .map(str::trim)
                    .find(|l| l.starts_with('/'))
                    .map(str::to_string)
                {
                    return Some(found);
                }
            }
            let (code, out) = run_afl_cmd(mode, "which", &[tool.to_string()], &[], None, timeout)
                .await
                .ok()?;
            if code == Some(0) {
                out.lines()
                    .map(str::trim)
                    .find(|l| l.starts_with('/'))
                    .map(str::to_string)
            } else {
                None
            }
        }
    }
}

fn prepare_path_arg(raw: &str, use_wsl: bool, label: &str) -> Result<String> {
    let clean = validate_no_ctrl(raw, label)?;
    if use_wsl {
        to_wsl_path(&clean)
    } else {
        Ok(clean)
    }
}

fn host_file_exists_when_non_posix(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') && cfg!(windows) {
        return true;
    }
    Path::new(trimmed).is_file()
}

fn host_dir_exists_when_non_posix(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') && cfg!(windows) {
        return true;
    }
    Path::new(trimmed).is_dir()
}

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: AflppInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.aflpp.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let mode = select_execution_mode(
        args.aflpp_dir.as_deref(),
        args.use_wsl,
        args.wsl_distro.as_deref(),
    )?;
    let using_wsl = matches!(mode, ExecutionMode::Wsl { .. });
    let mut tools = serde_json::Map::new();
    for tool in ["afl-fuzz", "afl-showmap", "afl-tmin", "afl-cmin", "afl-cc"] {
        let loc = resolve_tool_location(&mode, tool, timeout).await;
        tools.insert(tool.to_string(), json!(loc));
    }
    let has_afl_fuzz = !tools["afl-fuzz"].is_null();
    if !has_afl_fuzz {
        return Err(DebugError::NotSupported {
            message: "AFL++ `afl-fuzz` binary not found in configured native or WSL environment"
                .to_string(),
        });
    }
    let (_, ver_out) = run_afl_cmd(
        &mode,
        "afl-fuzz",
        &["--version".to_string()],
        &[],
        None,
        timeout,
    )
    .await
    .unwrap_or((None, String::new()));
    let version = ver_out
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string);
    Ok(json!({
        "use_wsl": using_wsl,
        "wsl_distro": args.wsl_distro,
        "version": version,
        "tools": tools,
    }))
}

async fn handle_inspect_output(arguments: Value) -> Result<Value> {
    let args: AflInspectOutputArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.aflpp.inspect_output arguments: {e}"),
        })?;
    tokio::task::spawn_blocking(move || inspect_afl_dir(&args))
        .await
        .map_err(|e| DebugError::Com {
            message: format!("inspect_output task panicked: {e}"),
        })?
}

async fn handle_showmap(arguments: Value) -> Result<Value> {
    let args: AflppShowmapArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.aflpp.showmap arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    if args.exec_timeout_ms == 0 || args.exec_timeout_ms > MAX_EXEC_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "exec_timeout_ms must be within 1..={MAX_EXEC_TIMEOUT_MS}, got {}",
                args.exec_timeout_ms
            ),
        });
    }
    if args.limit == 0 || args.limit > MAX_SHOWMAP_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_SHOWMAP_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let extra_env = validate_extra_env(args.extra_env.as_ref())?;
    let mode = select_execution_mode(
        args.aflpp_dir.as_deref(),
        args.use_wsl,
        args.wsl_distro.as_deref(),
    )?;
    let use_wsl = matches!(mode, ExecutionMode::Wsl { .. });
    if !host_file_exists_when_non_posix(&args.target_path) {
        return Err(DebugError::InvalidParameter {
            message: format!("target_path not found: '{}'", args.target_path),
        });
    }
    if !host_file_exists_when_non_posix(&args.input_file) {
        return Err(DebugError::InvalidParameter {
            message: format!("input_file not found: '{}'", args.input_file),
        });
    }
    let target_arg = prepare_path_arg(&args.target_path, use_wsl, "target_path")?;
    let input_arg = prepare_path_arg(&args.input_file, use_wsl, "input_file")?;
    let temp_map = if args
        .output_map
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        None
    } else {
        Some(std::env::temp_dir().join(format!("umbra_aflpp_map_{}.txt", std::process::id())))
    };
    let map_host_path = match args.output_map.as_deref() {
        Some(p) if !p.trim().is_empty() => PathBuf::from(validate_no_ctrl(p, "output_map")?),
        _ => temp_map.clone().unwrap(),
    };
    if let Some(parent) = map_host_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let map_arg = prepare_path_arg(&map_host_path.to_string_lossy(), use_wsl, "output_map")?;

    let mut cli = vec![
        "-q".to_string(),
        "-t".to_string(),
        args.exec_timeout_ms.to_string(),
        "-o".to_string(),
        map_arg,
    ];
    if args.qemu_mode {
        cli.push("-Q".to_string());
    }
    if args.non_instrumented {
        cli.push("-n".to_string());
    }
    cli.push("--".to_string());
    cli.push(target_arg);
    let mut uses_at_file = false;
    for a in &args.target_args {
        if a == "@@" {
            uses_at_file = true;
            cli.push(input_arg.clone());
        } else {
            cli.push(a.clone());
        }
    }
    let stdin_host_path = if uses_at_file {
        None
    } else {
        Some(PathBuf::from(args.input_file.trim()))
    };
    let stdin_ref = stdin_host_path.as_deref().filter(|p| p.is_file());
    let (exit_code, output) =
        run_afl_cmd(&mode, "afl-showmap", &cli, &extra_env, stdin_ref, timeout).await?;

    let map_text = std::fs::read_to_string(&map_host_path).unwrap_or_default();
    if let Some(ref tmp) = temp_map {
        let _ = std::fs::remove_file(tmp);
    }
    if map_text.is_empty() && exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!("afl-showmap failed ({exit_code:?}): {}", output.trim()),
        });
    }

    let mut edges = Vec::new();
    let mut total_edges = 0usize;
    let mut total_hits: u64 = 0;
    for line in map_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_edges += 1;
        let (edge_id, count) = if let Some((id_str, cnt_str)) = trimmed.split_once(':') {
            (
                id_str.trim().to_string(),
                cnt_str.trim().parse::<u64>().unwrap_or(1),
            )
        } else {
            (trimmed.to_string(), 1)
        };
        total_hits = total_hits.saturating_add(count);
        if edges.len() < args.limit {
            edges.push(json!({ "edge": edge_id, "count": count }));
        }
    }
    Ok(json!({
        "target_path": args.target_path,
        "input_file": args.input_file,
        "output_map": if temp_map.is_none() { json!(map_host_path) } else { Value::Null },
        "use_wsl": use_wsl,
        "qemu_mode": args.qemu_mode,
        "non_instrumented": args.non_instrumented,
        "exit_code": exit_code,
        "unique_edges": total_edges,
        "total_hits": total_hits,
        "returned": edges.len(),
        "truncated": edges.len() < total_edges,
        "edges": edges,
        "output_tail": output.trim(),
    }))
}

async fn handle_fuzz(arguments: Value) -> Result<Value> {
    let args: AflppFuzzArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.aflpp.fuzz arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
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
    let extra_env = validate_extra_env(args.extra_env.as_ref())?;
    let mode = select_execution_mode(
        args.aflpp_dir.as_deref(),
        args.use_wsl,
        args.wsl_distro.as_deref(),
    )?;
    let use_wsl = matches!(mode, ExecutionMode::Wsl { .. });
    if !host_dir_exists_when_non_posix(&args.input_dir) {
        return Err(DebugError::InvalidParameter {
            message: format!("input_dir not found: '{}'", args.input_dir),
        });
    }
    if !host_file_exists_when_non_posix(&args.target_path) {
        return Err(DebugError::InvalidParameter {
            message: format!("target_path not found: '{}'", args.target_path),
        });
    }
    let output_host = PathBuf::from(validate_no_ctrl(&args.output_dir, "output_dir")?);
    if output_host.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("output_dir '{}' is an existing file", output_host.display()),
        });
    }
    if output_host.is_dir() && !args.overwrite {
        let mut iter = std::fs::read_dir(&output_host)?;
        if iter.next().is_some() {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_dir '{}' already exists and is non-empty (pass overwrite=true)",
                    output_host.display()
                ),
            });
        }
    }
    if !args.output_dir.trim().starts_with('/') {
        if output_host.is_dir() && args.overwrite {
            let _ = std::fs::remove_dir_all(&output_host);
        }
        std::fs::create_dir_all(&output_host)?;
    }

    let in_arg = prepare_path_arg(&args.input_dir, use_wsl, "input_dir")?;
    let out_arg = prepare_path_arg(&args.output_dir, use_wsl, "output_dir")?;
    let target_arg = prepare_path_arg(&args.target_path, use_wsl, "target_path")?;
    let dict_arg = match args.dictionary_path.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            if !host_file_exists_when_non_posix(p) {
                return Err(DebugError::InvalidParameter {
                    message: format!("dictionary_path not found: '{p}'"),
                });
            }
            Some(prepare_path_arg(p, use_wsl, "dictionary_path")?)
        }
        _ => None,
    };

    let mut cli = vec![
        "-i".to_string(),
        in_arg,
        "-o".to_string(),
        out_arg,
        "-V".to_string(),
        args.duration_seconds.to_string(),
        "-t".to_string(),
        args.exec_timeout_ms.to_string(),
    ];
    if let Some(d) = dict_arg {
        cli.push("-x".to_string());
        cli.push(d);
    }
    if args.qemu_mode {
        cli.push("-Q".to_string());
    }
    if args.non_instrumented {
        cli.push("-n".to_string());
    }
    cli.push("--".to_string());
    cli.push(target_arg);
    cli.extend(args.target_args.clone());

    let started = Instant::now();
    let (exit_code, output) =
        run_afl_cmd(&mode, "afl-fuzz", &cli, &extra_env, None, timeout).await?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if exit_code != Some(0)
        && (!output_host.is_dir()
            || inspect_afl_dir(&AflInspectOutputArgs {
                output_dir: output_host.to_string_lossy().into_owned(),
                instance: None,
                artifact_kind: "crashes".to_string(),
                offset: 0,
                limit: 1,
                plot_tail: 0,
                include_preview_hex: false,
            })
            .map(|v| v["fuzzer_stats"].is_null())
            .unwrap_or(true))
    {
        return Err(DebugError::Com {
            message: format!("afl-fuzz failed ({exit_code:?}): {}", output.trim()),
        });
    }
    let mut summary = if output_host.is_dir() {
        inspect_afl_dir(&AflInspectOutputArgs {
            output_dir: output_host.to_string_lossy().into_owned(),
            instance: None,
            artifact_kind: "crashes".to_string(),
            offset: 0,
            limit: 50,
            plot_tail: 10,
            include_preview_hex: false,
        })?
    } else {
        json!({ "output_dir": args.output_dir })
    };
    summary["use_wsl"] = json!(use_wsl);
    summary["duration_seconds"] = json!(args.duration_seconds);
    summary["elapsed_ms"] = json!(elapsed_ms);
    summary["exit_code"] = json!(exit_code);
    summary["output_tail"] = json!(output.trim());
    Ok(summary)
}

async fn handle_minimize(arguments: Value) -> Result<Value> {
    let args: AflppMinimizeArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid fuzzing.aflpp.minimize arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let min_mode = args.mode.trim();
    if !ALLOWED_MINIMIZE_MODES.contains(&min_mode) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported minimize mode '{}' (expected tmin or cmin)",
                args.mode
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
    let mode = select_execution_mode(
        args.aflpp_dir.as_deref(),
        args.use_wsl,
        args.wsl_distro.as_deref(),
    )?;
    let use_wsl = matches!(mode, ExecutionMode::Wsl { .. });
    if min_mode == "tmin" {
        if !host_file_exists_when_non_posix(&args.input_path) {
            return Err(DebugError::InvalidParameter {
                message: format!("input_path file not found: '{}'", args.input_path),
            });
        }
        let out_p = Path::new(args.output_path.trim());
        if out_p.exists() && !args.overwrite {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_path '{}' already exists (pass overwrite=true)",
                    out_p.display()
                ),
            });
        }
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !args.output_path.trim().starts_with('/') {
                std::fs::create_dir_all(parent)?;
            }
        }
    } else {
        if !host_dir_exists_when_non_posix(&args.input_path) {
            return Err(DebugError::InvalidParameter {
                message: format!("input_path directory not found: '{}'", args.input_path),
            });
        }
        let out_p = Path::new(args.output_path.trim());
        if out_p.is_dir() && !args.overwrite {
            let mut iter = std::fs::read_dir(out_p)?;
            if iter.next().is_some() {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "output_path '{}' already exists and is non-empty (pass overwrite=true)",
                        out_p.display()
                    ),
                });
            }
        }
        if !args.output_path.trim().starts_with('/') {
            std::fs::create_dir_all(out_p)?;
        }
    }
    if !host_file_exists_when_non_posix(&args.target_path) {
        return Err(DebugError::InvalidParameter {
            message: format!("target_path not found: '{}'", args.target_path),
        });
    }
    let in_arg = prepare_path_arg(&args.input_path, use_wsl, "input_path")?;
    let out_arg = prepare_path_arg(&args.output_path, use_wsl, "output_path")?;
    let target_arg = prepare_path_arg(&args.target_path, use_wsl, "target_path")?;
    let tool = if min_mode == "tmin" {
        "afl-tmin"
    } else {
        "afl-cmin"
    };
    let mut cli = vec![
        "-i".to_string(),
        in_arg,
        "-o".to_string(),
        out_arg,
        "-t".to_string(),
        args.exec_timeout_ms.to_string(),
    ];
    if args.qemu_mode {
        cli.push("-Q".to_string());
    }
    cli.push("--".to_string());
    cli.push(target_arg);
    cli.extend(args.target_args.clone());

    let (exit_code, output) = run_afl_cmd(&mode, tool, &cli, &[], None, timeout).await?;
    if exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!("{tool} failed ({exit_code:?}): {}", output.trim()),
        });
    }
    let input_bytes = std::fs::metadata(args.input_path.trim())
        .map(|m| m.len())
        .ok();
    let output_bytes = std::fs::metadata(args.output_path.trim())
        .map(|m| m.len())
        .ok();
    Ok(json!({
        "mode": min_mode,
        "use_wsl": use_wsl,
        "input_path": args.input_path,
        "output_path": args.output_path,
        "input_bytes": input_bytes,
        "output_bytes": output_bytes,
        "exit_code": exit_code,
        "output_tail": output.trim(),
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "inspect_output" => handle_inspect_output(arguments).await,
        "showmap" => handle_showmap(arguments).await,
        "fuzz" => handle_fuzz(arguments).await,
        "minimize" => handle_minimize(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown fuzzing.aflpp operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validates_paths_modes_env_and_default_layout() {
        let missing = dispatch(
            "info",
            json!({
                "aflpp_dir": "Z:/does/not/exist/aflpp",
                "use_wsl": false
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(missing, DebugError::NotSupported { .. }));

        assert_eq!(
            to_wsl_path(r"C:\Dev\probe.bin").unwrap(),
            "/mnt/c/Dev/probe.bin"
        );
        assert_eq!(to_wsl_path("/tmp/probe.bin").unwrap(), "/tmp/probe.bin");

        let temp = std::env::temp_dir().join(format!("umbra_aflpp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        let default_dir = temp.join("out").join("default");
        std::fs::create_dir_all(default_dir.join("queue")).unwrap();
        std::fs::create_dir_all(default_dir.join("crashes")).unwrap();
        std::fs::write(
            default_dir.join("fuzzer_stats"),
            "execs_done : 99\npaths_total : 4\n",
        )
        .unwrap();
        std::fs::write(
            default_dir.join("queue").join("id_000000_orig_seed"),
            b"abcd",
        )
        .unwrap();
        let target = temp.join("probe");
        std::fs::write(&target, b"\x7fELF").unwrap();

        let inspected = dispatch(
            "inspect_output",
            json!({
                "output_dir": temp.join("out").to_string_lossy(),
                "artifact_kind": "queue"
            }),
        )
        .await
        .unwrap();
        assert_eq!(inspected["instance"], "default");
        assert_eq!(inspected["fuzzer_stats"]["execs_done"], 99);
        assert_eq!(inspected["total"], 1);

        let bad_env = dispatch(
            "showmap",
            json!({
                "target_path": target.to_string_lossy(),
                "input_file": default_dir.join("queue").join("id_000000_orig_seed").to_string_lossy(),
                "extra_env": { "BAD-KEY": "1" }
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_env, DebugError::InvalidParameter { .. }));

        let bad_mode = dispatch(
            "minimize",
            json!({
                "mode": "invalid",
                "input_path": default_dir.join("queue").join("id_000000_orig_seed").to_string_lossy(),
                "output_path": temp.join("min.out").to_string_lossy(),
                "target_path": target.to_string_lossy()
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_mode, DebugError::InvalidParameter { .. }));

        let overwrite_guard = dispatch(
            "fuzz",
            json!({
                "input_dir": default_dir.join("queue").to_string_lossy(),
                "output_dir": temp.join("out").to_string_lossy(),
                "target_path": target.to_string_lossy(),
                "overwrite": false
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            overwrite_guard,
            DebugError::InvalidParameter { .. }
        ));

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn resolve_wsl_exe_returns_valid_fallback() {
        let exe = resolve_wsl_exe();
        assert!(!exe.as_os_str().is_empty());
        #[cfg(windows)]
        {
            if Path::new(r"C:\Windows\System32\wsl.exe").is_file() {
                assert!(exe.is_file());
            }
        }
    }
}
