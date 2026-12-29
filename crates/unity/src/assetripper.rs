use crate::catalogue::{
    AssetRipperExportArgs, AssetRipperInspectArgs, UnityInfoArgs, DEFAULT_INFO_TIMEOUT_MS,
    DEFAULT_TIMEOUT_MS, MAX_QUERY_LIMIT,
};
use crate::metadata::{
    ensure_output_dir_ready, resolve_exe, run_cli, summarize_dir, validate_non_empty,
    validate_timeout_ms,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn resolve_assetripper(explicit: Option<&str>) -> Result<PathBuf> {
    resolve_exe(
        explicit,
        "UMBRA_ASSETRIPPER_PATH",
        &[
            r"C:\Dev\assetripper\AssetRipper.GUI.Free.exe",
            r"C:\Dev\assetripper\AssetRipper.exe",
        ],
        &["AssetRipper.GUI.Free.exe", "AssetRipper.GUI.Free"],
        "AssetRipper",
    )
}

fn read_cstr(buf: &[u8], pos: &mut usize) -> Option<String> {
    let start = *pos;
    let rel_end = buf.get(start..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&buf[start..start + rel_end]).into_owned();
    *pos = start + rel_end + 1;
    Some(s)
}

fn read_u32_be(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = buf.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_be(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = buf.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn inspect_unity_path(path: &Path, offset: usize, limit: usize) -> Result<Value> {
    if limit == 0 || limit > MAX_QUERY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_QUERY_LIMIT}"),
        });
    }
    if path.is_dir() {
        let mut all_assets = Vec::new();
        let mut stack = vec![path.to_path_buf()];
        let mut counts = serde_json::Map::new();
        let mut managed = 0usize;
        let mut bundles = 0usize;
        let mut assets = 0usize;
        let mut has_global_metadata = false;
        let mut has_game_assembly = false;
        let mut has_global_game_managers = false;
        let mut scanned = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                if scanned >= 20_000 {
                    break;
                }
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                scanned += 1;
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let rel = p.strip_prefix(path).unwrap_or(&p).display().to_string();
                let rel_l = rel.replace('\\', "/").to_ascii_lowercase();
                let keep = name.ends_with(".assets")
                    || name.ends_with(".bundle")
                    || name.ends_with(".unity3d")
                    || name.ends_with(".ress")
                    || name.ends_with(".resource")
                    || name.starts_with("level")
                    || name == "globalgamemanagers"
                    || name == "sharedassets0.assets"
                    || name == "global-metadata.dat"
                    || name == "gameassembly.dll"
                    || name == "libil2cpp.so"
                    || (rel_l.contains("/managed/") && name.ends_with(".dll"));
                if name == "global-metadata.dat" {
                    has_global_metadata = true;
                } else if name == "gameassembly.dll" || name == "libil2cpp.so" {
                    has_game_assembly = true;
                } else if name == "globalgamemanagers" {
                    has_global_game_managers = true;
                }
                if name.ends_with(".bundle") || name.ends_with(".unity3d") {
                    bundles += 1;
                } else if name.ends_with(".assets") {
                    assets += 1;
                } else if rel_l.contains("/managed/") && name.ends_with(".dll") {
                    managed += 1;
                }
                if keep {
                    let size = p.metadata().map(|m| m.len()).unwrap_or(0);
                    all_assets.push(json!({ "path": rel, "size_bytes": size }));
                }
            }
        }
        counts.insert("bundles".into(), json!(bundles));
        counts.insert("assets_files".into(), json!(assets));
        counts.insert("managed_dlls".into(), json!(managed));
        let total = all_assets.len();
        let page: Vec<Value> = all_assets.into_iter().skip(offset).take(limit).collect();
        return Ok(json!({
            "path": path.display().to_string(),
            "kind": "directory",
            "has_global_metadata": has_global_metadata,
            "has_il2cpp_binary": has_game_assembly,
            "has_global_game_managers": has_global_game_managers,
            "counts": counts,
            "total_matched": total,
            "offset": offset,
            "limit": limit,
            "files": page,
        }));
    }
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("Path not found: '{}'", path.display()),
        });
    }
    let file_size = path.metadata()?.len();
    let mut file = File::open(path)?;
    let read_n = file_size.min(512) as usize;
    let mut buf = vec![0u8; read_n];
    file.read_exact(&mut buf)?;

    let mut pos = 0usize;
    let signature = read_cstr(&buf, &mut pos).unwrap_or_default();
    if matches!(signature.as_str(), "UnityFS" | "UnityRaw" | "UnityWeb") {
        let format_version = read_u32_be(&buf, &mut pos);
        let unity_version = read_cstr(&buf, &mut pos);
        let generator_version = read_cstr(&buf, &mut pos);
        let (bundle_size, compressed_blocks_info, uncompressed_blocks_info, flags) =
            if signature == "UnityFS" {
                (
                    read_u64_be(&buf, &mut pos),
                    read_u32_be(&buf, &mut pos),
                    read_u32_be(&buf, &mut pos),
                    read_u32_be(&buf, &mut pos),
                )
            } else {
                (None, None, None, None)
            };
        Ok(json!({
            "path": path.display().to_string(),
            "kind": "unity_bundle",
            "signature": signature,
            "size_bytes": file_size,
            "format_version": format_version,
            "unity_version": unity_version,
            "generator_version": generator_version,
            "header_bundle_size": bundle_size,
            "compressed_blocks_info_size": compressed_blocks_info,
            "uncompressed_blocks_info_size": uncompressed_blocks_info,
            "flags": flags.map(|f| format!("0x{f:08x}")),
        }))
    } else {
        Ok(json!({
            "path": path.display().to_string(),
            "kind": "file",
            "size_bytes": file_size,
            "header_hex": common::to_hex(&buf[..buf.len().min(16)]),
            "signature": signature.chars().take(32).collect::<String>(),
        }))
    }
}

fn form_urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn http_request(
    port: u16,
    method: &str,
    path: &str,
    form_body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String)> {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| DebugError::Timeout)?
        .map_err(|e| DebugError::Target {
            message: format!("Failed connecting to AssetRipper server {addr}: {e}"),
        })?;
    let body = form_body.unwrap_or("");
    let req = if form_body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
    };
    time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| DebugError::Timeout)??;
    let mut raw = Vec::new();
    let _ = time::timeout(timeout, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| DebugError::Timeout)??;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_out))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: UnityInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_INFO_TIMEOUT_MS)?;
            let exe = resolve_assetripper(args.executable.as_deref())?;
            let mut cmd = Command::new(&exe);
            cmd.arg("--version");
            let (code, stdout, stderr) = run_cli(cmd, "AssetRipper", timeout_ms, None).await?;
            Ok(json!({
                "executable": exe.display().to_string(),
                "exit_code": code,
                "version": stdout.lines().next().unwrap_or("").trim(),
                "stderr": stderr,
            }))
        }
        "inspect" => {
            let args: AssetRipperInspectArgs = serde_json::from_value(arguments)?;
            let p = PathBuf::from(validate_non_empty(&args.path, "path")?);
            inspect_unity_path(&p, args.offset, args.limit)
        }
        "export" => {
            let args: AssetRipperExportArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let input_path = PathBuf::from(validate_non_empty(&args.input_path, "input_path")?);
            if !input_path.exists() {
                return Err(DebugError::InvalidParameter {
                    message: format!("input_path not found: '{}'", input_path.display()),
                });
            }
            let output_dir = PathBuf::from(validate_non_empty(&args.output_dir, "output_dir")?);
            ensure_output_dir_ready(&output_dir, args.overwrite, "output_dir")?;
            let mode = args.mode.trim().to_ascii_lowercase();
            let export_route = match mode.as_str() {
                "unity_project" => "/Export/UnityProject",
                "primary_content" => "/Export/PrimaryContent",
                other => {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "Unsupported AssetRipper mode '{other}'; expected unity_project or primary_content"
                        ),
                    });
                }
            };
            let exe = resolve_assetripper(args.executable.as_deref())?;
            fs::create_dir_all(&output_dir)?;

            let port = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| DebugError::Target {
                    message: format!("Failed to allocate localhost port: {e}"),
                })?
                .local_addr()?
                .port();

            let mut cmd = Command::new(&exe);
            cmd.args(["--port", &port.to_string(), "--headless", "--log", "false"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);

            let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
                message: format!("Failed to launch AssetRipper: {e}"),
            })?;

            let total_timeout = Duration::from_millis(u64::from(timeout_ms));
            let start = tokio::time::Instant::now();
            let mut ready = false;
            while start.elapsed() < total_timeout.min(Duration::from_secs(30)) {
                if let Ok((st, _)) =
                    http_request(port, "GET", "/", None, Duration::from_secs(2)).await
                {
                    if (200..400).contains(&st) {
                        ready = true;
                        break;
                    }
                }
                if let Ok(Some(exit)) = child.try_wait() {
                    return Err(DebugError::Target {
                        message: format!("AssetRipper exited prematurely with {exit}"),
                    });
                }
                time::sleep(Duration::from_millis(250)).await;
            }
            if !ready {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(DebugError::Timeout);
            }

            let load_route = if input_path.is_dir() {
                "/LoadFolder"
            } else {
                "/LoadFile"
            };
            let load_body = format!("Path={}", form_urlencode(&input_path.display().to_string()));
            let rem = total_timeout.saturating_sub(start.elapsed());
            let load_res = http_request(port, "POST", load_route, Some(&load_body), rem).await;
            if let Err(e) = load_res {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(e);
            }
            let (load_status, load_text) = load_res?;

            let export_body = format!("Path={}", form_urlencode(&output_dir.display().to_string()));
            let rem = total_timeout.saturating_sub(start.elapsed());
            let exp_res = http_request(port, "POST", export_route, Some(&export_body), rem).await;
            let _ = child.kill().await;
            let _ = child.wait().await;
            let (exp_status, exp_text) = exp_res?;
            let (total_files, sample) = summarize_dir(&output_dir);

            if (load_status >= 400 || exp_status >= 400) && total_files == 0 {
                return Err(DebugError::Target {
                    message: format!(
                        "AssetRipper export failed (load={load_status}, export={exp_status}): {} {}",
                        load_text.chars().take(240).collect::<String>(),
                        exp_text.chars().take(240).collect::<String>(),
                    ),
                });
            }

            Ok(json!({
                "executable": exe.display().to_string(),
                "input_path": input_path.display().to_string(),
                "output_dir": output_dir.display().to_string(),
                "mode": mode,
                "load_status": load_status,
                "export_status": exp_status,
                "total_files": total_files,
                "sample_files": sample,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown unity.assetripper operation '{other}'"),
        }),
    }
}
