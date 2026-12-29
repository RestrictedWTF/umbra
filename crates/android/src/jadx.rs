use crate::catalogue::{
    JadxDecompileArgs, JadxInfoArgs, JadxInspectArgs, JadxSearchArgs, DEFAULT_INFO_TIMEOUT_MS,
    DEFAULT_TIMEOUT_MS, MAX_INSPECT_LIMIT, MAX_SEARCH_LIMIT, MAX_THREADS, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SEARCH_FILES: usize = 10_000;
const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(crate) fn validate_timeout_ms(raw: Option<u32>, default_ms: u32) -> Result<u32> {
    let val = raw.unwrap_or(default_ms);
    if val == 0 || val > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"),
        });
    }
    Ok(val)
}

pub(crate) fn validate_non_empty(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be non-empty without NUL bytes"),
        });
    }
    Ok(trimmed.to_string())
}

pub(crate) fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn ensure_output_dir_ready(dir: &Path, overwrite: bool, label: &str) -> Result<()> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(DebugError::InvalidParameter {
                message: format!("{label} exists and is not a directory: '{}'", dir.display()),
            });
        }
        let non_empty = fs::read_dir(dir)?.next().is_some();
        if non_empty && !overwrite {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "{label} '{}' is not empty; pass overwrite=true to reuse it",
                    dir.display()
                ),
            });
        }
    }
    Ok(())
}

pub(crate) async fn run_bounded_cmd(
    mut cmd: Command,
    label: &str,
    timeout_ms: u32,
) -> Result<(Option<i32>, String, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("Failed to launch {label}: {e}"),
    })?;

    let mut stdout_handle = child.stdout.take();
    let mut stderr_handle = child.stderr.take();
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_handle.take() {
            let mut chunk = [0u8; 4096];
            loop {
                match r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let rem = MAX_OUTPUT_BYTES.saturating_sub(buf.len());
                        if rem > 0 {
                            buf.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                }
            }
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_handle.take() {
            let mut chunk = [0u8; 4096];
            loop {
                match r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let rem = MAX_OUTPUT_BYTES.saturating_sub(buf.len());
                        if rem > 0 {
                            buf.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                }
            }
        }
        buf
    });

    let status =
        match time::timeout(Duration::from_millis(u64::from(timeout_ms)), child.wait()).await {
            Ok(res) => res?,
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                out_task.abort();
                err_task.abort();
                return Err(DebugError::Timeout);
            }
        };
    let stdout_bytes = time::timeout(Duration::from_secs(2), out_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let stderr_bytes = time::timeout(Duration::from_secs(2), err_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    Ok((
        status.code(),
        String::from_utf8_lossy(&stdout_bytes).trim().to_string(),
        String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
    ))
}

fn resolve_jadx(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(validate_non_empty(raw, "jadx_path")?);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("JADX executable not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os("UMBRA_JADX_PATH") {
        let p = PathBuf::from(raw);
        if !p.as_os_str().is_empty() {
            if !p.is_file() {
                return Err(DebugError::NotSupported {
                    message: format!("UMBRA_JADX_PATH points to missing file '{}'", p.display()),
                });
            }
            return Ok(p);
        }
    }
    #[cfg(windows)]
    {
        for candidate in [r"C:\Dev\jadx\bin\jadx.bat", r"C:\Dev\jadx\bin\jadx"] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Ok(p);
            }
        }
        if let Some(p) = find_in_path("jadx.bat").or_else(|| find_in_path("jadx.exe")) {
            return Ok(p);
        }
    }
    if let Some(p) = find_in_path("jadx") {
        return Ok(p);
    }
    Err(DebugError::NotSupported {
        message: "JADX CLI not found. Install JADX under C:\\Dev\\jadx, add it to PATH, or set UMBRA_JADX_PATH.".to_string(),
    })
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(common::to_hex(&hasher.finalize()))
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn inspect_dex_bytes(path: &Path, size: u64, sha256: String) -> Result<Value> {
    let mut file = File::open(path)?;
    let mut hdr = [0u8; 112];
    let n = file.read(&mut hdr)?;
    if n < 36 {
        return Err(DebugError::InvalidParameter {
            message: "DEX file is truncated (< 36 bytes)".to_string(),
        });
    }
    let version = String::from_utf8_lossy(&hdr[4..7]).into_owned();
    let checksum = read_u32_le(&hdr, 8).unwrap_or(0);
    let file_size_hdr = read_u32_le(&hdr, 32).unwrap_or(0);
    let string_ids = if n >= 60 { read_u32_le(&hdr, 56) } else { None };
    let type_ids = if n >= 68 { read_u32_le(&hdr, 64) } else { None };
    let proto_ids = if n >= 76 { read_u32_le(&hdr, 72) } else { None };
    let field_ids = if n >= 84 { read_u32_le(&hdr, 80) } else { None };
    let method_ids = if n >= 92 { read_u32_le(&hdr, 88) } else { None };
    let class_defs = if n >= 100 {
        read_u32_le(&hdr, 96)
    } else {
        None
    };
    Ok(json!({
        "path": path.display().to_string(),
        "format": "dex",
        "size_bytes": size,
        "sha256": sha256,
        "dex_version": version,
        "checksum": format!("0x{checksum:08x}"),
        "header_file_size": file_size_hdr,
        "counts": {
            "string_ids": string_ids,
            "type_ids": type_ids,
            "proto_ids": proto_ids,
            "field_ids": field_ids,
            "method_ids": method_ids,
            "class_defs": class_defs,
        }
    }))
}

fn inspect_zip_archive(
    path: &Path,
    size: u64,
    sha256: String,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    let mut file = File::open(path)?;
    let tail_len = size.min(65_557) as usize;
    file.seek(SeekFrom::Start(size - tail_len as u64))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let mut eocd_pos = None;
    if tail.len() >= 22 {
        let mut i = tail.len() - 22;
        loop {
            if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
                eocd_pos = Some(i);
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
    }
    let Some(ep) = eocd_pos else {
        return Err(DebugError::InvalidParameter {
            message: "File is neither a valid DEX file nor a ZIP/APK archive (missing EOCD)"
                .to_string(),
        });
    };

    let total_entries = read_u16_le(&tail, ep + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(&tail, ep + 12).unwrap_or(0) as u64;
    let cd_offset = read_u32_le(&tail, ep + 16).unwrap_or(0) as u64;
    if cd_offset.saturating_add(cd_size) > size || cd_size > 64 * 1024 * 1024 {
        return Err(DebugError::InvalidParameter {
            message: "ZIP central directory bounds are invalid or exceed 64 MiB".to_string(),
        });
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)?;

    let mut all_entries = Vec::with_capacity(total_entries.min(65_535));
    let mut dex_entries = Vec::new();
    let mut native_abis = BTreeSet::new();
    let mut native_libs = Vec::new();
    let mut signing_files = Vec::new();
    let mut has_manifest = false;
    let mut has_resources = false;
    let mut has_unity_il2cpp = false;
    let mut has_global_metadata = false;

    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = read_u16_le(&cd, pos + 10).unwrap_or(0);
        let comp_size = read_u32_le(&cd, pos + 20).unwrap_or(0);
        let uncomp_size = read_u32_le(&cd, pos + 24).unwrap_or(0);
        let name_len = read_u16_le(&cd, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(&cd, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(&cd, pos + 32).unwrap_or(0) as usize;
        let local_off = read_u32_le(&cd, pos + 42).unwrap_or(0) as u64;
        let name_end = pos + 46 + name_len;
        if name_end > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..name_end]).into_owned();
        if name == "AndroidManifest.xml" {
            has_manifest = true;
        } else if name == "resources.arsc" {
            has_resources = true;
        }
        if name.ends_with(".dex") {
            let mut dex_ver: Option<String> = None;
            if method == 0
                && local_off + 30 <= size
                && file.seek(SeekFrom::Start(local_off)).is_ok()
            {
                let mut lh = [0u8; 30];
                if file.read_exact(&mut lh).is_ok() && lh[0..4] == [0x50, 0x4b, 0x03, 0x04] {
                    let l_name_len = read_u16_le(&lh, 26).unwrap_or(0) as u64;
                    let l_extra_len = read_u16_le(&lh, 28).unwrap_or(0) as u64;
                    let data_off = local_off + 30 + l_name_len + l_extra_len;
                    if data_off + 8 <= size && file.seek(SeekFrom::Start(data_off)).is_ok() {
                        let mut dm = [0u8; 8];
                        if file.read_exact(&mut dm).is_ok() && dm[0..4] == *b"dex\n" {
                            dex_ver = Some(String::from_utf8_lossy(&dm[4..7]).into_owned());
                        }
                    }
                }
            }
            dex_entries.push(json!({
                "name": name,
                "uncompressed_size": uncomp_size,
                "compressed_size": comp_size,
                "compression_method": method,
                "dex_version": dex_ver,
            }));
        }
        if let Some(rest) = name.strip_prefix("lib/") {
            if let Some((abi, lib_name)) = rest.split_once('/') {
                if lib_name.ends_with(".so") {
                    native_abis.insert(abi.to_string());
                    if lib_name == "libil2cpp.so" {
                        has_unity_il2cpp = true;
                    }
                    if native_libs.len() < 200 {
                        native_libs.push(name.clone());
                    }
                }
            }
        }
        if name.ends_with("global-metadata.dat") {
            has_global_metadata = true;
        }
        if name.starts_with("META-INF/")
            && (name.ends_with(".RSA")
                || name.ends_with(".DSA")
                || name.ends_with(".EC")
                || name.ends_with(".SF")
                || name.ends_with("MANIFEST.MF"))
        {
            signing_files.push(name.clone());
        }
        all_entries.push(json!({
            "name": name,
            "compressed_size": comp_size,
            "uncompressed_size": uncomp_size,
            "compression_method": method,
        }));
        pos = name_end + extra_len + comment_len;
    }

    let total = all_entries.len();
    let page: Vec<Value> = all_entries.into_iter().skip(offset).take(limit).collect();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let format = match ext.as_str() {
        "apk" | "xapk" | "apkm" | "aab" | "aar" | "jar" => ext.as_str(),
        _ if has_manifest => "apk",
        _ => "zip",
    };

    Ok(json!({
        "path": path.display().to_string(),
        "format": format,
        "size_bytes": size,
        "sha256": sha256,
        "total_entries": total,
        "has_android_manifest": has_manifest,
        "has_resources_arsc": has_resources,
        "has_unity_il2cpp": has_unity_il2cpp,
        "has_global_metadata": has_global_metadata,
        "dex_entries": dex_entries,
        "native_abis": native_abis.into_iter().collect::<Vec<_>>(),
        "native_libs": native_libs,
        "signing_files": signing_files,
        "offset": offset,
        "limit": limit,
        "entries": page,
    }))
}

fn summarize_dir_counts(root: &Path) -> (usize, usize, usize, usize, Vec<String>) {
    let mut total = 0usize;
    let mut java_kt = 0usize;
    let mut xml = 0usize;
    let mut smali = 0usize;
    let mut sample = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if total < 50_000 {
                    stack.push(p);
                }
            } else if p.is_file() {
                total += 1;
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                match ext.as_str() {
                    "java" | "kt" => java_kt += 1,
                    "xml" => xml += 1,
                    "smali" => smali += 1,
                    _ => {}
                }
                if sample.len() < 40 {
                    let rel = p.strip_prefix(root).unwrap_or(&p);
                    sample.push(rel.display().to_string());
                }
            }
        }
    }
    (total, java_kt, xml, smali, sample)
}

fn build_search_matches(args: &JadxSearchArgs) -> Result<Value> {
    let root = PathBuf::from(validate_non_empty(&args.directory, "directory")?);
    if !root.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("directory not found: '{}'", root.display()),
        });
    }
    let query = validate_non_empty(&args.query, "query")?;
    if args.limit == 0 || args.limit > MAX_SEARCH_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_SEARCH_LIMIT}"),
        });
    }
    let exts: BTreeSet<String> = args
        .extensions
        .clone()
        .unwrap_or_else(|| {
            vec![
                "java".into(),
                "kt".into(),
                "xml".into(),
                "smali".into(),
                "json".into(),
                "txt".into(),
            ]
        })
        .into_iter()
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let needle = if args.case_sensitive {
        query.clone()
    } else {
        query.to_ascii_lowercase()
    };

    let mut visited_files = 0usize;
    let mut scan_capped = false;
    let mut all_matches = Vec::new();
    let mut stack = vec![root.clone()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if visited_files >= MAX_SEARCH_FILES {
                scan_capped = true;
                break;
            }
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(meta) = p.metadata() else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !exts.is_empty() && !exts.contains(&ext) {
                continue;
            }
            visited_files += 1;
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let rel = p.strip_prefix(&root).unwrap_or(&p).display().to_string();
            for (line_idx, line) in text.lines().enumerate() {
                let hay = if args.case_sensitive {
                    line.to_string()
                } else {
                    line.to_ascii_lowercase()
                };
                if hay.contains(&needle) {
                    let snippet: String = line.trim().chars().take(240).collect();
                    all_matches.push(json!({
                        "file": rel,
                        "line": line_idx + 1,
                        "text": snippet,
                    }));
                }
            }
        }
        if scan_capped {
            break;
        }
    }

    let total = all_matches.len();
    let page: Vec<Value> = all_matches
        .into_iter()
        .skip(args.offset)
        .take(args.limit)
        .collect();
    Ok(json!({
        "directory": root.display().to_string(),
        "query": query,
        "case_sensitive": args.case_sensitive,
        "files_scanned": visited_files,
        "scan_capped": scan_capped,
        "total_matches": total,
        "offset": args.offset,
        "limit": args.limit,
        "matches": page,
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: JadxInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_INFO_TIMEOUT_MS)?;
            let jadx = resolve_jadx(args.jadx_path.as_deref())?;
            let mut cmd = Command::new(&jadx);
            cmd.arg("--version");
            let (code, stdout, stderr) = run_bounded_cmd(cmd, "jadx", timeout_ms).await?;
            let version = stdout
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_string();
            Ok(json!({
                "jadx_path": jadx.display().to_string(),
                "exit_code": code,
                "version": version,
                "stderr": stderr,
            }))
        }
        "inspect" => {
            let args: JadxInspectArgs = serde_json::from_value(arguments)?;
            let path = PathBuf::from(validate_non_empty(&args.path, "path")?);
            if !path.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("Input file not found: '{}'", path.display()),
                });
            }
            if args.limit == 0 || args.limit > MAX_INSPECT_LIMIT {
                return Err(DebugError::InvalidParameter {
                    message: format!("limit must be between 1 and {MAX_INSPECT_LIMIT}"),
                });
            }
            let size = path.metadata()?.len();
            let sha256 = sha256_file(&path)?;
            let mut head = [0u8; 8];
            let read_n = File::open(&path)?.read(&mut head)?;
            if read_n >= 4 && head[0..4] == *b"dex\n" {
                inspect_dex_bytes(&path, size, sha256)
            } else {
                inspect_zip_archive(&path, size, sha256, args.offset, args.limit)
            }
        }
        "decompile" => {
            let args: JadxDecompileArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let input_path = PathBuf::from(validate_non_empty(&args.input_path, "input_path")?);
            if !input_path.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("input_path not found: '{}'", input_path.display()),
                });
            }
            let output_dir = PathBuf::from(validate_non_empty(&args.output_dir, "output_dir")?);
            ensure_output_dir_ready(&output_dir, args.overwrite, "output_dir")?;
            if let Some(t) = args.threads {
                if t == 0 || t > MAX_THREADS {
                    return Err(DebugError::InvalidParameter {
                        message: format!("threads must be between 1 and {MAX_THREADS}"),
                    });
                }
            }
            let jadx = resolve_jadx(args.jadx_path.as_deref())?;
            fs::create_dir_all(&output_dir)?;

            let mut cmd = Command::new(&jadx);
            cmd.arg("-d").arg(&output_dir);
            if args.deobf {
                cmd.arg("--deobf");
            }
            if args.no_res {
                cmd.arg("--no-res");
            }
            if args.no_src {
                cmd.arg("--no-src");
            }
            if args.show_bad_code {
                cmd.arg("--show-bad-code");
            }
            if let Some(t) = args.threads {
                cmd.arg("-j").arg(t.to_string());
            }
            cmd.arg(&input_path);
            let (code, stdout, stderr) = run_bounded_cmd(cmd, "jadx", timeout_ms).await?;
            let (total, java_kt, xml, smali, sample) = summarize_dir_counts(&output_dir);
            if code != Some(0) && total == 0 {
                return Err(DebugError::Target {
                    message: format!(
                        "JADX decompile failed (exit {code:?}): {}",
                        if stderr.is_empty() { stdout } else { stderr }
                    ),
                });
            }
            Ok(json!({
                "jadx_path": jadx.display().to_string(),
                "input_path": input_path.display().to_string(),
                "output_dir": output_dir.display().to_string(),
                "exit_code": code,
                "counts": {
                    "total_files": total,
                    "source_files": java_kt,
                    "xml_files": xml,
                    "smali_files": smali,
                },
                "sample_files": sample,
                "stdout_tail": stdout,
                "stderr_tail": stderr,
            }))
        }
        "search" => {
            let args: JadxSearchArgs = serde_json::from_value(arguments)?;
            build_search_matches(&args)
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown android.jadx operation '{other}'"),
        }),
    }
}
