use crate::catalogue::{MAX_QUERY_LIMIT, MAX_SAMPLE_STRINGS, MAX_TIMEOUT_MS};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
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
        if fs::read_dir(dir)?.next().is_some() && !overwrite {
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

pub(crate) fn resolve_exe(
    explicit: Option<&str>,
    env_key: &str,
    default_candidates: &[&str],
    path_names: &[&str],
    tool_label: &str,
) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(validate_non_empty(raw, "executable")?);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("{tool_label} executable not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    if let Some(raw) = std::env::var_os(env_key) {
        let p = PathBuf::from(raw);
        if !p.as_os_str().is_empty() {
            if !p.is_file() {
                return Err(DebugError::NotSupported {
                    message: format!("{env_key} points to missing file '{}'", p.display()),
                });
            }
            return Ok(p);
        }
    }
    #[cfg(windows)]
    for cand in default_candidates {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Ok(p);
        }
    }
    #[cfg(not(windows))]
    let _ = default_candidates;
    for name in path_names {
        if let Some(p) = find_in_path(name) {
            return Ok(p);
        }
    }
    Err(DebugError::NotSupported {
        message: format!("{tool_label} not found. Set {env_key} or install {tool_label}."),
    })
}

pub(crate) fn summarize_dir(root: &Path) -> (usize, Vec<String>) {
    let mut total = 0usize;
    let mut sample = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && total < 50_000 {
                stack.push(p);
            } else if p.is_file() {
                total += 1;
                if sample.len() < 40 {
                    let rel = p.strip_prefix(root).unwrap_or(&p);
                    sample.push(rel.display().to_string());
                }
            }
        }
    }
    (total, sample)
}

pub(crate) async fn run_cli(
    mut cmd: Command,
    label: &str,
    timeout_ms: u32,
    stdin_bytes: Option<&[u8]>,
) -> Result<(Option<i32>, String, String)> {
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("Failed to launch {label}: {e}"),
    })?;
    if let Some(payload) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(payload).await;
            let _ = stdin.flush().await;
        }
    }

    let mut stdout_h = child.stdout.take();
    let mut stderr_h = child.stderr.take();
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_h.take() {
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
        if let Some(mut r) = stderr_h.take() {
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
    let stdout_b = time::timeout(Duration::from_secs(2), out_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let stderr_b = time::timeout(Duration::from_secs(2), err_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    Ok((
        status.code(),
        String::from_utf8_lossy(&stdout_b).trim().to_string(),
        String::from_utf8_lossy(&stderr_b).trim().to_string(),
    ))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn parse_global_metadata(path: &Path, sample_strings: usize) -> Result<Value> {
    if sample_strings > MAX_SAMPLE_STRINGS {
        return Err(DebugError::InvalidParameter {
            message: format!("sample_strings must not exceed {MAX_SAMPLE_STRINGS}"),
        });
    }
    if path.is_dir() {
        let (count, sample) = summarize_dir(path);
        return Ok(json!({
            "path": path.display().to_string(),
            "kind": "directory",
            "total_files": count,
            "sample_files": sample,
        }));
    }
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("Path not found: '{}'", path.display()),
        });
    }
    let meta = path.metadata()?;
    let file_size = meta.len();
    let mut file = File::open(path)?;
    let hdr_len = file_size.min(256) as usize;
    let mut hdr = vec![0u8; hdr_len];
    file.read_exact(&mut hdr)?;
    if hdr.len() < 32 {
        return Err(DebugError::InvalidParameter {
            message: "global-metadata.dat is truncated (< 32 bytes)".to_string(),
        });
    }
    let magic = read_u32_le(&hdr, 0).unwrap_or(0);
    if magic != 0xFAB1_1BAF {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Invalid IL2CPP metadata magic 0x{magic:08x} (expected 0xfab11baf); file may be encrypted or obfuscated"
            ),
        });
    }
    let version = read_u32_le(&hdr, 4).unwrap_or(0);
    let table_names: &[(&str, usize)] = &[
        ("string_literal", 8),
        ("string_literal_data", 16),
        ("string", 24),
        ("events", 32),
        ("properties", 40),
        ("methods", 48),
        ("parameter_default_values", 56),
        ("field_default_values", 64),
        ("field_and_parameter_default_value_data", 72),
        ("field_marshaled_sizes", 80),
        ("parameters", 88),
        ("fields", 96),
        ("generic_parameters", 104),
        ("generic_parameter_constraints", 112),
        ("generic_containers", 120),
        ("nested_types", 128),
        ("interfaces", 136),
        ("vtable_methods", 144),
        ("interface_offsets", 152),
        ("type_definitions", 160),
        ("images", 168),
    ];

    let mut sections = serde_json::Map::new();
    let mut truncated = Vec::new();
    let mut string_off = 0u64;
    let mut string_sz = 0u64;
    for &(name, off) in table_names {
        let Some(sec_off) = read_u32_le(&hdr, off).map(u64::from) else {
            break;
        };
        let Some(sec_sz) = read_u32_le(&hdr, off + 4).map(u64::from) else {
            break;
        };
        let in_bounds = sec_off.saturating_add(sec_sz) <= file_size;
        if !in_bounds {
            truncated.push(name.to_string());
        }
        if name == "string" {
            string_off = sec_off;
            string_sz = sec_sz;
        }
        sections.insert(
            name.to_string(),
            json!({
                "offset": sec_off,
                "size": sec_sz,
                "in_bounds": in_bounds,
            }),
        );
    }

    let mut samples = Vec::new();
    if sample_strings > 0 && string_sz > 0 && string_off < file_size {
        use std::io::{Seek, SeekFrom};
        let read_len = string_sz.min(file_size - string_off).min(64 * 1024) as usize;
        if file.seek(SeekFrom::Start(string_off)).is_ok() {
            let mut buf = vec![0u8; read_len];
            if file.read_exact(&mut buf).is_ok() {
                for slice in buf.split(|&b| b == 0) {
                    if slice.is_empty() {
                        continue;
                    }
                    if let Ok(s) = std::str::from_utf8(slice) {
                        if s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                            samples.push(s.to_string());
                            if samples.len() >= sample_strings {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(json!({
        "path": path.display().to_string(),
        "kind": "global-metadata.dat",
        "size_bytes": file_size,
        "magic": format!("0x{magic:08x}"),
        "version": version,
        "supported_version_hint": (16..=39).contains(&version),
        "truncated_sections": truncated,
        "sections": sections,
        "sample_strings": samples,
    }))
}

fn count_suspicious_0x67(dump_cs: &Path) -> usize {
    if !dump_cs.is_file() {
        return 0;
    }
    let Ok(bytes) = fs::read(dump_cs) else {
        return 0;
    };
    let text = String::from_utf8_lossy(&bytes);
    text.matches("0x67676767").count()
}

pub fn query_il2cpp_dump(
    dump_dir: &Path,
    kind: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    if !dump_dir.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("dump_dir not found: '{}'", dump_dir.display()),
        });
    }
    if limit == 0 || limit > MAX_QUERY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_QUERY_LIMIT}"),
        });
    }
    let needle = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let effective_dir = if dump_dir.join("script.json").is_file()
        || dump_dir.join("dump.cs").is_file()
        || dump_dir.join("stringliteral.json").is_file()
    {
        dump_dir.to_path_buf()
    } else if dump_dir.join("Dump0").is_dir() {
        dump_dir.join("Dump0")
    } else {
        dump_dir.to_path_buf()
    };
    let script_path = effective_dir.join("script.json");
    let str_path = effective_dir.join("stringliteral.json");
    let dump_cs = effective_dir.join("dump.cs");
    let header_path = effective_dir.join("il2cpp.h");
    let dummy_dir = effective_dir.join("DummyDll");
    let suspicious_offsets = count_suspicious_0x67(&dump_cs);

    match kind.trim().to_ascii_lowercase().as_str() {
        "summary" => {
            let (total_files, sample) = summarize_dir(dump_dir);
            let mut counts = serde_json::Map::new();
            if script_path.is_file() {
                if let Ok(val) = fs::read_to_string(&script_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .ok_or(())
                {
                    if let Some(arr) = val.get("ScriptMethod").and_then(Value::as_array) {
                        counts.insert("methods".into(), json!(arr.len()));
                    }
                    if let Some(arr) = val.get("ScriptMetadata").and_then(Value::as_array) {
                        counts.insert("metadata_usages".into(), json!(arr.len()));
                    }
                }
            }
            if str_path.is_file() {
                if let Ok(val) = fs::read_to_string(&str_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .ok_or(())
                {
                    if let Some(arr) = val.as_array() {
                        counts.insert("string_literals".into(), json!(arr.len()));
                    }
                }
            }
            Ok(json!({
                "dump_dir": dump_dir.display().to_string(),
                "total_files": total_files,
                "artifacts": {
                    "dump_cs": dump_cs.is_file(),
                    "script_json": script_path.is_file(),
                    "stringliteral_json": str_path.is_file(),
                    "il2cpp_h": header_path.is_file(),
                    "dummy_dll_dir": dummy_dir.is_dir(),
                },
                "counts": counts,
                "suspicious_0x67676767_offsets": suspicious_offsets,
                "sample_files": sample,
            }))
        }
        "methods" | "metadata_usages" => {
            if !script_path.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("script.json not found in '{}'", dump_dir.display()),
                });
            }
            let text = fs::read_to_string(&script_path)?;
            let doc: Value = serde_json::from_str(&text)?;
            let field = if kind.eq_ignore_ascii_case("methods") {
                "ScriptMethod"
            } else {
                "ScriptMetadata"
            };
            let arr = doc
                .get(field)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let filtered: Vec<Value> = arr
                .into_iter()
                .filter(|item| {
                    let Some(ref q) = needle else {
                        return true;
                    };
                    let name = item
                        .get("Name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let sig = item
                        .get("Signature")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    name.contains(q) || sig.contains(q)
                })
                .collect();
            let total = filtered.len();
            let page: Vec<Value> = filtered.into_iter().skip(offset).take(limit).collect();
            Ok(json!({
                "dump_dir": dump_dir.display().to_string(),
                "kind": kind,
                "query": query,
                "total": total,
                "offset": offset,
                "limit": limit,
                "suspicious_0x67676767_offsets": suspicious_offsets,
                "items": page,
            }))
        }
        "strings" => {
            if !str_path.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("stringliteral.json not found in '{}'", dump_dir.display()),
                });
            }
            let text = fs::read_to_string(&str_path)?;
            let arr: Vec<Value> = serde_json::from_str(&text)?;
            let filtered: Vec<Value> = arr
                .into_iter()
                .filter(|item| {
                    let Some(ref q) = needle else {
                        return true;
                    };
                    item.get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(q)
                })
                .collect();
            let total = filtered.len();
            let page: Vec<Value> = filtered.into_iter().skip(offset).take(limit).collect();
            Ok(json!({
                "dump_dir": dump_dir.display().to_string(),
                "kind": "strings",
                "query": query,
                "total": total,
                "offset": offset,
                "limit": limit,
                "items": page,
            }))
        }
        "types" => {
            if !dump_cs.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("dump.cs not found in '{}'", dump_dir.display()),
                });
            }
            let bytes = fs::read(&dump_cs)?;
            let text = String::from_utf8_lossy(&bytes);
            let mut items = Vec::new();
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim();
                let is_type = t.contains(" class ")
                    || t.starts_with("class ")
                    || t.contains(" struct ")
                    || t.starts_with("struct ")
                    || t.contains(" interface ")
                    || t.starts_with("interface ")
                    || t.contains(" enum ")
                    || t.starts_with("enum ");
                if !is_type {
                    continue;
                }
                if let Some(ref q) = needle {
                    if !t.to_ascii_lowercase().contains(q) {
                        continue;
                    }
                }
                items.push(json!({
                    "line": idx + 1,
                    "declaration": t,
                }));
            }
            let total = items.len();
            let page: Vec<Value> = items.into_iter().skip(offset).take(limit).collect();
            Ok(json!({
                "dump_dir": dump_dir.display().to_string(),
                "kind": "types",
                "query": query,
                "total": total,
                "offset": offset,
                "limit": limit,
                "suspicious_0x67676767_offsets": suspicious_offsets,
                "items": page,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!(
                "Unsupported query_dump kind '{other}'; expected summary, methods, types, strings, or metadata_usages"
            ),
        }),
    }
}
