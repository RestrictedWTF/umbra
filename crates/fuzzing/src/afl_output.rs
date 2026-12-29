use crate::catalogue::{AflInspectOutputArgs, MAX_PAGE_LIMIT, MAX_PLOT_TAIL};
use common::{DebugError, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const ALLOWED_ARTIFACT_KINDS: &[&str] = &["crashes", "queue", "hangs"];
const MAX_STATS_BYTES: u64 = 1024 * 1024;
const PREVIEW_BYTES: usize = 64;

fn validate_instance_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(DebugError::InvalidParameter {
            message: format!("invalid AFL instance name '{name}'"),
        });
    }
    Ok(trimmed.to_string())
}

fn resolve_instance_dir(
    output_dir: &Path,
    instance: Option<&str>,
) -> Result<(Option<String>, PathBuf)> {
    if let Some(inst) = instance.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = validate_instance_name(inst)?;
        let candidate = output_dir.join(&clean);
        if !candidate.is_dir() {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "AFL instance directory not found: '{}'",
                    candidate.display()
                ),
            });
        }
        return Ok((Some(clean), candidate));
    }
    if output_dir.join("fuzzer_stats").is_file() || output_dir.join("queue").is_dir() {
        return Ok((None, output_dir.to_path_buf()));
    }
    let default_dir = output_dir.join("default");
    if default_dir.is_dir()
        && (default_dir.join("fuzzer_stats").is_file() || default_dir.join("queue").is_dir())
    {
        return Ok((Some("default".to_string()), default_dir));
    }
    let mut candidates = Vec::new();
    if let Ok(entries) = fs::read_dir(output_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && (p.join("fuzzer_stats").is_file() || p.join("queue").is_dir()) {
                let name = entry.file_name().to_string_lossy().into_owned();
                candidates.push((name, p));
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some((name, path)) = candidates.into_iter().next() {
        return Ok((Some(name), path));
    }
    Ok((None, output_dir.to_path_buf()))
}

fn parse_stat_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if let Ok(v) = trimmed.parse::<u64>() {
        return json!(v);
    }
    if let Ok(v) = trimmed.parse::<i64>() {
        return json!(v);
    }
    if !trimmed.ends_with('%') {
        if let Ok(v) = trimmed.parse::<f64>() {
            if v.is_finite() {
                return json!(v);
            }
        }
    }
    json!(trimmed)
}

fn parse_fuzzer_stats(instance_dir: &Path) -> Value {
    let stats_path = instance_dir.join("fuzzer_stats");
    let Ok(meta) = fs::metadata(&stats_path) else {
        return Value::Null;
    };
    if meta.len() > MAX_STATS_BYTES {
        return json!({ "error_note": "fuzzer_stats exceeded 1 MiB cap" });
    }
    let Ok(text) = fs::read_to_string(&stats_path) else {
        return Value::Null;
    };
    let mut map = Map::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.as_bytes().first() == Some(&35u8) {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), parse_stat_value(v));
            }
        }
    }
    Value::Object(map)
}

fn parse_plot_tail(instance_dir: &Path, plot_tail: usize) -> Vec<String> {
    if plot_tail == 0 {
        return Vec::new();
    }
    let plot_path = instance_dir.join("plot_data");
    let Ok(meta) = fs::metadata(&plot_path) else {
        return Vec::new();
    };
    if meta.len() > MAX_STATS_BYTES {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(&plot_path) else {
        return Vec::new();
    };
    let mut rows: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.as_bytes().first() != Some(&35u8))
        .map(str::to_string)
        .collect();
    if rows.len() > plot_tail {
        rows.drain(..rows.len() - plot_tail);
    }
    rows
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_artifact_file(entry: &fs::DirEntry) -> bool {
    let name = entry.file_name();
    let name_str = name.to_string_lossy();
    if name_str == "README.txt" || name_str.starts_with('.') {
        return false;
    }
    entry.path().is_file()
}

fn count_dir_artifacts(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries.flatten().filter(is_artifact_file).count()
}

fn list_artifacts(
    dir: &Path,
    offset: usize,
    limit: usize,
    include_preview_hex: bool,
) -> (usize, Vec<Value>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, Vec::new());
    };
    let mut files: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter(is_artifact_file)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total = files.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let mut out = Vec::with_capacity(end - start);
    for (name, path) in &files[start..end] {
        let meta = fs::metadata(path).ok();
        let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified_ms = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64);
        let mut obj = json!({
            "name": name,
            "path": path,
            "size_bytes": size_bytes,
            "modified_ms": modified_ms,
        });
        if include_preview_hex {
            let mut buf = [0u8; PREVIEW_BYTES];
            let preview = fs::File::open(path)
                .and_then(|mut f| f.read(&mut buf))
                .map(|n| encode_hex(&buf[..n]))
                .unwrap_or_default();
            obj["preview_hex"] = json!(preview);
        }
        out.push(obj);
    }
    (total, out)
}

pub fn inspect_afl_dir(args: &AflInspectOutputArgs) -> Result<Value> {
    let trimmed = args.output_dir.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "output_dir must be a non-empty directory path".to_string(),
        });
    }
    let output_dir = PathBuf::from(trimmed);
    if !output_dir.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("output_dir not found: '{}'", output_dir.display()),
        });
    }
    let kind = args.artifact_kind.trim();
    if !ALLOWED_ARTIFACT_KINDS.contains(&kind) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported artifact_kind '{}' (expected one of: {})",
                args.artifact_kind,
                ALLOWED_ARTIFACT_KINDS.join(", ")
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
    if args.plot_tail > MAX_PLOT_TAIL {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "plot_tail must be within 0..={MAX_PLOT_TAIL}, got {}",
                args.plot_tail
            ),
        });
    }
    let (resolved_instance, instance_dir) =
        resolve_instance_dir(&output_dir, args.instance.as_deref())?;
    let fuzzer_stats = parse_fuzzer_stats(&instance_dir);
    let plot_tail = parse_plot_tail(&instance_dir, args.plot_tail);
    let (total, artifacts) = list_artifacts(
        &instance_dir.join(kind),
        args.offset,
        args.limit,
        args.include_preview_hex,
    );
    let summary_counts = json!({
        "queue": count_dir_artifacts(&instance_dir.join("queue")),
        "crashes": count_dir_artifacts(&instance_dir.join("crashes")),
        "hangs": count_dir_artifacts(&instance_dir.join("hangs")),
    });
    Ok(json!({
        "output_dir": output_dir,
        "instance": resolved_instance,
        "instance_dir": instance_dir,
        "artifact_kind": kind,
        "offset": args.offset,
        "limit": args.limit,
        "total": total,
        "returned": artifacts.len(),
        "has_more": args.offset.saturating_add(artifacts.len()) < total,
        "counts": summary_counts,
        "fuzzer_stats": fuzzer_stats,
        "plot_tail": plot_tail,
        "artifacts": artifacts,
    }))
}
