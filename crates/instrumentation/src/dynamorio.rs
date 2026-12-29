use crate::catalogue::{
    DynamoRioCoverageArgs, DynamoRioParseDrcovArgs, DynamoRioRunArgs, DynamoRioTraceArgs,
    MAX_BLOCK_PAGE_LIMIT, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const MAX_OUTPUT_BYTES: usize = 65_536;
const MAX_DRCOV_FILE_BYTES: usize = 128 * 1024 * 1024;
const ALLOWED_SIMULATOR_TYPES: &[&str] = &[
    "basic_counts",
    "opcode_mix",
    "histogram",
    "reuse_distance",
    "cache",
    "TLB",
    "func_view",
    "offline",
];
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
struct DrcovModule {
    id: u16,
    containing_id: Option<u16>,
    base: u64,
    end: u64,
    entry: Option<u64>,
    path: String,
    unique_blocks: usize,
    total_hits: u64,
}

fn validate_arch(arch: Option<&str>) -> Result<Option<&'static str>> {
    match arch.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw)
            if raw.eq_ignore_ascii_case("x64")
                || raw.eq_ignore_ascii_case("amd64")
                || raw == "64" =>
        {
            Ok(Some("x64"))
        }
        Some(raw)
            if raw.eq_ignore_ascii_case("x86")
                || raw.eq_ignore_ascii_case("i386")
                || raw == "32" =>
        {
            Ok(Some("x86"))
        }
        Some(other) => Err(DebugError::InvalidParameter {
            message: format!("unsupported DynamoRIO arch '{other}' (expected x64 or x86)"),
        }),
    }
}

fn bin_dir_for_arch(arch: Option<&str>) -> &'static str {
    match arch {
        Some("x86") => "bin32",
        _ => "bin64",
    }
}

fn drrun_exe_name() -> &'static str {
    if cfg!(windows) {
        "drrun.exe"
    } else {
        "drrun"
    }
}

fn check_drrun_in_root(root: &Path, arch: Option<&str>) -> Option<PathBuf> {
    let exe = drrun_exe_name();
    let preferred_dir = bin_dir_for_arch(arch);
    let preferred = root.join(preferred_dir).join(exe);
    if preferred.is_file() {
        return Some(preferred);
    }
    if arch.is_none() {
        let fallback = root.join("bin32").join(exe);
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    let direct = root.join(exe);
    if direct.is_file() {
        return Some(direct);
    }
    None
}

fn scan_dynamorio_container(container: &Path, arch: Option<&str>) -> Option<PathBuf> {
    if !container.is_dir() {
        return None;
    }
    if let Some(found) = check_drrun_in_root(container, arch) {
        return Some(found);
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(container)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    subdirs.reverse();
    for sub in subdirs {
        if let Some(found) = check_drrun_in_root(&sub, arch) {
            return Some(found);
        }
    }
    None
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

pub fn resolve_drrun(explicit: Option<&str>, arch: Option<&str>) -> Result<PathBuf> {
    let normalized_arch = validate_arch(arch)?;
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "DynamoRIO drrun executable not found at '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_DRRUN_PATH") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_DRRUN_PATH points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_DYNAMORIO_DIR") {
        let dir = PathBuf::from(raw);
        if let Some(found) = scan_dynamorio_container(&dir, normalized_arch) {
            return Ok(found);
        }
        return Err(DebugError::NotSupported {
            message: format!(
                "UMBRA_DYNAMORIO_DIR '{}' does not contain {}",
                dir.display(),
                drrun_exe_name()
            ),
        });
    }
    if normalized_arch.is_none() {
        if let Some(found) = find_in_path(drrun_exe_name()) {
            return Ok(found);
        }
    }
    let mut candidate_roots = Vec::new();
    #[cfg(windows)]
    {
        candidate_roots.push(PathBuf::from(r"C:\Dev\dynamorio"));
        candidate_roots.push(PathBuf::from(r"C:\Tools\dynamorio"));
        candidate_roots.push(PathBuf::from(r"C:\Program Files\DynamoRIO"));
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            candidate_roots.push(PathBuf::from(local).join("umbra").join("dynamorio"));
        }
    }
    #[cfg(not(windows))]
    {
        candidate_roots.push(PathBuf::from("/opt/dynamorio"));
        candidate_roots.push(PathBuf::from("/usr/local/dynamorio"));
        if let Some(home) = std::env::var_os("HOME") {
            candidate_roots.push(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("dynamorio"),
            );
        }
    }
    for root in candidate_roots {
        if let Some(found) = scan_dynamorio_container(&root, normalized_arch) {
            return Ok(found);
        }
    }
    if let Some(found) = find_in_path(drrun_exe_name()) {
        return Ok(found);
    }
    Err(DebugError::NotSupported {
        message: "DynamoRIO drrun executable not found; set UMBRA_DRRUN_PATH, UMBRA_DYNAMORIO_DIR, pass drrun_path, or install DynamoRIO".to_string(),
    })
}

fn validate_timeout_ms(timeout_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={MAX_TIMEOUT_MS}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(u64::from(timeout_ms)))
}

fn validate_existing_file(path: &str, label: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} cannot be empty"),
        });
    }
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} does not exist: '{}'", p.display()),
        });
    }
    Ok(p)
}

fn validate_working_dir(working_dir: Option<&str>) -> Result<Option<PathBuf>> {
    match working_dir.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => {
            let p = PathBuf::from(raw);
            if !p.is_dir() {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "working_dir is not an existing directory: '{}'",
                        p.display()
                    ),
                });
            }
            Ok(Some(p))
        }
    }
}

fn create_temp_dir(prefix: &str) -> Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| DebugError::Target {
        message: format!(
            "failed to create temporary directory '{}': {e}",
            dir.display()
        ),
    })?;
    Ok(dir)
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < limit {
                    let take = n.min(limit - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (buf, truncated)
}

struct ProcessOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

async fn run_drrun_command(
    drrun: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    timeout: Duration,
) -> Result<ProcessOutput> {
    let mut cmd = Command::new(drrun);
    cmd.arg("-ops")
        .arg("-msgbox_mask 0")
        .args(args)
        .env("DYNAMORIO_OPTIONS", "-msgbox_mask 0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| DebugError::Target {
        message: format!("failed to spawn '{}': {e}", drrun.display()),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| DebugError::Target {
        message: "missing DynamoRIO stdout pipe".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| DebugError::Target {
        message: "missing DynamoRIO stderr pipe".to_string(),
    })?;

    let stdout_task = tokio::spawn(read_bounded(stdout, MAX_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr, MAX_OUTPUT_BYTES));

    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Target {
            message: format!("failed waiting for DynamoRIO: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DebugError::Timeout);
        }
    };

    let (out_bytes, stdout_truncated) = stdout_task.await.unwrap_or_default();
    let (err_bytes, stderr_truncated) = stderr_task.await.unwrap_or_default();
    Ok(ProcessOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        stdout_truncated,
        stderr_truncated,
    })
}

fn read_line(bytes: &[u8], pos: &mut usize) -> Result<String> {
    if *pos >= bytes.len() {
        return Err(DebugError::InvalidParameter {
            message: "unexpected EOF while reading drcov header".to_string(),
        });
    }
    let rest = &bytes[*pos..];
    let nl_rel =
        rest.iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| DebugError::InvalidParameter {
                message: "unterminated line in drcov header".to_string(),
            })?;
    let mut line = String::from_utf8_lossy(&rest[..nl_rel]).into_owned();
    if line.ends_with('\r') {
        line.pop();
    }
    *pos += nl_rel + 1;
    Ok(line)
}

fn parse_hex_or_dec_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if !trimmed.is_empty()
        && trimmed.chars().all(|c| c.is_ascii_hexdigit())
        && trimmed.len() >= 8
    {
        u64::from_str_radix(trimmed, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn default_columns_for_version(version: u32, col_count: usize) -> Vec<String> {
    match (version, col_count) {
        (2, 5) => vec!["id", "base", "end", "entry", "path"],
        (2, 7) => vec![
            "id",
            "base",
            "end",
            "entry",
            "checksum",
            "timestamp",
            "path",
        ],
        (3, 8) | (4, 8) => vec![
            "id",
            "containing_id",
            "start",
            "end",
            "entry",
            "checksum",
            "timestamp",
            "path",
        ],
        (5, 10) => vec![
            "id",
            "containing_id",
            "start",
            "end",
            "entry",
            "offset",
            "preferred_base",
            "checksum",
            "timestamp",
            "path",
        ],
        _ => vec![
            "id",
            "containing_id",
            "start",
            "end",
            "entry",
            "offset",
            "checksum",
            "timestamp",
            "path",
        ],
    }
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn split_fields_preserving_path(line: &str, expected_cols: usize) -> Vec<String> {
    if expected_cols <= 1 {
        return vec![line.trim().to_string()];
    }
    let mut parts = Vec::with_capacity(expected_cols);
    let mut remaining = line;
    for _ in 0..(expected_cols - 1) {
        if let Some(idx) = remaining.find(',') {
            parts.push(remaining[..idx].trim().to_string());
            remaining = &remaining[idx + 1..];
        } else {
            break;
        }
    }
    parts.push(remaining.trim().to_string());
    parts
}

fn parse_module_row(
    line: &str,
    table_version: u32,
    columns: Option<&[String]>,
) -> Result<DrcovModule> {
    let preview_cols: Vec<&str> = line.split(',').collect();
    let default_cols;
    let col_names: &[String] = match columns {
        Some(cols) if !cols.is_empty() => cols,
        _ => {
            default_cols = default_columns_for_version(table_version, preview_cols.len());
            &default_cols
        }
    };
    let fields = split_fields_preserving_path(line, col_names.len());
    if fields.len() < 5 {
        return Err(DebugError::InvalidParameter {
            message: format!("malformed drcov module row: '{line}'"),
        });
    }
    let mut by_name = HashMap::new();
    for (idx, name) in col_names.iter().enumerate() {
        if let Some(val) = fields.get(idx) {
            by_name.insert(name.as_str(), val.as_str());
        }
    }
    let id = by_name
        .get("id")
        .and_then(|v| v.parse::<u16>().ok())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("missing module id in drcov row: '{line}'"),
        })?;
    let containing_id = by_name
        .get("containing_id")
        .and_then(|v| v.parse::<u16>().ok());
    let base = by_name
        .get("base")
        .or_else(|| by_name.get("start"))
        .and_then(|v| parse_hex_or_dec_u64(v))
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("missing module base/start address in drcov row: '{line}'"),
        })?;
    let end = by_name
        .get("end")
        .and_then(|v| parse_hex_or_dec_u64(v))
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("missing module end address in drcov row: '{line}'"),
        })?;
    let entry = by_name.get("entry").and_then(|v| parse_hex_or_dec_u64(v));
    let path = by_name
        .get("path")
        .map(|s| (*s).to_string())
        .unwrap_or_else(|| fields.last().cloned().unwrap_or_default());

    Ok(DrcovModule {
        id,
        containing_id,
        base,
        end,
        entry,
        path,
        unique_blocks: 0,
        total_hits: 0,
    })
}

fn parse_text_bb_line(line: &str) -> Result<(u16, u32, u16)> {
    let trimmed = line.trim();
    let after_prefix =
        trimmed
            .strip_prefix("module[")
            .ok_or_else(|| DebugError::InvalidParameter {
                message: format!("invalid text drcov BB line: '{trimmed}'"),
            })?;
    let close_bracket = after_prefix
        .find("]:")
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("invalid text drcov BB line: '{trimmed}'"),
        })?;
    let mod_id = after_prefix[..close_bracket]
        .trim()
        .parse::<u16>()
        .map_err(|_| DebugError::InvalidParameter {
            message: format!("invalid module id in text drcov BB line: '{trimmed}'"),
        })?;
    let rest = after_prefix[close_bracket + 2..].trim();
    let comma = rest.find(',').ok_or_else(|| DebugError::InvalidParameter {
        message: format!("missing size separator in text drcov BB line: '{trimmed}'"),
    })?;
    let offset = parse_hex_or_dec_u64(&rest[..comma])
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("invalid offset in text drcov BB line: '{trimmed}'"),
        })?;
    let size =
        rest[comma + 1..]
            .trim()
            .parse::<u16>()
            .map_err(|_| DebugError::InvalidParameter {
                message: format!("invalid block size in text drcov BB line: '{trimmed}'"),
            })?;
    Ok((mod_id, offset, size))
}

pub fn parse_drcov_bytes(
    data: &[u8],
    module_filter: Option<&str>,
    include_blocks: bool,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    if limit == 0 || limit > MAX_BLOCK_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be within 1..={MAX_BLOCK_PAGE_LIMIT}, got {limit}"),
        });
    }
    let mut pos = 0usize;
    let ver_line = read_line(data, &mut pos)?;
    let version = ver_line
        .strip_prefix("DRCOV VERSION:")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("invalid DRCOV VERSION header: '{ver_line}'"),
        })?;
    if version < 2 {
        return Err(DebugError::InvalidParameter {
            message: format!("unsupported DRCOV version {version} (expected >= 2)"),
        });
    }

    let flavor_line = read_line(data, &mut pos)?;
    let flavor = flavor_line
        .strip_prefix("DRCOV FLAVOR:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("invalid DRCOV FLAVOR header: '{flavor_line}'"),
        })?
        .to_string();

    let mod_header = read_line(data, &mut pos)?;
    let mod_rest =
        mod_header
            .strip_prefix("Module Table:")
            .ok_or_else(|| DebugError::InvalidParameter {
                message: format!("missing Module Table header: '{mod_header}'"),
            })?;
    let mut table_version: u32 = 2;
    let mut module_count: Option<usize> = None;
    for part in mod_rest.split(',') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("version") {
            table_version = v.trim().parse::<u32>().unwrap_or(2);
        } else if let Some(c) = trimmed.strip_prefix("count") {
            module_count = c.trim().parse::<usize>().ok();
        }
    }
    let module_count = module_count.ok_or_else(|| DebugError::InvalidParameter {
        message: format!("missing module count in header: '{mod_header}'"),
    })?;

    let mut columns: Option<Vec<String>> = None;
    let mut modules = Vec::with_capacity(module_count);
    let mut mod_index_by_id = HashMap::with_capacity(module_count);

    for _ in 0..module_count {
        let mut line = read_line(data, &mut pos)?;
        if line.starts_with("Columns:") {
            let cols = line["Columns:".len()..]
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>();
            columns = Some(cols);
            line = read_line(data, &mut pos)?;
        }
        let module = parse_module_row(&line, table_version, columns.as_deref())?;
        mod_index_by_id.insert(module.id, modules.len());
        modules.push(module);
    }

    let bb_header = read_line(data, &mut pos)?;
    let bb_rest = bb_header
        .strip_prefix("BB Table:")
        .and_then(|s| s.trim().strip_suffix("bbs"))
        .map(str::trim)
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or_else(|| DebugError::InvalidParameter {
            message: format!("invalid BB Table header: '{bb_header}'"),
        })?;

    let bb_data = &data[pos..];
    let is_text = bb_rest > 0 && bb_data.starts_with(b"module[");
    let format_name = if is_text { "text" } else { "binary" };

    let mut block_hits: BTreeMap<(u16, u32, u16), u64> = BTreeMap::new();
    let mut parsed_bb_count: usize = 0;

    if is_text {
        let text = String::from_utf8_lossy(bb_data);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (mod_id, start_off, size) = parse_text_bb_line(trimmed)?;
            *block_hits.entry((mod_id, start_off, size)).or_insert(0) += 1;
            parsed_bb_count += 1;
            if parsed_bb_count >= bb_rest {
                break;
            }
        }
    } else if bb_rest > 0 {
        let needed = bb_rest
            .checked_mul(8)
            .ok_or_else(|| DebugError::InvalidParameter {
                message: "BB Table byte count overflow".to_string(),
            })?;
        if bb_data.len() < needed {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "drcov BB Table truncated: expected {needed} bytes for {bb_rest} blocks, found {}",
                    bb_data.len()
                ),
            });
        }
        for chunk in bb_data[..needed].as_chunks::<8>().0 {
            let start_off = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let size = u16::from_le_bytes([chunk[4], chunk[5]]);
            let mod_id = u16::from_le_bytes([chunk[6], chunk[7]]);
            *block_hits.entry((mod_id, start_off, size)).or_insert(0) += 1;
        }
        parsed_bb_count = bb_rest;
    }

    for (&(mod_id, _, _), &hits) in &block_hits {
        if let Some(&idx) = mod_index_by_id.get(&mod_id) {
            modules[idx].unique_blocks += 1;
            modules[idx].total_hits += hits;
        }
    }

    let filter_lower = module_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut matched_ids = HashMap::new();
    let mut filtered_modules = Vec::new();
    for m in &modules {
        let matches = match &filter_lower {
            None => true,
            Some(pat) => m.path.to_ascii_lowercase().contains(pat),
        };
        if matches {
            matched_ids.insert(m.id, m.clone());
            let mut item = json!({
                "id": m.id,
                "base": format!("0x{:x}", m.base),
                "end": format!("0x{:x}", m.end),
                "size": m.end.saturating_sub(m.base),
                "path": m.path,
                "unique_blocks": m.unique_blocks,
                "total_hits": m.total_hits,
            });
            if let Some(cid) = m.containing_id {
                item["containing_id"] = json!(cid);
            }
            if let Some(entry) = m.entry {
                item["entry"] = json!(format!("0x{:x}", entry));
            }
            filtered_modules.push(item);
        }
    }

    let matching_blocks: Vec<(u16, u32, u16, u64)> = block_hits
        .into_iter()
        .filter(|((mod_id, _, _), _)| matched_ids.contains_key(mod_id))
        .map(|((mod_id, off, size), hits)| (mod_id, off, size, hits))
        .collect();

    let total_matched_unique = matching_blocks.len();
    let page_end = offset.saturating_add(limit).min(total_matched_unique);
    let has_more = include_blocks && page_end < total_matched_unique;
    let next_offset = if has_more { Some(page_end) } else { None };

    let basic_blocks: Vec<Value> = if !include_blocks || offset >= total_matched_unique {
        Vec::new()
    } else {
        matching_blocks[offset..page_end]
            .iter()
            .map(|(mod_id, off, size, hits)| {
                let m = matched_ids.get(mod_id);
                let base = m.map(|entry| entry.base).unwrap_or(0);
                let mod_path = m.map(|entry| entry.path.as_str()).unwrap_or("");
                let mod_name = Path::new(mod_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(mod_path);
                json!({
                    "module_id": mod_id,
                    "module_name": mod_name,
                    "offset": format!("0x{:x}", off),
                    "address": format!("0x{:x}", base.saturating_add(u64::from(*off))),
                    "size": size,
                    "hits": hits,
                })
            })
            .collect()
    };

    Ok(json!({
        "version": version,
        "flavor": flavor,
        "module_table_version": table_version,
        "format": format_name,
        "total_modules": modules.len(),
        "matched_modules": filtered_modules.len(),
        "total_basic_blocks": parsed_bb_count,
        "unique_basic_blocks": total_matched_unique,
        "modules": filtered_modules,
        "basic_blocks": basic_blocks,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": next_offset,
    }))
}

pub fn parse_drcov_file(
    log_path: &str,
    module_filter: Option<&str>,
    include_blocks: bool,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    let path = validate_existing_file(log_path, "log_path")?;
    let meta = fs::metadata(&path).map_err(|e| DebugError::Target {
        message: format!("failed to stat '{}': {e}", path.display()),
    })?;
    if meta.len() > MAX_DRCOV_FILE_BYTES as u64 {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "drcov log '{}' exceeds maximum supported size ({MAX_DRCOV_FILE_BYTES} bytes)",
                path.display()
            ),
        });
    }
    let bytes = fs::read(&path).map_err(|e| DebugError::Target {
        message: format!("failed to read '{}': {e}", path.display()),
    })?;
    let mut parsed = parse_drcov_bytes(&bytes, module_filter, include_blocks, offset, limit)?;
    parsed["log_path"] = json!(path.display().to_string());
    Ok(parsed)
}

fn find_newest_drcov_log(dir: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with("drcov") && n.ends_with(".log"))
                    .unwrap_or(false)
        })
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.pop().map(|(_, p)| p)
}

fn parse_drcachesim_metrics(text: &str) -> BTreeMap<String, u64> {
    let mut metrics = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(first) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let clean_num = first.replace(',', "");
        if let Ok(value) = clean_num.parse::<u64>() {
            let label = rest.trim();
            if let Some(key) = label.strip_prefix("total ") {
                metrics.insert(key.replace(' ', "_"), value);
            }
        }
    }
    metrics
}

fn collect_trace_files(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                files.push(path.display().to_string());
            } else if path.is_dir() {
                if let Ok(inner) = fs::read_dir(&path) {
                    for sub in inner.flatten() {
                        if sub.path().is_file() {
                            files.push(sub.path().display().to_string());
                        }
                    }
                }
            }
        }
    }
    files.sort();
    files.truncate(64);
    files
}

async fn handle_coverage(arguments: Value) -> Result<Value> {
    let args: DynamoRioCoverageArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.dynamorio.coverage arguments: {e}"),
        })?;
    if args.limit == 0 || args.limit > MAX_BLOCK_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_BLOCK_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let exe = validate_existing_file(&args.executable, "executable")?;
    let working_dir = validate_working_dir(args.working_dir.as_deref())?;
    let drrun = resolve_drrun(args.drrun_path.as_deref(), args.arch.as_deref())?;

    let user_dir = args
        .output_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let temp_dir = if let Some(ref dir) = user_dir {
        fs::create_dir_all(dir).map_err(|e| DebugError::Target {
            message: format!("failed to create output_dir '{}': {e}", dir.display()),
        })?;
        None
    } else {
        Some(create_temp_dir("umbra-drcov")?)
    };
    let log_dir = user_dir
        .as_ref()
        .or(temp_dir.as_ref())
        .expect("log directory constructed");

    let mut cmd_args = vec![
        "-t".to_string(),
        "drcov".to_string(),
        "-logdir".to_string(),
        log_dir.display().to_string(),
        "--".to_string(),
        exe.display().to_string(),
    ];
    cmd_args.extend(args.args);

    let output = run_drrun_command(&drrun, &cmd_args, working_dir.as_deref(), timeout).await;
    let cleanup_temp = !args.keep_logs && temp_dir.is_some();

    let output = match output {
        Ok(out) => out,
        Err(err) => {
            if let Some(ref dir) = temp_dir {
                let _ = fs::remove_dir_all(dir);
            }
            return Err(err);
        }
    };

    let Some(log_file) = find_newest_drcov_log(log_dir) else {
        if let Some(ref dir) = temp_dir {
            let _ = fs::remove_dir_all(dir);
        }
        return Err(DebugError::Target {
            message: format!(
                "DynamoRIO drcov produced no coverage log in '{}' (exit_code={}): {}",
                log_dir.display(),
                output.exit_code,
                output.stderr.trim()
            ),
        });
    };

    let parsed = parse_drcov_file(
        &log_file.display().to_string(),
        args.module_filter.as_deref(),
        args.include_blocks,
        args.offset,
        args.limit,
    );

    if cleanup_temp {
        if let Some(ref dir) = temp_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }

    let mut result = parsed?;
    result["drrun_path"] = json!(drrun.display().to_string());
    result["executable"] = json!(exe.display().to_string());
    result["exit_code"] = json!(output.exit_code);
    result["stdout"] = json!(output.stdout);
    result["stderr"] = json!(output.stderr);
    result["stdout_truncated"] = json!(output.stdout_truncated);
    result["stderr_truncated"] = json!(output.stderr_truncated);
    if cleanup_temp {
        result["log_retained"] = json!(false);
        result.as_object_mut().map(|m| m.remove("log_path"));
    } else {
        result["log_retained"] = json!(true);
    }
    Ok(result)
}

async fn handle_trace(arguments: Value) -> Result<Value> {
    let args: DynamoRioTraceArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.dynamorio.trace arguments: {e}"),
        })?;
    if !ALLOWED_SIMULATOR_TYPES.contains(&args.simulator_type.as_str()) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "unsupported simulator_type '{}' (expected one of: {})",
                args.simulator_type,
                ALLOWED_SIMULATOR_TYPES.join(", ")
            ),
        });
    }
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let exe = validate_existing_file(&args.executable, "executable")?;
    let working_dir = validate_working_dir(args.working_dir.as_deref())?;
    let drrun = resolve_drrun(args.drrun_path.as_deref(), args.arch.as_deref())?;

    let mut cmd_args = vec!["-t".to_string(), "drcachesim".to_string()];
    let mut owned_out_dir: Option<PathBuf> = None;

    if args.simulator_type == "offline" {
        let dir = if let Some(raw) = args
            .output_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let p = PathBuf::from(raw);
            fs::create_dir_all(&p).map_err(|e| DebugError::Target {
                message: format!("failed to create output_dir '{}': {e}", p.display()),
            })?;
            p
        } else {
            create_temp_dir("umbra-drmemtrace")?
        };
        cmd_args.push("-offline".to_string());
        cmd_args.push("-outdir".to_string());
        cmd_args.push(dir.display().to_string());
        owned_out_dir = Some(dir);
    } else {
        if args.simulator_type == "opcode_mix" {
            cmd_args.push("-instr_encodings".to_string());
        }
        cmd_args.push("-simulator_type".to_string());
        cmd_args.push(args.simulator_type.clone());
    }
    cmd_args.push("--".to_string());
    cmd_args.push(exe.display().to_string());
    cmd_args.extend(args.args);

    let output = run_drrun_command(&drrun, &cmd_args, working_dir.as_deref(), timeout).await?;
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    let metrics = parse_drcachesim_metrics(&combined);

    let mut result = json!({
        "drrun_path": drrun.display().to_string(),
        "executable": exe.display().to_string(),
        "simulator_type": args.simulator_type,
        "exit_code": output.exit_code,
        "metrics": metrics,
        "stdout": output.stdout,
        "stderr": output.stderr,
        "stdout_truncated": output.stdout_truncated,
        "stderr_truncated": output.stderr_truncated,
    });
    if let Some(dir) = owned_out_dir {
        result["output_dir"] = json!(dir.display().to_string());
        result["trace_files"] = json!(collect_trace_files(&dir));
    }
    Ok(result)
}

async fn handle_run(arguments: Value) -> Result<Value> {
    let args: DynamoRioRunArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid instrumentation.dynamorio.run arguments: {e}"),
        })?;
    let tool = args
        .tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let client_path = args
        .client_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if tool.is_some() && client_path.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "specify either tool or client_path, not both".to_string(),
        });
    }
    if tool.is_none() && !args.tool_args.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "tool_args requires tool to be specified".to_string(),
        });
    }
    if client_path.is_none() && !args.client_args.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "client_args requires client_path to be specified".to_string(),
        });
    }
    let validated_client = match client_path {
        Some(path) => Some(validate_existing_file(path, "client_path")?),
        None => None,
    };

    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let exe = validate_existing_file(&args.executable, "executable")?;
    let working_dir = validate_working_dir(args.working_dir.as_deref())?;
    let drrun = resolve_drrun(args.drrun_path.as_deref(), args.arch.as_deref())?;

    let mut cmd_args = Vec::new();
    cmd_args.extend(args.dr_args);
    if let Some(tool_name) = tool {
        cmd_args.push("-t".to_string());
        cmd_args.push(tool_name.to_string());
        cmd_args.extend(args.tool_args);
    } else if let Some(ref client) = validated_client {
        cmd_args.push("-c".to_string());
        cmd_args.push(client.display().to_string());
        cmd_args.extend(args.client_args);
    }
    cmd_args.push("--".to_string());
    cmd_args.push(exe.display().to_string());
    cmd_args.extend(args.args);

    let output = run_drrun_command(&drrun, &cmd_args, working_dir.as_deref(), timeout).await?;
    Ok(json!({
        "drrun_path": drrun.display().to_string(),
        "executable": exe.display().to_string(),
        "exit_code": output.exit_code,
        "stdout": output.stdout,
        "stderr": output.stderr,
        "stdout_truncated": output.stdout_truncated,
        "stderr_truncated": output.stderr_truncated,
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "parse_drcov" => {
            let args: DynamoRioParseDrcovArgs =
                serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
                    message: format!(
                        "invalid instrumentation.dynamorio.parse_drcov arguments: {e}"
                    ),
                })?;
            tokio::task::spawn_blocking(move || {
                parse_drcov_file(
                    &args.log_path,
                    args.module_filter.as_deref(),
                    args.include_blocks,
                    args.offset,
                    args.limit,
                )
            })
            .await
            .map_err(|e| DebugError::Target {
                message: format!("drcov parser task failed: {e}"),
            })?
        }
        "coverage" => handle_coverage(arguments).await,
        "trace" => handle_trace(arguments).await,
        "run" => handle_run(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown instrumentation.dynamorio operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_binary_drcov_v3_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            b"DRCOV VERSION: 3\nDRCOV FLAVOR: drcov\nModule Table: version 5, count 2\nColumns: id, containing_id, start, end, entry, offset, preferred_base, checksum, timestamp, path\n  0,   0, 0x00007ff600010000, 0x00007ff600020000, 0x00007ff600011000, 0000000000000000, 0x0000000140000000, 0x00000000, 0x00000000,  C:\\Temp\\probe.exe\n  1,   1, 0x00007ff900000000, 0x00007ff900100000, 0x00007ff900001000, 0000000000000000, 0x00007ff900000000, 0x00000000, 0x00000000,  C:\\Windows\\System32\\ntdll.dll\nBB Table: 3 bbs\n",
        );
        for (off, size, mod_id) in [(0x1000u32, 12u16, 0u16), (0x1000, 12, 0), (0x2400, 8, 1)] {
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&mod_id.to_le_bytes());
        }
        out
    }

    #[test]
    fn parses_binary_and_text_drcov_with_filtering_and_pagination() {
        let bin = build_binary_drcov_v3_fixture();
        let parsed = parse_drcov_bytes(&bin, Some("probe"), true, 0, 10).unwrap();
        assert_eq!(parsed["version"], 3);
        assert_eq!(parsed["format"], "binary");
        assert_eq!(parsed["total_modules"], 2);
        assert_eq!(parsed["matched_modules"], 1);
        assert_eq!(parsed["total_basic_blocks"], 3);
        assert_eq!(parsed["unique_basic_blocks"], 1);
        assert_eq!(parsed["modules"][0]["total_hits"], 2);
        assert_eq!(parsed["basic_blocks"][0]["address"], "0x7ff600011000");

        let text = b"DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 2\n  0, 0x100000, 0x105000, 0x101000, 0x0, 0x0, /tmp/target\n  1, 0x200000, 0x205000, 0x201000, 0x0, 0x0, /lib/libc.so.6\nBB Table: 3 bbs\nmodule[  0]: 0x100,  6\nmodule[  0]: 0x200,  8\nmodule[  1]: 0x300,  4\n";
        let page1 = parse_drcov_bytes(text, None, true, 0, 2).unwrap();
        assert_eq!(page1["format"], "text");
        assert_eq!(page1["unique_basic_blocks"], 3);
        assert_eq!(page1["has_more"], true);
        assert_eq!(page1["next_offset"], 2);
        assert_eq!(page1["basic_blocks"].as_array().unwrap().len(), 2);

        let page2 = parse_drcov_bytes(text, None, true, 2, 2).unwrap();
        assert_eq!(page2["has_more"], false);
        assert_eq!(page2["basic_blocks"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rejects_missing_drrun_and_invalid_arguments() {
        let err =
            resolve_drrun(Some("Z:\\definitely\\missing\\drrun.exe"), Some("x64")).unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let err_sim = dispatch(
                "trace",
                json!({
                    "executable": "missing.exe",
                    "simulator_type": "invalid_sim"
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_sim, DebugError::InvalidParameter { .. }));

            let err_run = dispatch(
                "run",
                json!({
                    "executable": "missing.exe",
                    "tool": "drcov",
                    "client_path": "client.dll"
                }),
            )
            .await
            .unwrap_err();
            assert!(matches!(err_run, DebugError::InvalidParameter { .. }));
        });
    }
}
