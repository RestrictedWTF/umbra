use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, paginate, resolve_tool_executable, run_cli_raw,
    validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const BINWALK_ENV_VAR: &str = "UMBRA_BINWALK_PATH";
const BINWALK_TOOL_LABEL: &str = "Binwalk";
const BINWALK_MISSING_MSG: &str =
    "Binwalk v3 CLI not found. Install it with `cargo install binwalk` or set UMBRA_BINWALK_PATH / binwalk_path.";
const MAX_WALK_ENTRIES: usize = 2000;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinwalkScanArgs {
    path: String,
    #[serde(default)]
    search_all: bool,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    threads: Option<usize>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default)]
    binwalk_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BinwalkExtractArgs {
    path: String,
    output_dir: String,
    #[serde(default)]
    matryoshka: bool,
    #[serde(default)]
    search_all: bool,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    threads: Option<usize>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page_limit")]
    limit: usize,
    #[serde(default)]
    binwalk_path: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Serialize)]
struct BinwalkFinding {
    file_path: String,
    offset: u64,
    offset_hex: String,
    size: u64,
    name: String,
    confidence: u64,
    description: String,
    extraction_declined: bool,
}

#[derive(Debug, Serialize)]
struct BinwalkExtractionRecord {
    id: String,
    extractor: String,
    success: bool,
    size: u64,
    output_directory: String,
}

#[derive(Debug, Serialize)]
struct ExtractedFileRecord {
    relative_path: String,
    size_bytes: u64,
}

struct TempWorkspaceDir {
    path: PathBuf,
}

impl TempWorkspaceDir {
    fn create(prefix: &str) -> Result<Self> {
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = std::env::temp_dir().join(format!("{prefix}_{pid}_{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(DebugError::Target {
                        message: format!("Failed to create temporary Binwalk log directory: {e}"),
                    });
                }
            }
        }
        Err(DebugError::Target {
            message: "Exhausted temporary directory attempts for Binwalk log".to_string(),
        })
    }

    fn log_file_path(&self) -> PathBuf {
        self.path.join("binwalk.json")
    }
}

impl Drop for TempWorkspaceDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "scan",
            description: "Scan a binary, firmware image, or container for embedded signatures using headless Binwalk v3 (`-q -l`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless Binwalk v3 signature scan on the target file without modifying it.",
            prerequisites: "Headless Binwalk v3 CLI (`binwalk` on PATH, `$HOME/.cargo/bin/binwalk`, `UMBRA_BINWALK_PATH`, or `binwalk_path`).",
            limitations: Some("Page limit is capped at 500 signature findings per call."),
            schema: schemars::schema_for!(BinwalkScanArgs).to_value(),
        },
        OperationEntry {
            operation: "extract",
            description: "Carve and extract embedded payloads from a file into `output_dir` using headless Binwalk v3 (`-q -e [-M] -C`), returning structured extraction records and paginated extracted files.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Carves embedded signatures and writes extracted payloads into `output_dir`.",
            prerequisites: "Headless Binwalk v3 CLI (`binwalk` on PATH, `$HOME/.cargo/bin/binwalk`, `UMBRA_BINWALK_PATH`, or `binwalk_path`).",
            limitations: Some("Extracted file enumeration walks up to 2000 entries and paginates up to 500 per call."),
            schema: schemars::schema_for!(BinwalkExtractArgs).to_value(),
        },
    ]
}

fn resolve_binwalk_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let mut extra_paths = Vec::new();
    #[cfg(windows)]
    {
        if let Some(home) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            extra_paths.push(
                PathBuf::from(home)
                    .join(".cargo")
                    .join("bin")
                    .join("binwalk.exe")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            extra_paths.push(
                PathBuf::from(home)
                    .join(".cargo")
                    .join("bin")
                    .join("binwalk")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    let extra_refs: Vec<&str> = extra_paths.iter().map(String::as_str).collect();
    let exe_names: &[&str] = if cfg!(windows) {
        &["binwalk.exe", "binwalk"]
    } else {
        &["binwalk"]
    };
    resolve_tool_executable(
        explicit,
        BINWALK_ENV_VAR,
        exe_names,
        &extra_refs,
        BINWALK_TOOL_LABEL,
        BINWALK_MISSING_MSG,
    )
}

fn validate_threads(threads: Option<usize>) -> Result<Option<usize>> {
    if let Some(t) = threads {
        if t == 0 || t > 64 {
            return Err(DebugError::InvalidParameter {
                message: format!("threads must be between 1 and 64, got {t}"),
            });
        }
    }
    Ok(threads)
}

fn validate_sig_filters(values: &[String], label: &str) -> Result<Vec<String>> {
    if values.len() > 64 {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} cannot exceed 64 entries"),
        });
    }
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DebugError::InvalidParameter {
                message: format!("{label} entries must not be empty"),
            });
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn push_filter_args(
    args: &mut Vec<String>,
    search_all: bool,
    include: &[String],
    exclude: &[String],
    threads: Option<usize>,
) {
    if search_all {
        args.push("-a".to_string());
    }
    for sig in include {
        args.push("-y".to_string());
        args.push(sig.clone());
    }
    for sig in exclude {
        args.push("-x".to_string());
        args.push(sig.clone());
    }
    if let Some(t) = threads {
        args.push("-t".to_string());
        args.push(t.to_string());
    }
}

fn parse_binwalk_log(raw: &str) -> Result<Vec<Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(arr) = serde_json::from_str::<Vec<Value>>(trimmed) {
        return Ok(arr);
    }

    let mut items = Vec::new();
    let mut idx = 0usize;
    let bytes = trimmed.as_bytes();
    while idx < bytes.len() {
        while idx < bytes.len()
            && matches!(
                bytes[idx],
                b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']'
            )
        {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let mut de = serde_json::Deserializer::from_str(&trimmed[idx..]).into_iter::<Value>();
        match de.next() {
            Some(Ok(val)) => {
                let offset = de.byte_offset();
                if offset == 0 {
                    break;
                }
                if let Value::Array(arr) = val {
                    items.extend(arr);
                } else {
                    items.push(val);
                }
                idx += offset;
            }
            Some(Err(e)) => {
                return Err(DebugError::Target {
                    message: format!("Failed to parse Binwalk JSON log: {e}"),
                });
            }
            None => break,
        }
    }
    Ok(items)
}

fn collect_analyses(entries: &[Value]) -> (Vec<BinwalkFinding>, Vec<BinwalkExtractionRecord>) {
    let mut findings = Vec::new();
    let mut extractions = Vec::new();

    for entry in entries {
        let Some(analysis) = entry.get("Analysis") else {
            continue;
        };
        let file_path = analysis
            .get("file_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        if let Some(file_map) = analysis.get("file_map").and_then(Value::as_array) {
            for item in file_map {
                let offset = item.get("offset").and_then(Value::as_u64).unwrap_or(0);
                findings.push(BinwalkFinding {
                    file_path: file_path.clone(),
                    offset,
                    offset_hex: format!("0x{offset:x}"),
                    size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    confidence: item.get("confidence").and_then(Value::as_u64).unwrap_or(0),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    extraction_declined: item
                        .get("extraction_declined")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }
        }

        if let Some(ext_map) = analysis.get("extractions").and_then(Value::as_object) {
            for (id, rec) in ext_map {
                extractions.push(BinwalkExtractionRecord {
                    id: id.clone(),
                    extractor: rec
                        .get("extractor")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    success: rec.get("success").and_then(Value::as_bool).unwrap_or(false),
                    size: rec.get("size").and_then(Value::as_u64).unwrap_or(0),
                    output_directory: rec
                        .get("output_directory")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
    }

    (findings, extractions)
}

fn collect_extracted_files(root: &Path) -> Result<(Vec<ExtractedFileRecord>, bool)> {
    let mut queue = VecDeque::new();
    queue.push_back(root.to_path_buf());
    let mut files = Vec::new();
    let mut visited = 0usize;
    let mut truncated = false;

    while let Some(dir) = queue.pop_front() {
        let read_dir = fs::read_dir(&dir).map_err(|e| DebugError::Target {
            message: format!(
                "Failed to read Binwalk output directory `{}`: {e}",
                dir.display()
            ),
        })?;
        for entry in read_dir {
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                truncated = true;
                break;
            }
            let entry = entry.map_err(|e| DebugError::Target {
                message: format!("Failed to iterate Binwalk output directory: {e}"),
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| DebugError::Target {
                message: format!(
                    "Failed to inspect extracted entry `{}`: {e}",
                    path.display()
                ),
            })?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                queue.push_back(path);
            } else if file_type.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                files.push(ExtractedFileRecord {
                    relative_path: rel,
                    size_bytes,
                });
            }
        }
        if truncated {
            break;
        }
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok((files, truncated))
}

pub async fn dispatch(operation: &str, args: Value) -> Result<Value> {
    match operation {
        "scan" => {
            let parsed: BinwalkScanArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.binwalk.scan args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let limit = validate_limit(parsed.limit)?;
            let threads = validate_threads(parsed.threads)?;
            let include = validate_sig_filters(&parsed.include, "include")?;
            let exclude = validate_sig_filters(&parsed.exclude, "exclude")?;
            let target = validate_existing_file(&parsed.path, "Binwalk target file")?;
            let exe = resolve_binwalk_executable(parsed.binwalk_path)?;

            let temp_dir = TempWorkspaceDir::create("umbra_binwalk_scan")?;
            let log_path = temp_dir.log_file_path();
            let mut cmd_args = vec![
                "-q".to_string(),
                "-l".to_string(),
                log_path.to_string_lossy().into_owned(),
            ];
            push_filter_args(
                &mut cmd_args,
                parsed.search_all,
                &include,
                &exclude,
                threads,
            );
            cmd_args.push(target.to_string_lossy().into_owned());

            let _ = run_cli_raw(&exe, &cmd_args, timeout_ms, BINWALK_TOOL_LABEL, &[0]).await?;
            let raw_log = fs::read_to_string(&log_path).map_err(|e| DebugError::Target {
                message: format!(
                    "Failed to read Binwalk scan log `{}`: {e}",
                    log_path.display()
                ),
            })?;
            let entries = parse_binwalk_log(&raw_log)?;
            let (findings, _) = collect_analyses(&entries);
            let (page, total, has_more) = paginate(findings, parsed.offset, limit);

            Ok(json!({
                "path": target.to_string_lossy(),
                "total": total,
                "offset": parsed.offset,
                "limit": limit,
                "has_more": has_more,
                "signatures": page,
            }))
        }
        "extract" => {
            let parsed: BinwalkExtractArgs =
                serde_json::from_value(args).map_err(|e| DebugError::InvalidParameter {
                    message: format!("Invalid static.binwalk.extract args: {e}"),
                })?;
            let timeout_ms = validate_timeout(parsed.timeout_ms)?;
            let limit = validate_limit(parsed.limit)?;
            let threads = validate_threads(parsed.threads)?;
            let include = validate_sig_filters(&parsed.include, "include")?;
            let exclude = validate_sig_filters(&parsed.exclude, "exclude")?;
            let target = validate_existing_file(&parsed.path, "Binwalk target file")?;
            let out_trimmed = parsed.output_dir.trim();
            if out_trimmed.is_empty() {
                return Err(DebugError::InvalidParameter {
                    message: "output_dir must not be empty".to_string(),
                });
            }
            let out_dir = PathBuf::from(out_trimmed);
            fs::create_dir_all(&out_dir).map_err(|e| DebugError::Target {
                message: format!("Failed to create output_dir `{}`: {e}", out_dir.display()),
            })?;
            let exe = resolve_binwalk_executable(parsed.binwalk_path)?;

            let temp_dir = TempWorkspaceDir::create("umbra_binwalk_ext")?;
            let log_path = temp_dir.log_file_path();
            let mut cmd_args = vec![
                "-q".to_string(),
                "-e".to_string(),
                "-C".to_string(),
                out_dir.to_string_lossy().into_owned(),
                "-l".to_string(),
                log_path.to_string_lossy().into_owned(),
            ];
            if parsed.matryoshka {
                cmd_args.push("-M".to_string());
            }
            push_filter_args(
                &mut cmd_args,
                parsed.search_all,
                &include,
                &exclude,
                threads,
            );
            cmd_args.push(target.to_string_lossy().into_owned());

            let _ = run_cli_raw(&exe, &cmd_args, timeout_ms, BINWALK_TOOL_LABEL, &[0]).await?;
            let raw_log = fs::read_to_string(&log_path).map_err(|e| DebugError::Target {
                message: format!(
                    "Failed to read Binwalk extraction log `{}`: {e}",
                    log_path.display()
                ),
            })?;
            let entries = parse_binwalk_log(&raw_log)?;
            let (findings, extractions) = collect_analyses(&entries);
            let (files, file_walk_truncated) = collect_extracted_files(&out_dir)?;
            let (file_page, total_files, has_more) = paginate(files, parsed.offset, limit);

            Ok(json!({
                "path": target.to_string_lossy(),
                "output_dir": out_dir.to_string_lossy(),
                "matryoshka": parsed.matryoshka,
                "analyses_count": entries.len(),
                "signatures_count": findings.len(),
                "signatures": findings,
                "extractions": extractions,
                "total_extracted_files": total_files,
                "file_walk_truncated": file_walk_truncated,
                "offset": parsed.offset,
                "limit": limit,
                "has_more": has_more,
                "extracted_files": file_page,
            }))
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown static.binwalk operation: {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_binwalk_log_handles_valid_and_matryoshka_logs() {
        let matryoshka_log = r#"[
{"Analysis": {"file_path": "a.bin", "file_map": [{"offset": 128, "size": 51, "name": "gzip", "confidence": 250, "description": "gz"}], "extractions": {}}}
],
{
"Analysis": {"file_path": "a.bin.extracted/80/decompressed.bin", "file_map": [], "extractions": {}}
}
]"#;
        let parsed = parse_binwalk_log(matryoshka_log).expect("matryoshka log should parse");
        assert_eq!(parsed.len(), 2);
        let (findings, _) = collect_analyses(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].offset, 128);
        assert_eq!(findings[0].offset_hex, "0x80");
        assert_eq!(findings[0].name, "gzip");
    }

    #[tokio::test]
    async fn binwalk_rejects_invalid_threads_and_missing_executable() {
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let thr_err = dispatch(
            "scan",
            json!({
                "path": cargo_toml,
                "threads": 0,
            }),
        )
        .await
        .expect_err("zero threads must error");
        assert!(matches!(thr_err, DebugError::InvalidParameter { .. }));

        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("__missing_binwalk__.exe");
        let missing_err = dispatch(
            "scan",
            json!({
                "path": cargo_toml,
                "binwalk_path": missing,
            }),
        )
        .await
        .expect_err("missing binwalk_path should return NotSupported");
        assert!(matches!(missing_err, DebugError::NotSupported { .. }));
    }
}
