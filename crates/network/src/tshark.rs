use crate::catalogue::{
    TsharkCaptureArgs, TsharkConversationsArgs, TsharkExportObjectsArgs, TsharkFollowStreamArgs,
    TsharkInfoArgs, TsharkPacketsArgs, TsharkSummaryArgs, MAX_CAPTURE_PACKETS, MAX_CAPTURE_SECS,
    MAX_DETAIL_PACKETS, MAX_PAGE_LIMIT, MAX_STREAM_BYTES, MAX_TIMEOUT_MS,
};
use common::{DebugError, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time;

const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERR_BYTES: usize = 32 * 1024;
const MAX_COLLECTED_PACKETS: usize = 100_000;
const MAX_FIELDS: usize = 64;
const MAX_DECODE_AS: usize = 32;
const DEFAULT_PACKET_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "_ws.col.protocol",
    "frame.len",
    "_ws.col.info",
];
const ALLOWED_SUMMARY_STATS: &[&str] = &[
    "phs",
    "conv_tcp",
    "conv_udp",
    "conv_ip",
    "endpoints_ip",
    "http_tree",
    "dns",
];
const ALLOWED_FOLLOW_PROTOCOLS: &[&str] = &["tcp", "udp", "tls", "http", "http2", "quic"];
const ALLOWED_FOLLOW_MODES: &[&str] = &["ascii", "hex", "raw", "yaml"];
const ALLOWED_CONV_PROTOCOLS: &[&str] = &["tcp", "udp", "ip", "ipv6", "eth", "sctp", "tls"];
const ALLOWED_CONV_KINDS: &[&str] = &["conversations", "endpoints"];
const ALLOWED_EXPORT_PROTOCOLS: &[&str] = &["http", "smb", "dicom", "imf", "tftp", "ftp-data"];

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

pub fn resolve_tshark(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "network.tshark executable not found at '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    if let Some(raw) = std::env::var_os("UMBRA_TSHARK_PATH") {
        let path = PathBuf::from(raw);
        if !path.is_file() {
            return Err(DebugError::NotSupported {
                message: format!(
                    "UMBRA_TSHARK_PATH points to missing file '{}'",
                    path.display()
                ),
            });
        }
        return Ok(path);
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let scoop = PathBuf::from(profile)
                .join("scoop")
                .join("apps")
                .join("wireshark")
                .join("current")
                .join("tshark.exe");
            if scoop.is_file() {
                return Ok(scoop);
            }
        }
        for well_known in [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ] {
            let candidate = PathBuf::from(well_known);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        if let Some(found) = find_in_path("tshark.exe") {
            return Ok(found);
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(found) = find_in_path("tshark") {
            return Ok(found);
        }
    }
    Err(DebugError::NotSupported {
        message: "TShark executable not found. Install Wireshark/TShark or set UMBRA_TSHARK_PATH."
            .to_string(),
    })
}

pub fn resolve_sibling_capinfos(tshark: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "capinfos.exe"
    } else {
        "capinfos"
    };
    tshark
        .parent()
        .map(|p| p.join(name))
        .filter(|p| p.is_file())
        .or_else(|| find_in_path(name))
}

pub fn validate_timeout_ms(timeout_ms: u32) -> Result<Duration> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(DebugError::InvalidParameter {
            message: format!("timeout_ms must be within 1..={MAX_TIMEOUT_MS}, got {timeout_ms}"),
        });
    }
    Ok(Duration::from_millis(timeout_ms as u64))
}

fn validate_existing_file(raw: &str, label: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must be a non-empty file path"),
        });
    }
    let path = PathBuf::from(trimmed);
    if !path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found: '{}'", path.display()),
        });
    }
    Ok(path)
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

fn validate_fields(fields: &[String]) -> Result<Vec<String>> {
    if fields.is_empty() || fields.len() > MAX_FIELDS {
        return Err(DebugError::InvalidParameter {
            message: format!("fields must contain 1..={MAX_FIELDS} field names"),
        });
    }
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let trimmed = field.trim();
        if trimmed.is_empty()
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "invalid TShark field name '{field}' (allowed: ASCII alphanumeric, '_', '.', '-')"
                ),
            });
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn validate_decode_as(entries: &[String]) -> Result<Vec<String>> {
    if entries.len() > MAX_DECODE_AS {
        return Err(DebugError::InvalidParameter {
            message: format!("decode_as accepts at most {MAX_DECODE_AS} rules"),
        });
    }
    let mut out = Vec::with_capacity(entries.len());
    for rule in entries {
        let trimmed = rule.trim();
        if trimmed.is_empty()
            || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
            || !trimmed.contains("==")
            || !trimmed.contains(',')
        {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "invalid decode_as rule '{rule}' (expected selector==match,protocol with no whitespace)"
                ),
            });
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn validate_choice<'a>(value: &str, allowed: &'a [&'a str], label: &str) -> Result<&'a str> {
    let trimmed = value.trim();
    for item in allowed {
        if *item == trimmed {
            return Ok(*item);
        }
    }
    Err(DebugError::InvalidParameter {
        message: format!(
            "unsupported {label} '{}' (expected one of: {})",
            value,
            allowed.join(", ")
        ),
    })
}

struct SubprocessOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < cap {
            let take = n.min(cap - out.len());
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

async fn run_cli(
    exe: &Path,
    args: &[String],
    timeout: Duration,
    label: &str,
) -> Result<SubprocessOutput> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| DebugError::NotSupported {
        message: format!("failed to launch {label} ('{}'): {e}", exe.display()),
    })?;
    let stdout_pipe = child.stdout.take().ok_or_else(|| DebugError::Com {
        message: format!("missing stdout pipe from {label}"),
    })?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| DebugError::Com {
        message: format!("missing stderr pipe from {label}"),
    })?;
    let out_task = tokio::spawn(read_capped(stdout_pipe, MAX_OUTPUT_BYTES));
    let err_task = tokio::spawn(read_capped(stderr_pipe, MAX_ERR_BYTES));
    let status = match time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| DebugError::Com {
            message: format!("error waiting for {label}: {e}"),
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(DebugError::Timeout);
        }
    };
    let (stdout_bytes, stdout_truncated) = out_task
        .await
        .map_err(|e| DebugError::Com {
            message: format!("{label} stdout reader panicked: {e}"),
        })?
        .map_err(|e| DebugError::Com {
            message: format!("{label} stdout read error: {e}"),
        })?;
    let (stderr_bytes, _) = err_task
        .await
        .map_err(|e| DebugError::Com {
            message: format!("{label} stderr reader panicked: {e}"),
        })?
        .map_err(|e| DebugError::Com {
            message: format!("{label} stderr read error: {e}"),
        })?;
    Ok(SubprocessOutput {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        stdout_truncated,
    })
}

fn stat_to_z_flag(stat: &str) -> (&'static str, &'static str) {
    match stat {
        "phs" => ("phs", "io,phs"),
        "conv_tcp" => ("conv_tcp", "conv,tcp"),
        "conv_udp" => ("conv_udp", "conv,udp"),
        "conv_ip" => ("conv_ip", "conv,ip"),
        "endpoints_ip" => ("endpoints_ip", "endpoints,ip"),
        "http_tree" => ("http_tree", "http,tree"),
        "dns" => ("dns", "dns,tree"),
        _ => ("phs", "io,phs"),
    }
}

fn split_tshark_stat_blocks(stdout: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim_end();
        if trimmed.starts_with("===") && trimmed.ends_with("===") && !current.is_empty() {
            let joined = current.join("\n").trim().to_string();
            if !joined.is_empty() {
                blocks.push(joined);
            }
            current.clear();
        }
        current.push(trimmed);
    }
    if !current.is_empty() {
        let joined = current.join("\n").trim().to_string();
        if !joined.is_empty() {
            blocks.push(joined);
        }
    }
    blocks
}

fn parse_capinfos_key_values(stdout: &str) -> Map<String, Value> {
    let mut meta = Map::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                meta.insert(key.to_string(), json!(val));
            }
        }
    }
    meta
}

fn parse_interfaces(stdout: &str) -> Vec<Value> {
    let mut interfaces = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((num_part, rest)) = trimmed.split_once('.') {
            if let Ok(index) = num_part.trim().parse::<u32>() {
                let rest = rest.trim();
                let (name, description) = if let Some(open) = rest.rfind(" (") {
                    if rest.ends_with(')') && open > 0 {
                        (
                            rest[..open].trim().to_string(),
                            Some(rest[open + 2..rest.len() - 1].trim().to_string()),
                        )
                    } else {
                        (rest.to_string(), None)
                    }
                } else {
                    (rest.to_string(), None)
                };
                interfaces.push(json!({
                    "index": index,
                    "name": name,
                    "description": description,
                    "raw": trimmed,
                }));
                continue;
            }
        }
        interfaces.push(json!({
            "index": null,
            "name": trimmed,
            "description": null,
            "raw": trimmed,
        }));
    }
    interfaces
}

fn parse_conversation_rows(stdout: &str) -> (Vec<String>, Vec<String>, Vec<Value>) {
    let mut header_lines = Vec::new();
    let mut rows = Vec::new();
    let mut column_headers: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("===") || trimmed.starts_with("Filter:") {
            header_lines.push(line.trim_end().to_string());
            continue;
        }
        if trimmed.contains('|') {
            header_lines.push(line.trim_end().to_string());
            let parts: Vec<String> = trimmed
                .split('|')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("Address A")
                || parts
                    .first()
                    .is_some_and(|first| first.eq_ignore_ascii_case("Address"))
            {
                column_headers = parts;
            }
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(arrow_pos) = tokens.iter().position(|t| *t == "<->") {
            if arrow_pos >= 1 && arrow_pos + 1 < tokens.len() {
                let addr_a = tokens[..arrow_pos].join(" ");
                let addr_b = tokens[arrow_pos + 1];
                let metrics = &tokens[arrow_pos + 2..];
                rows.push(json!({
                    "address_a": addr_a,
                    "address_b": addr_b,
                    "metrics": metrics,
                    "raw": trimmed,
                }));
                continue;
            }
        }
        if tokens.len() >= 2 && !trimmed.starts_with("Ethernet") && !trimmed.starts_with("IPv") {
            rows.push(json!({
                "address": tokens[0],
                "metrics": &tokens[1..],
                "raw": trimmed,
            }));
        } else {
            header_lines.push(line.trim_end().to_string());
        }
    }
    (header_lines, column_headers, rows)
}

async fn handle_info(arguments: Value) -> Result<Value> {
    let args: TsharkInfoArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.info arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let capinfos = resolve_sibling_capinfos(&tshark);
    let out = run_cli(&tshark, &["-v".to_string()], timeout, "tshark -v").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark -v exited with {:?}: {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let version = out
        .stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("unknown")
        .to_string();
    let mut payload = json!({
        "tshark_path": tshark,
        "version": version,
        "capinfos_path": capinfos,
    });
    if args.list_interfaces {
        match run_cli(&tshark, &["-D".to_string()], timeout, "tshark -D").await {
            Ok(iface_out) if iface_out.exit_code == Some(0) => {
                let ifaces = parse_interfaces(&iface_out.stdout);
                payload["interfaces"] = json!(ifaces);
                payload["interfaces_error"] = Value::Null;
            }
            Ok(iface_out) => {
                payload["interfaces"] = json!([]);
                payload["interfaces_error"] = json!(format!(
                    "tshark -D exited with {:?}: {}",
                    iface_out.exit_code,
                    iface_out.stderr.trim()
                ));
            }
            Err(err) => {
                payload["interfaces"] = json!([]);
                payload["interfaces_error"] = json!(err.to_string());
            }
        }
    }
    Ok(payload)
}

async fn handle_summary(arguments: Value) -> Result<Value> {
    let args: TsharkSummaryArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.summary arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let pcap = validate_existing_file(&args.pcap_path, "pcap_path")?;
    let display_filter = match args.display_filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_no_ctrl(f, "display_filter")?),
        _ => None,
    };
    let chosen_stats: Vec<String> = match args.stats {
        Some(list) => {
            if list.is_empty() || list.len() > ALLOWED_SUMMARY_STATS.len() {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "stats must contain 1..={} preset names",
                        ALLOWED_SUMMARY_STATS.len()
                    ),
                });
            }
            let mut validated = Vec::with_capacity(list.len());
            for s in list {
                let valid = validate_choice(&s, ALLOWED_SUMMARY_STATS, "stats preset")?;
                if !validated.iter().any(|x| x == valid) {
                    validated.push(valid.to_string());
                }
            }
            validated
        }
        None => vec![
            "phs".to_string(),
            "conv_tcp".to_string(),
            "conv_udp".to_string(),
        ],
    };
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let mut cli_args = vec![
        "-r".to_string(),
        pcap.to_string_lossy().into_owned(),
        "-q".to_string(),
    ];
    if let Some(ref f) = display_filter {
        cli_args.push("-Y".to_string());
        cli_args.push(f.clone());
    }
    let mut stat_keys = Vec::with_capacity(chosen_stats.len());
    for s in &chosen_stats {
        let (key, z_arg) = stat_to_z_flag(s);
        stat_keys.push(key);
        cli_args.push("-z".to_string());
        cli_args.push(z_arg.to_string());
    }
    let tshark_out = run_cli(&tshark, &cli_args, timeout, "tshark summary").await?;
    if tshark_out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark summary failed ({:?}): {}",
                tshark_out.exit_code,
                tshark_out.stderr.trim()
            ),
        });
    }
    let blocks = split_tshark_stat_blocks(&tshark_out.stdout);
    let mut stats_map = BTreeMap::new();
    for (idx, key) in stat_keys.iter().enumerate() {
        if let Some(block) = blocks.get(idx) {
            stats_map.insert((*key).to_string(), json!(block));
        }
    }
    let mut capinfos_meta = Value::Null;
    if let Some(capinfos) = resolve_sibling_capinfos(&tshark) {
        let cap_args = vec![
            "-M".to_string(),
            "-c".to_string(),
            "-s".to_string(),
            "-u".to_string(),
            "-a".to_string(),
            "-e".to_string(),
            pcap.to_string_lossy().into_owned(),
        ];
        if let Ok(cap_out) = run_cli(&capinfos, &cap_args, timeout, "capinfos").await {
            if cap_out.exit_code == Some(0) {
                capinfos_meta = Value::Object(parse_capinfos_key_values(&cap_out.stdout));
            }
        }
    }
    let file_size_bytes = std::fs::metadata(&pcap).map(|m| m.len()).unwrap_or(0);
    Ok(json!({
        "pcap_path": pcap,
        "file_size_bytes": file_size_bytes,
        "display_filter": display_filter,
        "capinfos": capinfos_meta,
        "stats": stats_map,
        "raw_stats": tshark_out.stdout.trim(),
        "truncated": tshark_out.stdout_truncated,
    }))
}

async fn handle_packets(arguments: Value) -> Result<Value> {
    let args: TsharkPacketsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.packets arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let pcap = validate_existing_file(&args.pcap_path, "pcap_path")?;
    let max_allowed = if args.detail {
        MAX_DETAIL_PACKETS
    } else {
        MAX_PAGE_LIMIT
    };
    if args.limit == 0 || args.limit > max_allowed {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={max_allowed} (detail={}), got {}",
                args.detail, args.limit
            ),
        });
    }
    let display_filter = match args.display_filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_no_ctrl(f, "display_filter")?),
        _ => None,
    };
    let decode_as = match args.decode_as.as_deref() {
        Some(list) if !list.is_empty() => Some(validate_decode_as(list)?),
        _ => None,
    };
    let field_names: Vec<String> = match args.fields.as_deref() {
        Some(list) => validate_fields(list)?,
        None => DEFAULT_PACKET_FIELDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let mut cli_args = vec!["-r".to_string(), pcap.to_string_lossy().into_owned()];
    if let Some(ref rules) = decode_as {
        for rule in rules {
            cli_args.push("-d".to_string());
            cli_args.push(rule.clone());
        }
    }
    if let Some(ref f) = display_filter {
        cli_args.push("-Y".to_string());
        cli_args.push(f.clone());
    } else if let Some(cap_count) = args
        .offset
        .checked_add(args.limit)
        .and_then(|v| v.checked_add(1))
    {
        cli_args.push("-c".to_string());
        cli_args.push(cap_count.to_string());
    }
    if args.detail {
        cli_args.push("-T".to_string());
        cli_args.push("json".to_string());
        cli_args.push("--no-duplicate-keys".to_string());
        let out = run_cli(&tshark, &cli_args, timeout, "tshark packets json").await?;
        if out.exit_code != Some(0) {
            return Err(DebugError::Com {
                message: format!(
                    "tshark packets failed ({:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }
        let parsed_all: Vec<Value> = if out.stdout.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&out.stdout).map_err(|e| DebugError::Com {
                message: format!("failed to parse tshark -T json output: {e}"),
            })?
        };
        let total = parsed_all.len();
        let start = args.offset.min(total);
        let end = start.saturating_add(args.limit).min(total);
        let slice = parsed_all[start..end].to_vec();
        return Ok(json!({
            "pcap_path": pcap,
            "detail": true,
            "display_filter": display_filter,
            "offset": args.offset,
            "limit": args.limit,
            "returned": slice.len(),
            "total": if display_filter.is_some() { json!(total) } else { Value::Null },
            "has_more": end < total,
            "truncated": out.stdout_truncated,
            "packets": slice,
        }));
    }
    cli_args.push("-T".to_string());
    cli_args.push("fields".to_string());
    cli_args.push("-E".to_string());
    cli_args.push("header=n".to_string());
    cli_args.push("-E".to_string());
    cli_args.push("separator=/t".to_string());
    cli_args.push("-E".to_string());
    cli_args.push("occurrence=a".to_string());
    for field in &field_names {
        cli_args.push("-e".to_string());
        cli_args.push(field.clone());
    }
    let out = run_cli(&tshark, &cli_args, timeout, "tshark packets fields").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark packets failed ({:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let mut rows = Vec::new();
    let mut total_collected = 0usize;
    let mut collection_capped = false;
    for raw_line in out.stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        total_collected += 1;
        if total_collected > MAX_COLLECTED_PACKETS {
            collection_capped = true;
            break;
        }
        if total_collected <= args.offset {
            continue;
        }
        if rows.len() < args.limit {
            let parts: Vec<&str> = line.split('\t').collect();
            let mut obj = Map::new();
            for (idx, field) in field_names.iter().enumerate() {
                let val = parts.get(idx).copied().unwrap_or("");
                if !val.is_empty() {
                    obj.insert(field.clone(), json!(val));
                }
            }
            rows.push(Value::Object(obj));
        }
    }
    let has_more = total_collected > args.offset.saturating_add(rows.len()) || collection_capped;
    Ok(json!({
        "pcap_path": pcap,
        "detail": false,
        "display_filter": display_filter,
        "fields": field_names,
        "offset": args.offset,
        "limit": args.limit,
        "returned": rows.len(),
        "total": if display_filter.is_some() && !collection_capped {
            json!(total_collected)
        } else {
            Value::Null
        },
        "has_more": has_more,
        "truncated": out.stdout_truncated || collection_capped,
        "packets": rows,
    }))
}

async fn handle_follow_stream(arguments: Value) -> Result<Value> {
    let args: TsharkFollowStreamArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.follow_stream arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let pcap = validate_existing_file(&args.pcap_path, "pcap_path")?;
    let protocol = validate_choice(&args.protocol, ALLOWED_FOLLOW_PROTOCOLS, "protocol")?;
    let mode = validate_choice(&args.mode, ALLOWED_FOLLOW_MODES, "mode")?;
    if args.max_bytes == 0 || args.max_bytes > MAX_STREAM_BYTES {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "max_bytes must be within 1..={MAX_STREAM_BYTES}, got {}",
                args.max_bytes
            ),
        });
    }
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let z_arg = format!("follow,{protocol},{mode},{}", args.stream_index);
    let cli_args = vec![
        "-r".to_string(),
        pcap.to_string_lossy().into_owned(),
        "-q".to_string(),
        "-z".to_string(),
        z_arg,
    ];
    let out = run_cli(&tshark, &cli_args, timeout, "tshark follow").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark follow failed ({:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let mut header_lines = Vec::new();
    let mut body_lines = Vec::new();
    let mut in_body = false;
    for line in out.stdout.lines() {
        let trimmed = line.trim_end_matches('\r');
        if !in_body {
            if trimmed
                .starts_with("===================================================================")
            {
                if !header_lines.is_empty() {
                    in_body = true;
                }
                continue;
            }
            if trimmed.starts_with("Follow:")
                || trimmed.starts_with("Filter:")
                || trimmed.starts_with("Node ")
            {
                header_lines.push(trimmed.to_string());
                continue;
            }
            if !header_lines.is_empty() {
                in_body = true;
            }
        }
        if in_body {
            if trimmed == "===================================================================" {
                break;
            }
            body_lines.push(trimmed);
        }
    }
    let full_body = body_lines.join("\n");
    let (content, truncated) = if full_body.len() > args.max_bytes {
        let mut cut = args.max_bytes;
        while !full_body.is_char_boundary(cut) {
            cut -= 1;
        }
        (full_body[..cut].to_string(), true)
    } else {
        (full_body, out.stdout_truncated)
    };
    Ok(json!({
        "pcap_path": pcap,
        "protocol": protocol,
        "stream_index": args.stream_index,
        "mode": mode,
        "header": header_lines,
        "bytes": content.len(),
        "truncated": truncated,
        "content": content,
    }))
}

async fn handle_conversations(arguments: Value) -> Result<Value> {
    let args: TsharkConversationsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.conversations arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let pcap = validate_existing_file(&args.pcap_path, "pcap_path")?;
    let protocol = validate_choice(&args.protocol, ALLOWED_CONV_PROTOCOLS, "protocol")?;
    let kind = validate_choice(&args.kind, ALLOWED_CONV_KINDS, "kind")?;
    if args.limit == 0 || args.limit > MAX_PAGE_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "limit must be within 1..={MAX_PAGE_LIMIT}, got {}",
                args.limit
            ),
        });
    }
    let display_filter = match args.display_filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_no_ctrl(f, "display_filter")?),
        _ => None,
    };
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let stat_kind = if kind == "conversations" {
        "conv"
    } else {
        "endpoints"
    };
    let mut cli_args = vec![
        "-r".to_string(),
        pcap.to_string_lossy().into_owned(),
        "-q".to_string(),
    ];
    if let Some(ref f) = display_filter {
        cli_args.push("-Y".to_string());
        cli_args.push(f.clone());
    }
    cli_args.push("-z".to_string());
    cli_args.push(format!("{stat_kind},{protocol}"));
    let out = run_cli(&tshark, &cli_args, timeout, "tshark conversations").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark conversations failed ({:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let (header_lines, columns, rows) = parse_conversation_rows(&out.stdout);
    let total = rows.len();
    let start = args.offset.min(total);
    let end = start.saturating_add(args.limit).min(total);
    let slice = rows[start..end].to_vec();
    Ok(json!({
        "pcap_path": pcap,
        "protocol": protocol,
        "kind": kind,
        "display_filter": display_filter,
        "columns": columns,
        "header": header_lines,
        "offset": args.offset,
        "limit": args.limit,
        "returned": slice.len(),
        "total": total,
        "has_more": end < total,
        "entries": slice,
    }))
}

async fn handle_export_objects(arguments: Value) -> Result<Value> {
    let args: TsharkExportObjectsArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.export_objects arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    let pcap = validate_existing_file(&args.pcap_path, "pcap_path")?;
    let protocol = validate_choice(&args.protocol, ALLOWED_EXPORT_PROTOCOLS, "protocol")?;
    let display_filter = match args.display_filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_no_ctrl(f, "display_filter")?),
        _ => None,
    };
    let dir_str = validate_no_ctrl(&args.output_dir, "output_dir")?;
    if dir_str.contains(',') {
        return Err(DebugError::InvalidParameter {
            message: "output_dir cannot contain ',' for TShark --export-objects".to_string(),
        });
    }
    let output_dir = PathBuf::from(&dir_str);
    if output_dir.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("output_dir '{}' is an existing file", output_dir.display()),
        });
    }
    if output_dir.is_dir() && !args.overwrite {
        let mut existing = std::fs::read_dir(&output_dir).map_err(|e| DebugError::Com {
            message: format!(
                "failed to inspect output_dir '{}': {e}",
                output_dir.display()
            ),
        })?;
        if existing.next().is_some() {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "output_dir '{}' already exists and is non-empty (pass overwrite=true)",
                    output_dir.display()
                ),
            });
        }
    }
    std::fs::create_dir_all(&output_dir).map_err(|e| DebugError::Com {
        message: format!(
            "failed to create output_dir '{}': {e}",
            output_dir.display()
        ),
    })?;
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let mut cli_args = vec![
        "-r".to_string(),
        pcap.to_string_lossy().into_owned(),
        "-q".to_string(),
    ];
    if let Some(ref f) = display_filter {
        cli_args.push("-Y".to_string());
        cli_args.push(f.clone());
    }
    cli_args.push("--export-objects".to_string());
    cli_args.push(format!("{protocol},{}", output_dir.to_string_lossy()));
    let out = run_cli(&tshark, &cli_args, timeout, "tshark export-objects").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark export-objects failed ({:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&output_dir).map_err(|e| DebugError::Com {
        message: format!("failed to read output_dir '{}': {e}", output_dir.display()),
    })? {
        let entry = entry.map_err(|e| DebugError::Com {
            message: format!("error reading output_dir entry: {e}"),
        })?;
        let path = entry.path();
        if path.is_file() {
            let meta = entry.metadata().ok();
            files.push(json!({
                "name": entry.file_name().to_string_lossy(),
                "path": path,
                "size_bytes": meta.map(|m| m.len()).unwrap_or(0),
            }));
        }
    }
    files.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(json!({
        "pcap_path": pcap,
        "protocol": protocol,
        "output_dir": output_dir,
        "count": files.len(),
        "files": files,
    }))
}

async fn handle_capture(arguments: Value) -> Result<Value> {
    let args: TsharkCaptureArgs =
        serde_json::from_value(arguments).map_err(|e| DebugError::InvalidParameter {
            message: format!("invalid network.tshark.capture arguments: {e}"),
        })?;
    let timeout = validate_timeout_ms(args.timeout_ms)?;
    if args.duration_seconds == 0 || args.duration_seconds > MAX_CAPTURE_SECS {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "duration_seconds must be within 1..={MAX_CAPTURE_SECS}, got {}",
                args.duration_seconds
            ),
        });
    }
    if let Some(count) = args.packet_count {
        if count == 0 || count > MAX_CAPTURE_PACKETS {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "packet_count must be within 1..={MAX_CAPTURE_PACKETS}, got {count}"
                ),
            });
        }
    }
    if let Some(snaplen) = args.snaplen {
        if !(64..=262_144).contains(&snaplen) {
            return Err(DebugError::InvalidParameter {
                message: format!("snaplen must be within 64..=262144, got {snaplen}"),
            });
        }
    }
    let interface = validate_no_ctrl(&args.interface, "interface")?;
    let output_str = validate_no_ctrl(&args.output_path, "output_path")?;
    let output_path = PathBuf::from(&output_str);
    if output_path.exists() && !args.overwrite {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "output_path '{}' already exists (pass overwrite=true)",
                output_path.display()
            ),
        });
    }
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| DebugError::Com {
            message: format!(
                "failed to create output directory '{}': {e}",
                parent.display()
            ),
        })?;
    }
    let capture_filter = match args.capture_filter.as_deref() {
        Some(f) if !f.trim().is_empty() => Some(validate_no_ctrl(f, "capture_filter")?),
        _ => None,
    };
    let tshark = resolve_tshark(args.tshark_path.as_deref())?;
    let mut cli_args = vec![
        "-i".to_string(),
        interface.clone(),
        "-w".to_string(),
        output_path.to_string_lossy().into_owned(),
        "-a".to_string(),
        format!("duration:{}", args.duration_seconds),
    ];
    if let Some(count) = args.packet_count {
        cli_args.push("-c".to_string());
        cli_args.push(count.to_string());
    }
    if let Some(snaplen) = args.snaplen {
        cli_args.push("-s".to_string());
        cli_args.push(snaplen.to_string());
    }
    if let Some(ref filter) = capture_filter {
        cli_args.push("-f".to_string());
        cli_args.push(filter.clone());
    }
    let out = run_cli(&tshark, &cli_args, timeout, "tshark capture").await?;
    if out.exit_code != Some(0) {
        return Err(DebugError::Com {
            message: format!(
                "tshark capture failed ({:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    let file_size_bytes = std::fs::metadata(&output_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let stderr_tail = out
        .stderr
        .lines()
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    Ok(json!({
        "interface": interface,
        "output_path": output_path,
        "duration_seconds": args.duration_seconds,
        "packet_count": args.packet_count,
        "capture_filter": capture_filter,
        "file_size_bytes": file_size_bytes,
        "stderr_tail": stderr_tail,
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => handle_info(arguments).await,
        "summary" => handle_summary(arguments).await,
        "packets" => handle_packets(arguments).await,
        "follow_stream" => handle_follow_stream(arguments).await,
        "conversations" => handle_conversations(arguments).await,
        "export_objects" => handle_export_objects(arguments).await,
        "capture" => handle_capture(arguments).await,
        other => Err(DebugError::InvalidParameter {
            message: format!("unknown network.tshark operation '{other}'"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validates_missing_executable_and_bounds() {
        let missing = dispatch(
            "info",
            json!({
                "tshark_path": "Z:/does/not/exist/tshark.exe"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(missing, DebugError::NotSupported { .. }));

        let temp = std::env::temp_dir().join(format!(
            "umbra_tshark_overwrite_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp);
        let dummy_pcap = temp.join("dummy.pcap");
        let sentinel = temp.join("existing.bin");
        std::fs::write(&dummy_pcap, b"pcap").unwrap();
        std::fs::write(&sentinel, b"keep").unwrap();
        let pcap_str = dummy_pcap.to_string_lossy().into_owned();

        let bad_fields = dispatch(
            "packets",
            json!({
                "pcap_path": pcap_str,
                "fields": ["frame.number;rm -rf /"]
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_fields, DebugError::InvalidParameter { .. }));

        let bad_detail_limit = dispatch(
            "packets",
            json!({
                "pcap_path": pcap_str,
                "detail": true,
                "limit": 25
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            bad_detail_limit,
            DebugError::InvalidParameter { .. }
        ));

        let bad_proto = dispatch(
            "follow_stream",
            json!({
                "pcap_path": pcap_str,
                "protocol": "invalid_proto",
                "stream_index": 0
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_proto, DebugError::InvalidParameter { .. }));

        let bad_mode = dispatch(
            "follow_stream",
            json!({
                "pcap_path": pcap_str,
                "protocol": "tcp",
                "stream_index": 0,
                "mode": "binary_bogus"
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_mode, DebugError::InvalidParameter { .. }));

        let bad_capture = dispatch(
            "capture",
            json!({
                "output_path": "out.pcapng",
                "interface": "eth0",
                "duration_seconds": 300
            }),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_capture, DebugError::InvalidParameter { .. }));

        let overwrite_guard = dispatch(
            "export_objects",
            json!({
                "pcap_path": pcap_str,
                "protocol": "http",
                "output_dir": temp.to_string_lossy(),
                "overwrite": false
            }),
        )
        .await
        .unwrap_err();
        let _ = std::fs::remove_dir_all(&temp);
        assert!(matches!(
            overwrite_guard,
            DebugError::InvalidParameter { .. }
        ));
    }
}
