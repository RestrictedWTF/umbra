use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, paginate, resolve_tool_executable, run_cli_json,
    validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_RULE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct YaraScanArgs {
    pub path: String,
    #[serde(default)]
    pub rules_path: Option<String>,
    #[serde(default)]
    pub rule_text: Option<String>,
    #[serde(default)]
    pub fast_scan: bool,
    #[serde(default)]
    pub ignore_invalid_rules: bool,
    #[serde(default)]
    pub print_strings: bool,
    #[serde(default)]
    pub max_matches_per_pattern: Option<u32>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

struct TempRuleFile {
    path: PathBuf,
}

impl TempRuleFile {
    fn create(rule_text: &str) -> Result<Self> {
        let trimmed = rule_text.trim();
        if trimmed.is_empty() || rule_text.len() > 262_144 || rule_text.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "rule_text must contain 1 to 262144 non-NUL bytes".into(),
            });
        }
        let seq = TEMP_RULE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "umbra-yara-{}-{}-{}.yar",
            std::process::id(),
            seq,
            nonce
        ));
        std::fs::write(&path, rule_text.as_bytes()).map_err(|e| DebugError::Target {
            message: format!("Failed to stage temporary YARA rule file: {e}"),
        })?;
        Ok(Self { path })
    }
}

impl Drop for TempRuleFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn resolve_yara_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let exe_names: &[&str] = if cfg!(windows) {
        &["yr.exe", "yara-x.exe"]
    } else {
        &["yr", "yara-x"]
    };
    resolve_tool_executable(
        explicit,
        "UMBRA_YARA",
        exe_names,
        &[],
        "YARA-X (yr)",
        "YARA-X (yr) not found. Set UMBRA_YARA, add yr to PATH, or pass executable.",
    )
}

async fn op_scan(args: YaraScanArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    let target = validate_existing_file(&args.path, "path")?;
    if args.rules_path.is_some() == args.rule_text.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "Provide exactly one of rules_path or rule_text".into(),
        });
    }
    if args.max_matches_per_pattern == Some(0) {
        return Err(DebugError::InvalidParameter {
            message: "max_matches_per_pattern must be positive".into(),
        });
    }

    let temp_rule;
    let rules_arg = if let Some(ref raw_path) = args.rules_path {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() || raw_path.len() > 32_768 || raw_path.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "rules_path must contain 1 to 32768 non-NUL bytes".into(),
            });
        }
        let p = Path::new(raw_path);
        if !p.exists() {
            return Err(DebugError::InvalidParameter {
                message: format!("rules_path not found: {raw_path}"),
            });
        }
        raw_path.clone()
    } else {
        temp_rule = Some(TempRuleFile::create(
            args.rule_text.as_deref().unwrap_or(""),
        )?);
        temp_rule
            .as_ref()
            .expect("staged rule")
            .path
            .to_string_lossy()
            .into_owned()
    };

    let yr = resolve_yara_executable(args.executable)?;
    let mut cli_args = vec![
        "scan".to_string(),
        "--output-format".to_string(),
        "json".to_string(),
        "--print-meta".to_string(),
        "--print-tags".to_string(),
        "--print-namespace".to_string(),
        "--disable-warnings".to_string(),
    ];
    if args.print_strings {
        cli_args.push("--print-strings".to_string());
    }
    if args.fast_scan {
        cli_args.push("--fast-scan".to_string());
    }
    if args.ignore_invalid_rules {
        cli_args.push("--ignore-invalid-rules".to_string());
    }
    if let Some(max_matches) = args.max_matches_per_pattern {
        cli_args.push("--max-matches-per-pattern".to_string());
        cli_args.push(max_matches.to_string());
    }
    cli_args.push(rules_arg);
    cli_args.push(target.to_string_lossy().into_owned());

    let parsed = run_cli_json(&yr, &cli_args, timeout_ms, "YARA-X (yr)", &[0, 1]).await?;
    let all_matches = parsed
        .get("matches")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (matches, total, truncated) = paginate(all_matches, args.offset, limit);

    Ok(json!({
        "path": target.to_string_lossy(),
        "yara_path": yr.to_string_lossy(),
        "version": parsed.get("version").cloned().unwrap_or(Value::Null),
        "matches": matches,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "scan" => op_scan(serde_json::from_value(arguments)?).await,
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.yara operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![OperationEntry {
        operation: "scan",
        description: "Scan a file against YARA-X rules (from a rule file/directory or inline rule_text) and return paginated matches.",
        session_required: false,
        mutates_state: false,
        dispatcher: Dispatcher::Read,
        effects: "Runs headless YARA-X (yr) JSON scan without modifying the target file.",
        prerequisites: "YARA-X CLI (yr) via UMBRA_YARA, PATH, or WinGet Links.",
        limitations: Some("Paginated (default limit 100, max 500). Provide either rules_path or rule_text."),
        schema: schemars::schema_for!(YaraScanArgs).to_value(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_executable_and_rule_exclusivity() {
        assert!(resolve_yara_executable(Some(PathBuf::from("Z:\\missing\\yr.exe"))).is_err());
        assert!(TempRuleFile::create("").is_err());
        assert!(TempRuleFile::create("rule\0bad {}").is_err());
    }
}
