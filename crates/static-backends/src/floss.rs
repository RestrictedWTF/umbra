use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_triage_timeout_ms, normalize_filter, paginate,
    resolve_tool_executable, run_cli_json, validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlossStringKind {
    Static,
    Stack,
    Tight,
    Decoded,
}

impl FlossStringKind {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Stack => "stack",
            Self::Tight => "tight",
            Self::Decoded => "decoded",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlossCategoryFilter {
    All,
    Static,
    Stack,
    Tight,
    Decoded,
    Language,
}

fn default_min_length() -> usize {
    4
}

fn default_category_filter() -> FlossCategoryFilter {
    FlossCategoryFilter::All
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlossAnalyzeArgs {
    pub path: String,
    #[serde(default = "default_min_length")]
    pub min_length: usize,
    #[serde(default)]
    pub only: Option<Vec<FlossStringKind>>,
    #[serde(default = "default_category_filter")]
    pub category: FlossCategoryFilter,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_triage_timeout_ms")]
    pub timeout_ms: u32,
}

fn resolve_floss_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let exe_names: &[&str] = if cfg!(windows) {
        &["floss.exe"]
    } else {
        &["floss"]
    };
    resolve_tool_executable(
        explicit,
        "UMBRA_FLOSS",
        exe_names,
        &[],
        "FLARE FLOSS",
        "FLARE FLOSS not found. Set UMBRA_FLOSS, add floss to PATH, or install via WinGet.",
    )
}

fn collect_floss_bucket(
    out: &mut Vec<Value>,
    bucket: Option<&Vec<Value>>,
    category: &str,
    filter: Option<&str>,
) {
    let Some(items) = bucket else {
        return;
    };
    for item in items {
        let text = item.get("string").and_then(Value::as_str).unwrap_or("");
        if let Some(f) = filter {
            if !text.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        let mut entry = json!({
            "category": category,
            "string": text,
            "encoding": item.get("encoding").cloned().unwrap_or(Value::Null),
            "offset": item.get("offset").cloned().unwrap_or(Value::Null),
        });
        if let Some(func) = item.get("function") {
            entry["function"] = func.clone();
        }
        if let Some(addr) = item.get("address") {
            entry["address"] = addr.clone();
        }
        out.push(entry);
    }
}

fn flatten_floss_strings(
    parsed: &Value,
    category: FlossCategoryFilter,
    filter: Option<&str>,
) -> (Value, Vec<Value>) {
    let strings_obj = &parsed["strings"];
    let static_arr = strings_obj.get("static_strings").and_then(Value::as_array);
    let stack_arr = strings_obj.get("stack_strings").and_then(Value::as_array);
    let tight_arr = strings_obj.get("tight_strings").and_then(Value::as_array);
    let decoded_arr = strings_obj.get("decoded_strings").and_then(Value::as_array);
    let lang_arr = strings_obj
        .get("language_strings")
        .and_then(Value::as_array);

    let counts = json!({
        "static_strings": static_arr.map(|a| a.len()).unwrap_or(0),
        "stack_strings": stack_arr.map(|a| a.len()).unwrap_or(0),
        "tight_strings": tight_arr.map(|a| a.len()).unwrap_or(0),
        "decoded_strings": decoded_arr.map(|a| a.len()).unwrap_or(0),
        "language_strings": lang_arr.map(|a| a.len()).unwrap_or(0),
        "language_strings_missed": strings_obj.get("language_strings_missed").cloned().unwrap_or(json!(0)),
    });

    let mut rows = Vec::new();
    match category {
        FlossCategoryFilter::All => {
            collect_floss_bucket(&mut rows, decoded_arr, "decoded", filter);
            collect_floss_bucket(&mut rows, stack_arr, "stack", filter);
            collect_floss_bucket(&mut rows, tight_arr, "tight", filter);
            collect_floss_bucket(&mut rows, lang_arr, "language", filter);
            collect_floss_bucket(&mut rows, static_arr, "static", filter);
        }
        FlossCategoryFilter::Decoded => {
            collect_floss_bucket(&mut rows, decoded_arr, "decoded", filter);
        }
        FlossCategoryFilter::Stack => {
            collect_floss_bucket(&mut rows, stack_arr, "stack", filter);
        }
        FlossCategoryFilter::Tight => {
            collect_floss_bucket(&mut rows, tight_arr, "tight", filter);
        }
        FlossCategoryFilter::Language => {
            collect_floss_bucket(&mut rows, lang_arr, "language", filter);
        }
        FlossCategoryFilter::Static => {
            collect_floss_bucket(&mut rows, static_arr, "static", filter);
        }
    }
    (counts, rows)
}

async fn op_analyze(args: FlossAnalyzeArgs) -> Result<Value> {
    if args.min_length < 2 || args.min_length > 256 {
        return Err(DebugError::InvalidParameter {
            message: "min_length must be between 2 and 256".into(),
        });
    }
    let limit = validate_limit(args.limit)?;
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let target = validate_existing_file(&args.path, "path")?;
    let floss = resolve_floss_executable(args.executable)?;

    let mut cli_args = vec![
        "-j".to_string(),
        "-q".to_string(),
        "--color".to_string(),
        "never".to_string(),
        "-n".to_string(),
        args.min_length.to_string(),
    ];
    if let Some(ref only) = args.only {
        if only.is_empty() {
            return Err(DebugError::InvalidParameter {
                message: "only must not be empty when specified".into(),
            });
        }
        cli_args.push("--only".to_string());
        for kind in only {
            cli_args.push(kind.as_flag().to_string());
        }
    }
    cli_args.push("--".to_string());
    cli_args.push(target.to_string_lossy().into_owned());

    let parsed = run_cli_json(&floss, &cli_args, timeout_ms, "FLARE FLOSS", &[0]).await?;
    let (counts, rows) = flatten_floss_strings(&parsed, args.category, filter.as_deref());
    let (strings, total, truncated) = paginate(rows, args.offset, limit);

    Ok(json!({
        "path": target.to_string_lossy(),
        "floss_path": floss.to_string_lossy(),
        "metadata": parsed.get("metadata").cloned().unwrap_or(Value::Null),
        "analysis": parsed.get("analysis").cloned().unwrap_or(Value::Null),
        "counts": counts,
        "strings": strings,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "analyze" => op_analyze(serde_json::from_value(arguments)?).await,
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.floss operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![OperationEntry {
        operation: "analyze",
        description: "Extract static, stack, tight, decoded, and language strings (including obfuscated/deobfuscated strings) via Mandiant FLARE FLOSS.",
        session_required: false,
        mutates_state: false,
        dispatcher: Dispatcher::Read,
        effects: "Runs headless FLOSS JSON extraction without modifying the target binary.",
        prerequisites: "FLARE FLOSS binary via UMBRA_FLOSS, PATH, or WinGet Links.",
        limitations: Some("Paginated (default limit 100, max 500). Pass only=['stack','tight','decoded'] to skip static strings."),
        schema: schemars::schema_for!(FlossAnalyzeArgs).to_value(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattens_and_filters_floss_strings() {
        let sample = json!({
            "strings": {
                "static_strings": [{"string": "plain", "encoding": "ASCII", "offset": 1}],
                "stack_strings": [{"string": "secret_stack", "encoding": "ASCII", "offset": 2}],
                "tight_strings": [],
                "decoded_strings": [{"string": "decrypted_url", "encoding": "UTF-8", "offset": 3}],
                "language_strings": [],
                "language_strings_missed": 0
            }
        });
        let (counts, all_rows) = flatten_floss_strings(&sample, FlossCategoryFilter::All, None);
        assert_eq!(counts["stack_strings"], 1);
        assert_eq!(all_rows.len(), 3);
        assert_eq!(all_rows[0]["category"], "decoded");
        let (_, filtered) = flatten_floss_strings(&sample, FlossCategoryFilter::All, Some("stack"));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["string"], "secret_stack");
    }

    #[test]
    fn rejects_missing_explicit_executable() {
        assert!(resolve_floss_executable(Some(PathBuf::from("Z:\\missing\\floss.exe"))).is_err());
    }
}
