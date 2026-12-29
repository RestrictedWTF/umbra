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
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapaFormat {
    Auto,
    Pe,
    Dotnet,
    Elf,
    Sc32,
    Sc64,
}

impl CapaFormat {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Pe => "pe",
            Self::Dotnet => "dotnet",
            Self::Elf => "elf",
            Self::Sc32 => "sc32",
            Self::Sc64 => "sc64",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapaBackend {
    Auto,
    Vivisect,
    Pefile,
    Dotnet,
}

impl CapaBackend {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Vivisect => "vivisect",
            Self::Pefile => "pefile",
            Self::Dotnet => "dotnet",
        }
    }
}

fn default_format() -> CapaFormat {
    CapaFormat::Auto
}

fn default_backend() -> CapaBackend {
    CapaBackend::Auto
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapaAnalyzeArgs {
    pub path: String,
    #[serde(default = "default_format")]
    pub format: CapaFormat,
    #[serde(default = "default_backend")]
    pub backend: CapaBackend,
    #[serde(default)]
    pub rules_path: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub include_lib_rules: bool,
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

fn resolve_capa_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let exe_names: &[&str] = if cfg!(windows) {
        &["capa.exe"]
    } else {
        &["capa"]
    };
    let extras: &[&str] = if cfg!(windows) {
        &[r"C:\Dev\capa\capa.exe", r"C:\Tools\capa\capa.exe"]
    } else {
        &[]
    };
    resolve_tool_executable(
        explicit,
        "UMBRA_CAPA",
        exe_names,
        extras,
        "FLARE capa",
        "FLARE capa not found. Set UMBRA_CAPA, add capa to PATH, or install to C:\\Dev\\capa\\capa.exe.",
    )
}

fn format_capa_location(loc: &Value) -> Option<String> {
    let kind = loc.get("type").and_then(Value::as_str).unwrap_or("");
    let val = &loc["value"];
    match (kind, val.as_u64(), val.as_str()) {
        ("absolute" | "rva" | "file", Some(addr), _) => Some(format!("0x{addr:x}")),
        (_, Some(addr), _) => Some(format!("0x{addr:x}")),
        (_, _, Some(s)) if !s.is_empty() => Some(s.to_string()),
        _ => None,
    }
}

fn summarize_capa_meta(parsed: &Value) -> Value {
    let Some(meta) = parsed.get("meta").and_then(Value::as_object) else {
        return Value::Null;
    };
    let mut out = serde_json::Map::new();
    for key in ["version", "timestamp", "flavor", "sample"] {
        if let Some(val) = meta.get(key) {
            out.insert(key.to_string(), val.clone());
        }
    }
    if let Some(analysis) = meta.get("analysis").and_then(Value::as_object) {
        let mut summary = serde_json::Map::new();
        for key in ["format", "arch", "os", "extractor", "rules", "base_address"] {
            if let Some(val) = analysis.get(key) {
                summary.insert(key.to_string(), val.clone());
            }
        }
        if let Some(file_count) = analysis
            .get("feature_counts")
            .and_then(|fc| fc.get("file"))
            .and_then(Value::as_u64)
        {
            summary.insert("file_feature_count".to_string(), json!(file_count));
        }
        if let Some(fn_count) = analysis
            .get("feature_counts")
            .and_then(|fc| fc.get("functions"))
            .and_then(Value::as_array)
            .map(Vec::len)
        {
            summary.insert("function_count".to_string(), json!(fn_count));
        }
        if let Some(lib_count) = analysis
            .get("library_functions")
            .and_then(Value::as_array)
            .map(Vec::len)
        {
            summary.insert("library_function_count".to_string(), json!(lib_count));
        }
        if let Some(layout_count) = analysis
            .get("layout")
            .and_then(|l| l.get("functions"))
            .and_then(Value::as_array)
            .map(Vec::len)
        {
            summary.insert("layout_function_count".to_string(), json!(layout_count));
        }
        out.insert("analysis".to_string(), Value::Object(summary));
    }
    Value::Object(out)
}

fn summarize_capa_json(
    parsed: &Value,
    include_lib_rules: bool,
    filter: Option<&str>,
) -> (Vec<Value>, Vec<String>, Vec<String>) {
    let mut capabilities = Vec::new();
    let mut attack_ids = BTreeSet::new();
    let mut mbc_ids = BTreeSet::new();

    if let Some(rules) = parsed.get("rules").and_then(Value::as_object) {
        for (rule_key, rule_val) in rules {
            let meta = &rule_val["meta"];
            let is_lib = meta.get("lib").and_then(Value::as_bool).unwrap_or(false);
            if is_lib && !include_lib_rules {
                continue;
            }
            let name = meta
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(rule_key.as_str());
            let namespace = meta.get("namespace").and_then(Value::as_str).unwrap_or("");
            if let Some(f) = filter {
                if !name.to_ascii_lowercase().contains(f)
                    && !namespace.to_ascii_lowercase().contains(f)
                {
                    continue;
                }
            }

            let attacks: Vec<Value> = meta
                .get("attack")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|a| {
                            if let Some(id) = a.get("id").and_then(Value::as_str) {
                                if !id.is_empty() {
                                    attack_ids.insert(id.to_string());
                                }
                            }
                            json!({
                                "id": a.get("id").cloned().unwrap_or(Value::Null),
                                "tactic": a.get("tactic").cloned().unwrap_or(Value::Null),
                                "technique": a.get("technique").cloned().unwrap_or(Value::Null),
                                "subtechnique": a.get("subtechnique").cloned().unwrap_or(Value::Null),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mbcs: Vec<Value> = meta
                .get("mbc")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|m| {
                            if let Some(id) = m.get("id").and_then(Value::as_str) {
                                if !id.is_empty() {
                                    mbc_ids.insert(id.to_string());
                                }
                            }
                            json!({
                                "id": m.get("id").cloned().unwrap_or(Value::Null),
                                "objective": m.get("objective").cloned().unwrap_or(Value::Null),
                                "behavior": m.get("behavior").cloned().unwrap_or(Value::Null),
                                "method": m.get("method").cloned().unwrap_or(Value::Null),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let matches_arr = rule_val.get("matches").and_then(Value::as_array);
            let match_count = matches_arr.map(|m| m.len()).unwrap_or(0);
            let mut sample_locations = Vec::new();
            if let Some(arr) = matches_arr {
                for pair in arr.iter().take(8) {
                    if let Some(loc_val) = pair.as_array().and_then(|items| items.first()) {
                        if let Some(formatted) = format_capa_location(loc_val) {
                            sample_locations.push(formatted);
                        }
                    }
                }
            }

            capabilities.push(json!({
                "name": name,
                "namespace": namespace,
                "lib": is_lib,
                "description": meta.get("description").cloned().unwrap_or(Value::Null),
                "scopes": meta.get("scopes").cloned().unwrap_or(Value::Null),
                "attack": attacks,
                "mbc": mbcs,
                "match_count": match_count,
                "sample_locations": sample_locations,
            }));
        }
    }

    (
        capabilities,
        attack_ids.into_iter().collect(),
        mbc_ids.into_iter().collect(),
    )
}

async fn op_analyze(args: CapaAnalyzeArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let target = validate_existing_file(&args.path, "path")?;
    let capa = resolve_capa_executable(args.executable)?;

    let mut cli_args = vec![
        "-j".to_string(),
        "-q".to_string(),
        "--color".to_string(),
        "never".to_string(),
        "-f".to_string(),
        args.format.as_flag().to_string(),
        "-b".to_string(),
        args.backend.as_flag().to_string(),
    ];
    if let Some(ref rules) = args.rules_path {
        let trimmed = rules.trim();
        if trimmed.is_empty() || rules.contains('\0') || !Path::new(rules).exists() {
            return Err(DebugError::InvalidParameter {
                message: format!("rules_path not found: {rules}"),
            });
        }
        cli_args.push("-r".to_string());
        cli_args.push(rules.clone());
    }
    if let Some(ref tag) = args.tag {
        let trimmed = tag.trim();
        if trimmed.is_empty() || tag.len() > 128 || tag.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "tag must contain 1 to 128 non-NUL bytes".into(),
            });
        }
        cli_args.push("-t".to_string());
        cli_args.push(trimmed.to_string());
    }
    cli_args.push(target.to_string_lossy().into_owned());

    let parsed = run_cli_json(&capa, &cli_args, timeout_ms, "FLARE capa", &[0]).await?;
    let (all_caps, attack_ids, mbc_ids) =
        summarize_capa_json(&parsed, args.include_lib_rules, filter.as_deref());
    let (capabilities, total, truncated) = paginate(all_caps, args.offset, limit);

    Ok(json!({
        "path": target.to_string_lossy(),
        "capa_path": capa.to_string_lossy(),
        "meta": summarize_capa_meta(&parsed),
        "attack_ids": attack_ids,
        "mbc_ids": mbc_ids,
        "capabilities": capabilities,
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
            message: format!("Unknown static.capa operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![OperationEntry {
        operation: "analyze",
        description: "Identify malware/binary capabilities, MITRE ATT&CK techniques, and MBC behaviors using Mandiant FLARE capa.",
        session_required: false,
        mutates_state: false,
        dispatcher: Dispatcher::Read,
        effects: "Runs headless capa JSON capability analysis without modifying the target binary.",
        prerequisites: "FLARE capa binary via UMBRA_CAPA, PATH, or C:\\Dev\\capa\\capa.exe.",
        limitations: Some("Paginated (default limit 100, max 500); sample_locations capped at 8 per rule and analysis meta compacted to summary counts."),
        schema: schemars::schema_for!(CapaAnalyzeArgs).to_value(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_and_filters_capa_json_payload() {
        let sample = json!({
            "meta": {
                "version": "10.0.0",
                "analysis": {
                    "arch": "amd64",
                    "feature_counts": {"file": 312, "functions": [{"address": 1}, {"address": 2}]},
                    "library_functions": [{"address": 3}],
                    "layout": {"functions": [{"address": 1, "matched_basic_blocks": []}]}
                }
            },
            "rules": {
                "lib rule": {
                    "meta": {"name": "helper", "namespace": "lib", "lib": true, "attack": [], "mbc": []},
                    "matches": []
                },
                "create mutex": {
                    "meta": {
                        "name": "create or open mutex on Windows",
                        "namespace": "host-interaction/mutex",
                        "lib": false,
                        "attack": [{"id": "T1106", "tactic": "Execution", "technique": "Native API", "subtechnique": ""}],
                        "mbc": [{"id": "C0042", "objective": "Process", "behavior": "Create Mutex", "method": ""}]
                    },
                    "matches": [[{"type": "absolute", "value": 4096}, {}]]
                }
            }
        });
        let meta = summarize_capa_meta(&sample);
        assert_eq!(meta["version"], "10.0.0");
        assert_eq!(meta["analysis"]["arch"], "amd64");
        assert_eq!(meta["analysis"]["file_feature_count"], 312);
        assert_eq!(meta["analysis"]["function_count"], 2);
        assert_eq!(meta["analysis"]["library_function_count"], 1);
        assert_eq!(meta["analysis"]["layout_function_count"], 1);
        assert!(meta["analysis"].get("layout").is_none());
        assert!(meta["analysis"].get("feature_counts").is_none());
        assert!(meta["analysis"].get("library_functions").is_none());
        let (caps, atk, mbc) = summarize_capa_json(&sample, false, None);
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0]["sample_locations"][0], "0x1000");
        assert_eq!(atk, vec!["T1106"]);
        assert_eq!(mbc, vec!["C0042"]);
    }

    #[test]
    fn rejects_missing_explicit_executable() {
        assert!(resolve_capa_executable(Some(PathBuf::from("Z:\\missing\\capa.exe"))).is_err());
    }
}
