use crate::catalogue::{Dispatcher, OperationEntry};
use crate::cli::{
    default_page_limit, default_timeout_ms, normalize_filter, paginate, resolve_tool_executable,
    run_cli_json, run_cli_text, validate_limit, validate_timeout,
};
use crate::validate_existing_file;
use common::{DebugError, Result};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const DEFAULT_DECOMPILE_LINES: usize = 200;
const MAX_DECOMPILE_LINES: usize = 2_000;
const DEFAULT_ILSPY_TIMEOUT_MS: u32 = 60_000;

fn default_ilspy_timeout_ms() -> u32 {
    DEFAULT_ILSPY_TIMEOUT_MS
}

fn default_decompile_lines() -> usize {
    DEFAULT_DECOMPILE_LINES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MetadataTable {
    Assembly,
    AssemblyRef,
    Module,
    ModuleRef,
    TypeDef,
    TypeRef,
    MethodDef,
    Field,
    Param,
    MemberRef,
    CustomAttribute,
    ManifestResource,
}

impl MetadataTable {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Assembly => "Assembly",
            Self::AssemblyRef => "AssemblyRef",
            Self::Module => "Module",
            Self::ModuleRef => "ModuleRef",
            Self::TypeDef => "TypeDef",
            Self::TypeRef => "TypeRef",
            Self::MethodDef => "MethodDef",
            Self::Field => "Field",
            Self::Param => "Param",
            Self::MemberRef => "MemberRef",
            Self::CustomAttribute => "CustomAttribute",
            Self::ManifestResource => "ManifestResource",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CSharpVersion {
    Latest,
    Preview,
    CSharp13,
    CSharp12,
    CSharp11,
    CSharp10,
}

impl CSharpVersion {
    fn as_flag(self) -> &'static str {
        match self {
            Self::Latest => "Latest",
            Self::Preview => "Preview",
            Self::CSharp13 => "CSharp13_0",
            Self::CSharp12 => "CSharp12_0",
            Self::CSharp11 => "CSharp11_0",
            Self::CSharp10 => "CSharp10_0",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IlspyTypesArgs {
    pub path: String,
    #[serde(default)]
    pub include_compiler_generated: bool,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IlspyMetadataArgs {
    pub path: String,
    pub table: MetadataTable,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IlspyDecompileArgs {
    pub path: String,
    #[serde(default)]
    pub type_name: Option<String>,
    #[serde(default)]
    pub member: Option<String>,
    #[serde(default)]
    pub il_code: bool,
    #[serde(default)]
    pub il_sequence_points: bool,
    #[serde(default)]
    pub language_version: Option<CSharpVersion>,
    #[serde(default)]
    pub line_offset: usize,
    #[serde(default = "default_decompile_lines")]
    pub max_lines: usize,
    #[serde(default)]
    pub executable: Option<PathBuf>,
    #[serde(default = "default_ilspy_timeout_ms")]
    pub timeout_ms: u32,
}

fn find_store_binary(dir: &Path, target_name: &str, depth: usize, found: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            if p.file_name().and_then(|s| s.to_str()) == Some(target_name) {
                found.push(p);
            }
        } else if p.is_dir() {
            find_store_binary(&p, target_name, depth - 1, found);
        }
    }
}

fn resolve_ilspy_executable(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let exe_name = if cfg!(windows) {
        "ilspycmd.exe"
    } else {
        "ilspycmd"
    };
    if let Ok(path) = resolve_tool_executable(
        explicit.clone(),
        "UMBRA_ILSPY",
        &[exe_name],
        &[],
        "ILSpy CLI (ilspycmd)",
        "ILSpy CLI (ilspycmd) not found.",
    ) {
        return Ok(path);
    }
    if explicit.is_some() || std::env::var_os("UMBRA_ILSPY").is_some() {
        return resolve_tool_executable(
            explicit,
            "UMBRA_ILSPY",
            &[exe_name],
            &[],
            "ILSpy CLI (ilspycmd)",
            "ILSpy CLI (ilspycmd) not found.",
        );
    }
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Some(home) = std::env::var_os(home_var) {
        let tools_dir = PathBuf::from(home).join(".dotnet").join("tools");
        let direct = tools_dir.join(exe_name);
        if direct.is_file() {
            return Ok(direct);
        }
        let store_dir = tools_dir.join(".store").join("ilspycmd");
        let mut found = Vec::new();
        find_store_binary(&store_dir, exe_name, 7, &mut found);
        found.sort();
        if let Some(latest) = found.pop() {
            return Ok(latest);
        }
    }
    Err(DebugError::NotSupported {
        message: "ILSpy CLI (ilspycmd) not found. Set UMBRA_ILSPY, install via 'dotnet tool install -g ilspycmd', or pass executable.".into(),
    })
}

fn validate_optional_selector(raw: Option<&str>, label: &str) -> Result<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > 1024 || value.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must contain 1 to 1024 non-NUL bytes"),
        });
    }
    Ok(Some(trimmed.to_string()))
}

fn build_nested_parent_map(nested_parsed: Option<&Value>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(rows) = nested_parsed
        .and_then(|v| v.get("rows"))
        .and_then(Value::as_array)
    else {
        return map;
    };
    for row in rows {
        let Some(nested) = row.get("NestedClass").and_then(Value::as_str) else {
            continue;
        };
        let Some(enclosing) = row.get("EnclosingClass").and_then(Value::as_str) else {
            continue;
        };
        if !nested.is_empty() && !enclosing.is_empty() {
            map.insert(nested.to_string(), enclosing.to_string());
        }
    }
    map
}

fn build_typedef_lookup(rows: &[Value]) -> HashMap<String, (String, String)> {
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let Some(token) = row.get("Token").and_then(Value::as_str) else {
            continue;
        };
        let name = row.get("Name").and_then(Value::as_str).unwrap_or("");
        let ns = row.get("Namespace").and_then(Value::as_str).unwrap_or("");
        if !token.is_empty() && !name.is_empty() {
            map.insert(token.to_string(), (ns.to_string(), name.to_string()));
        }
    }
    map
}

fn resolve_typedef_full_name(
    token: &str,
    name: &str,
    ns: &str,
    typedefs: &HashMap<String, (String, String)>,
    enclosing: &HashMap<String, String>,
) -> String {
    if name.is_empty() {
        return String::new();
    }
    if token.is_empty() || !enclosing.contains_key(token) {
        return if ns.is_empty() {
            name.to_string()
        } else {
            format!("{ns}.{name}")
        };
    }
    let mut chain: Vec<(String, String)> = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = token;
    for _ in 0..64 {
        if !visited.insert(cur.to_string()) {
            break;
        }
        if let Some((cur_ns, cur_name)) = typedefs.get(cur) {
            chain.push((cur_ns.clone(), cur_name.clone()));
        } else if cur == token {
            chain.push((ns.to_string(), name.to_string()));
        } else {
            break;
        }
        let Some(parent) = enclosing.get(cur) else {
            break;
        };
        cur = parent.as_str();
    }
    if chain.is_empty() {
        return name.to_string();
    }
    chain.reverse();
    let outer_ns = chain[0].0.as_str();
    let joined = chain
        .iter()
        .map(|(_, item_name)| item_name.as_str())
        .collect::<Vec<_>>()
        .join("+");
    if outer_ns.is_empty() {
        joined
    } else {
        format!("{outer_ns}.{joined}")
    }
}

fn filter_table_rows(
    parsed: &Value,
    filter: Option<&str>,
    skip_module: bool,
    add_full_name: bool,
    nested_parsed: Option<&Value>,
) -> (usize, Vec<Value>) {
    let raw_rows = parsed
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let total_table_rows = parsed
        .get("rowCount")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(raw_rows.len());
    let typedefs = if add_full_name {
        build_typedef_lookup(&raw_rows)
    } else {
        HashMap::new()
    };
    let enclosing = if add_full_name {
        build_nested_parent_map(nested_parsed)
    } else {
        HashMap::new()
    };

    let mut out = Vec::new();
    for mut row in raw_rows {
        let name = row.get("Name").and_then(Value::as_str).unwrap_or("");
        if skip_module && (name == "<Module>" || name.starts_with("<>")) {
            continue;
        }
        let ns = row.get("Namespace").and_then(Value::as_str).unwrap_or("");
        let token = row.get("Token").and_then(Value::as_str).unwrap_or("");
        if add_full_name && !name.is_empty() {
            let full = resolve_typedef_full_name(token, name, ns, &typedefs, &enclosing);
            if let Value::Object(ref mut map) = row {
                map.insert("FullName".into(), json!(full));
            }
        }
        if let Some(f) = filter {
            let text_match = if let Some(obj) = row.as_object() {
                obj.values()
                    .filter_map(Value::as_str)
                    .any(|s| s.to_ascii_lowercase().contains(f))
            } else {
                false
            };
            if !text_match {
                continue;
            }
        }
        out.push(row);
    }
    (total_table_rows, out)
}

async fn op_types(args: IlspyTypesArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let target = validate_existing_file(&args.path, "path")?;
    let ilspy = resolve_ilspy_executable(args.executable)?;
    let target_str = target.to_string_lossy().into_owned();

    let typedef_args = vec![
        "--disable-updatecheck".to_string(),
        "--dump-table".to_string(),
        "TypeDef".to_string(),
        "--json".to_string(),
        target_str.clone(),
    ];
    let nested_args = vec![
        "--disable-updatecheck".to_string(),
        "--dump-table".to_string(),
        "NestedClass".to_string(),
        "--json".to_string(),
        target_str,
    ];
    let (parsed, nested_parsed) = tokio::try_join!(
        run_cli_json(
            &ilspy,
            &typedef_args,
            timeout_ms,
            "ILSpy CLI (ilspycmd)",
            &[0]
        ),
        run_cli_json(
            &ilspy,
            &nested_args,
            timeout_ms,
            "ILSpy CLI (ilspycmd)",
            &[0]
        ),
    )?;
    let (row_count, filtered) = filter_table_rows(
        &parsed,
        filter.as_deref(),
        !args.include_compiler_generated,
        true,
        Some(&nested_parsed),
    );
    let (types, total, truncated) = paginate(filtered, args.offset, limit);

    Ok(json!({
        "path": target.to_string_lossy(),
        "ilspy_path": ilspy.to_string_lossy(),
        "raw_type_count": row_count,
        "types": types,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

async fn op_metadata(args: IlspyMetadataArgs) -> Result<Value> {
    let limit = validate_limit(args.limit)?;
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    let filter = normalize_filter(args.filter.as_deref())?;
    let target = validate_existing_file(&args.path, "path")?;
    let ilspy = resolve_ilspy_executable(args.executable)?;

    let table_name = args.table.as_flag();
    let cli_args = vec![
        "--disable-updatecheck".to_string(),
        "--dump-table".to_string(),
        table_name.to_string(),
        "--json".to_string(),
        target.to_string_lossy().into_owned(),
    ];
    let parsed = run_cli_json(&ilspy, &cli_args, timeout_ms, "ILSpy CLI (ilspycmd)", &[0]).await?;
    let (row_count, filtered) = filter_table_rows(&parsed, filter.as_deref(), false, false, None);
    let (rows, total, truncated) = paginate(filtered, args.offset, limit);

    Ok(json!({
        "path": target.to_string_lossy(),
        "ilspy_path": ilspy.to_string_lossy(),
        "table": table_name,
        "raw_row_count": row_count,
        "rows": rows,
        "offset": args.offset,
        "limit": limit,
        "total": total,
        "truncated": truncated
    }))
}

async fn op_decompile(args: IlspyDecompileArgs) -> Result<Value> {
    if args.max_lines == 0 || args.max_lines > MAX_DECOMPILE_LINES {
        return Err(DebugError::InvalidParameter {
            message: format!("max_lines must be between 1 and {MAX_DECOMPILE_LINES}"),
        });
    }
    let timeout_ms = validate_timeout(args.timeout_ms)?;
    if args.type_name.is_some() && args.member.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "Provide at most one of type_name or member".into(),
        });
    }
    let type_name = validate_optional_selector(args.type_name.as_deref(), "type_name")?;
    let member = validate_optional_selector(args.member.as_deref(), "member")?;
    let target = validate_existing_file(&args.path, "path")?;
    let ilspy = resolve_ilspy_executable(args.executable)?;

    let mut cli_args = vec!["--disable-updatecheck".to_string()];
    if args.il_sequence_points {
        cli_args.push("--il-sequence-points".to_string());
    } else if args.il_code {
        cli_args.push("-il".to_string());
    }
    if let Some(lv) = args.language_version {
        cli_args.push("-lv".to_string());
        cli_args.push(lv.as_flag().to_string());
    }
    if let Some(ref t) = type_name {
        cli_args.push("-t".to_string());
        cli_args.push(t.clone());
    }
    if let Some(ref m) = member {
        cli_args.push("-m".to_string());
        cli_args.push(m.clone());
    }
    cli_args.push(target.to_string_lossy().into_owned());

    let text = run_cli_text(&ilspy, &cli_args, timeout_ms, "ILSpy CLI (ilspycmd)", &[0]).await?;
    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len();
    let slice: Vec<&str> = all_lines
        .into_iter()
        .skip(args.line_offset)
        .take(args.max_lines)
        .collect();
    let truncated = args.line_offset.saturating_add(slice.len()) < total_lines;
    let source = slice.join("\n");

    Ok(json!({
        "path": target.to_string_lossy(),
        "ilspy_path": ilspy.to_string_lossy(),
        "mode": if args.il_code || args.il_sequence_points { "il" } else { "csharp" },
        "type_name": type_name,
        "member": member,
        "source": source,
        "line_offset": args.line_offset,
        "max_lines": args.max_lines,
        "line_count": slice.len(),
        "total_lines": total_lines,
        "truncated": truncated
    }))
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "types" => op_types(serde_json::from_value(arguments)?).await,
        "metadata" => op_metadata(serde_json::from_value(arguments)?).await,
        "decompile" => op_decompile(serde_json::from_value(arguments)?).await,
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static.ilspy operation '{operation}'"),
        }),
    }
}

pub fn catalogue_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "types",
            description: "List managed .NET types in a PE/DLL/EXE assembly via ILSpy TypeDef metadata with namespace/name filtering and pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless ilspycmd JSON metadata table inspection without modifying the assembly.",
            prerequisites: "ILSpy CLI (ilspycmd) via UMBRA_ILSPY, PATH, or global dotnet tool store.",
            limitations: Some("Paginated (default limit 100, max 500). Excludes compiler-generated '<Module>' / '<>...' entries by default."),
            schema: schemars::schema_for!(IlspyTypesArgs).to_value(),
        },
        OperationEntry {
            operation: "metadata",
            description: "Dump a managed ECMA-335 metadata table (Assembly, AssemblyRef, TypeRef, MethodDef, MemberRef, ManifestResource, etc.) as paginated JSON rows.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless ilspycmd JSON table dump without modifying the assembly.",
            prerequisites: "ILSpy CLI (ilspycmd) via UMBRA_ILSPY, PATH, or global dotnet tool store.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(IlspyMetadataArgs).to_value(),
        },
        OperationEntry {
            operation: "decompile",
            description: "Decompile a .NET assembly, specific fully qualified type, or XML DocID/token member into bounded C# or IL source lines.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless ilspycmd decompilation without executing target managed code.",
            prerequisites: "ILSpy CLI (ilspycmd) via UMBRA_ILSPY, PATH, or global dotnet tool store.",
            limitations: Some("Paginated by line_offset and max_lines (default 200, max 2000)."),
            schema: schemars::schema_for!(IlspyDecompileArgs).to_value(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_missing_executable_and_decompile_bounds() {
        assert!(
            resolve_ilspy_executable(Some(PathBuf::from("Z:\\missing\\ilspycmd.exe"))).is_err()
        );
        let sample = json!({
            "rowCount": 5,
            "rows": [
                {"RID": 1, "Token": "0x02000001", "Name": "<Module>", "Namespace": ""},
                {"RID": 2, "Token": "0x02000002", "Name": "Program", "Namespace": "Demo"},
                {"RID": 3, "Token": "0x02000003", "Name": "Helper", "Namespace": "Demo"},
                {"RID": 4, "Token": "0x02000004", "Name": "CacheEntry", "Namespace": ""},
                {"RID": 5, "Token": "0x02000005", "Name": "CacheEntry", "Namespace": ""}
            ]
        });
        let nested = json!({
            "rows": [
                {"NestedClass": "0x02000004", "EnclosingClass": "0x02000002"},
                {"NestedClass": "0x02000005", "EnclosingClass": "0x02000003"}
            ]
        });
        let (raw_count, filtered) =
            filter_table_rows(&sample, Some("program"), true, true, Some(&nested));
        assert_eq!(raw_count, 5);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0]["FullName"], "Demo.Program");
        assert_eq!(filtered[1]["FullName"], "Demo.Program+CacheEntry");

        let (_, cache_rows) =
            filter_table_rows(&sample, Some("cacheentry"), true, true, Some(&nested));
        assert_eq!(cache_rows.len(), 2);
        assert_eq!(cache_rows[0]["FullName"], "Demo.Program+CacheEntry");
        assert_eq!(cache_rows[1]["FullName"], "Demo.Helper+CacheEntry");

        assert_eq!(CSharpVersion::CSharp10.as_flag(), "CSharp10_0");
        assert_eq!(CSharpVersion::CSharp11.as_flag(), "CSharp11_0");
        assert_eq!(CSharpVersion::CSharp12.as_flag(), "CSharp12_0");
        assert_eq!(CSharpVersion::CSharp13.as_flag(), "CSharp13_0");
        assert_eq!(CSharpVersion::Latest.as_flag(), "Latest");
        assert_eq!(CSharpVersion::Preview.as_flag(), "Preview");
    }
}
