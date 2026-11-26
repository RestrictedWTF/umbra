use crate::session::SessionManager;
use crate::shared::{
    etw_events, etw_start, etw_stop, pdb_list_types, pdb_resolve_type, serialize, ttd_close,
    ttd_open, ttd_seek, zydis_disassemble,
};
use crate::ttd_manager::TtdManager;
use common::{DebugError, Result};
use models::Address;
use rmcp::model::CallToolResult;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use static_backends::catalogue::Dispatcher;
use static_backends::StaticManager;
use std::collections::{BTreeMap, BTreeSet};

fn default_page_size() -> usize {
    20
}

fn empty_arguments() -> Value {
    json!({})
}

fn default_arch() -> String {
    "x64".to_string()
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Hex(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UmbraHelp {
    pub id: Option<String>,
    pub category: Option<String>,
    pub tool: Option<String>,
    pub operation: Option<String>,
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_size")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UmbraDispatch {
    pub id: String,
    pub session_id: Option<String>,
    #[serde(default = "empty_arguments")]
    pub arguments: Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EtwStartArgs {
    provider_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TtdOpenArgs {
    trace_path: String,
    session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TtdSeekArgs {
    sequence: u64,
    step: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbResolveTypeArgs {
    pdb_path: String,
    type_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbListTypesArgs {
    pdb_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ZydisDisassembleArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default = "default_arch")]
    arch: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerKind {
    NativeDbgEng,
    NativeBackend,
    StaticIda,
    StaticZydisDisassemble,
    EtwStart,
    EtwStop,
    EtwEvents,
    TtdOpen,
    TtdSeek,
    TtdClose,
    PdbResolveType,
    PdbListTypes,
}

#[derive(Clone, Debug)]
pub struct OperationDef {
    pub id: String,
    pub category: String,
    pub tool: String,
    pub operation: String,
    pub description: String,
    pub effects: String,
    pub prerequisites: String,
    pub mutates_state: bool,
    pub session_required: bool,
    pub dispatcher: Dispatcher,
    pub limitations: Option<String>,
    pub schema: Value,
    pub handler: HandlerKind,
}

impl OperationDef {
    pub fn canonical_tool(&self) -> String {
        format!("{}.{}", self.category, self.tool)
    }

    pub fn summary_json(&self) -> Value {
        let mut item = json!({
            "id": self.id,
            "category": self.category,
            "tool": self.tool,
            "operation": self.operation,
            "description": self.description,
            "dispatcher": self.dispatcher.as_str(),
            "mutates_state": self.mutates_state,
            "session_required": self.session_required,
        });
        if let Some(ref limits) = self.limitations {
            item["limitations"] = json!(limits);
        }
        item
    }

    pub fn detail_json(&self) -> Value {
        let mut item = self.summary_json();
        item["effects"] = json!(self.effects);
        item["prerequisites"] = json!(self.prerequisites);
        item["arguments_schema"] = self.schema.clone();
        item
    }
}

struct CategoryMeta {
    name: &'static str,
    description: &'static str,
}

struct ToolMeta {
    category: &'static str,
    tool: &'static str,
    description: &'static str,
    runtime: &'static str,
}

const CATEGORIES: &[CategoryMeta] = &[
    CategoryMeta {
        name: "native",
        description: "Headless live user-mode, kernel, and dump debugging backends.",
    },
    CategoryMeta {
        name: "static",
        description:
            "Headless static analysis, disassembly, decompilation, and database inspection.",
    },
    CategoryMeta {
        name: "instrumentation",
        description: "Runtime event tracing and dynamic telemetry.",
    },
    CategoryMeta {
        name: "replay",
        description: "Recorded execution trace replay and timeline navigation.",
    },
    CategoryMeta {
        name: "symbols",
        description: "Offline PDB symbol and type resolution.",
    },
];

const TOOLS: &[ToolMeta] = &[
    ToolMeta {
        category: "native",
        tool: "dbgeng",
        description: "Windows DbgEng user-mode, kernel, and crash dump debugging.",
        runtime: "Debugging Tools for Windows; UMBRA_DBGENG_DIR override.",
    },
    ToolMeta {
        category: "native",
        tool: "gdb",
        description: "Owned GDB/MI headless debugging for Windows and Linux targets.",
        runtime: "GDB/MI; UMBRA_GDB or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "native",
        tool: "lldb",
        description: "Owned lldb-dap stdio debugging worker.",
        runtime: "lldb-dap; UMBRA_LLDB_DAP or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "native",
        tool: "x64dbg",
        description: "Owned headless x64dbg bridge host for x86/x64 Windows targets.",
        runtime: "UMBRA_X64DBG_HOST or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "static",
        tool: "ida",
        description: "Headless IDA Pro / idalib static analysis, decompilation, xrefs, annotations, and scripting.",
        runtime: "UMBRA_IDA_HOST or sibling umbra-ida-host plus licensed IDA Pro 9.4 (reference and list_databases require no worker).",
    },
    ToolMeta {
        category: "static",
        tool: "zydis",
        description: "Offline x86/x64 instruction decoding via Umbra's embedded Zydis decoder.",
        runtime: "Embedded in Umbra.",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "etw",
        description: "Windows Event Tracing for Windows (ETW) session capture.",
        runtime: "Windows ETW providers attached to a debugging session_id.",
    },
    ToolMeta {
        category: "replay",
        tool: "ttd",
        description: "Time Travel Debugging (.run) trace open, seek, and close.",
        runtime: "Windows TTD replay libraries.",
    },
    ToolMeta {
        category: "symbols",
        tool: "pdb",
        description: "Offline PDB type resolution and enumeration without a target session.",
        runtime: "Embedded in Umbra.",
    },
];

fn dispatcher_for_flag(mutates_state: bool) -> Dispatcher {
    if mutates_state {
        Dispatcher::Call
    } else {
        Dispatcher::Read
    }
}

fn native_effects(mutates_state: bool) -> &'static str {
    if mutates_state {
        "Controls execution, creates or modifies session/breakpoint/symbol state, runs commands, or writes files."
    } else {
        "Read-only inspection of target or debugger session state."
    }
}

pub fn operations() -> Vec<OperationDef> {
    let mut items = Vec::new();
    for op in crate::native::operations() {
        let mutates_state = op.mutates;
        items.push(OperationDef {
            id: format!("native.dbgeng.{}", op.name),
            category: "native".into(),
            tool: "dbgeng".into(),
            operation: op.name,
            description: op.description.into(),
            effects: native_effects(mutates_state).into(),
            prerequisites: "Windows Debugging Tools (dbgeng.dll).".into(),
            mutates_state,
            session_required: op.session_required,
            dispatcher: dispatcher_for_flag(mutates_state),
            limitations: None,
            schema: op.schema,
            handler: HandlerKind::NativeDbgEng,
        });
    }
    for (backend, prereq) in [
        (
            "gdb",
            "GDB executable via UMBRA_GDB, PATH, or executable argument.",
        ),
        (
            "lldb",
            "lldb-dap executable via UMBRA_LLDB_DAP, PATH, or executable argument.",
        ),
        (
            "x64dbg",
            "Owned umbra-x64dbg-host.exe via UMBRA_X64DBG_HOST or executable argument.",
        ),
    ] {
        for entry in native_backends::catalogue::entries(backend) {
            items.push(OperationDef {
                id: format!("native.{backend}.{}", entry.operation),
                category: "native".into(),
                tool: backend.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: native_effects(entry.mutates_state).into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: dispatcher_for_flag(entry.mutates_state),
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler: HandlerKind::NativeBackend,
            });
        }
    }
    for entry in static_backends::catalogue::entries() {
        items.push(OperationDef {
            id: format!("static.ida.{}", entry.operation),
            category: "static".into(),
            tool: "ida".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: entry.prerequisites.into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: entry.dispatcher,
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler: HandlerKind::StaticIda,
        });
    }
    items.push(OperationDef {
        id: "static.zydis.disassemble".into(),
        category: "static".into(),
        tool: "zydis".into(),
        operation: "disassemble".into(),
        description: "Decode raw x86 or x64 machine code bytes offline without an active session."
            .into(),
        effects: "Pure offline instruction decoding; does not open files or touch processes."
            .into(),
        prerequisites: "None.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Transfers are capped at 65536 bytes.".into()),
        schema: schemars::schema_for!(ZydisDisassembleArgs).to_value(),
        handler: HandlerKind::StaticZydisDisassemble,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.start".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "start".into(),
        description: "Start a Windows ETW trace attached to a debugging session.".into(),
        effects: "Starts a system ETW user trace session scoped to session_id.".into(),
        prerequisites: "Windows DbgEng session_id and ETW permissions for the requested provider."
            .into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EtwStartArgs).to_value(),
        handler: HandlerKind::EtwStart,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.stop".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "stop".into(),
        description: "Stop the ETW trace owned by session_id.".into(),
        effects: "Stops the active ETW trace and releases its session ownership.".into(),
        prerequisites: "Windows DbgEng session_id owning the active ETW trace.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EmptyArgs).to_value(),
        handler: HandlerKind::EtwStop,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.events".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "events".into(),
        description: "Drain collected ETW events for session_id.".into(),
        effects: "Drains buffered ETW events from session state.".into(),
        prerequisites: "Windows DbgEng session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: Some("Draining removes returned events from the buffer.".into()),
        schema: schemars::schema_for!(EmptyArgs).to_value(),
        handler: HandlerKind::EtwEvents,
    });
    items.push(OperationDef {
        id: "replay.ttd.open".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "open".into(),
        description: "Open a Windows TTD (.run) trace file for replay.".into(),
        effects: "Opens a trace session and loads TTD replay engine state.".into(),
        prerequisites: "Valid .run trace path and Windows TTD replay libraries.".into(),
        mutates_state: true,
        session_required: false,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(TtdOpenArgs).to_value(),
        handler: HandlerKind::TtdOpen,
    });
    items.push(OperationDef {
        id: "replay.ttd.seek".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "seek".into(),
        description: "Seek an opened TTD trace cursor to a sequence:step position.".into(),
        effects: "Mutates the active TTD replay cursor position.".into(),
        prerequisites: "Open TTD session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(TtdSeekArgs).to_value(),
        handler: HandlerKind::TtdSeek,
    });
    items.push(OperationDef {
        id: "replay.ttd.close".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "close".into(),
        description: "Close an opened TTD replay session and free its cursor.".into(),
        effects: "Destroys TTD session state and releases replay resources.".into(),
        prerequisites: "Open TTD session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EmptyArgs).to_value(),
        handler: HandlerKind::TtdClose,
    });
    items.push(OperationDef {
        id: "symbols.pdb.resolve_type".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "resolve_type".into(),
        description:
            "Resolve a named struct, union, or enum layout directly from an offline PDB file."
                .into(),
        effects: "Read-only offline PDB file inspection.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbResolveTypeArgs).to_value(),
        handler: HandlerKind::PdbResolveType,
    });
    items.push(OperationDef {
        id: "symbols.pdb.list_types".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "list_types".into(),
        description: "Enumerate named types directly from an offline PDB file.".into(),
        effects: "Read-only offline PDB file inspection.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbListTypesArgs).to_value(),
        handler: HandlerKind::PdbListTypes,
    });
    items.sort_by(|a, b| a.id.cmp(&b.id));
    items
}

fn validate_non_empty(value: &str, name: &str) -> Result<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{name} must be non-empty without NUL"),
        });
    }
    Ok(())
}

fn resolve_tool_filter<'a>(
    entries: &'a [OperationDef],
    category: Option<&str>,
    tool: &str,
) -> Result<(Option<String>, Option<Vec<Value>>)> {
    validate_non_empty(tool, "tool")?;
    let mut distinct_tools: BTreeSet<(&str, &str)> = BTreeSet::new();
    for entry in entries {
        if let Some(cat) = category {
            if entry.category != cat {
                continue;
            }
        }
        if entry.tool == tool || entry.canonical_tool() == tool {
            distinct_tools.insert((entry.category.as_str(), entry.tool.as_str()));
        }
    }
    if distinct_tools.is_empty() {
        return Err(DebugError::NotSupported {
            message: format!("Unknown tool '{tool}'. Use umbra_help to list available tools."),
        });
    }
    if distinct_tools.len() > 1 {
        let candidates: Vec<Value> = distinct_tools
            .into_iter()
            .map(|(cat, short)| {
                let count = entries
                    .iter()
                    .filter(|e| e.category == cat && e.tool == short)
                    .count();
                json!({
                    "id": format!("{cat}.{short}"),
                    "category": cat,
                    "tool": short,
                    "operation_count": count,
                })
            })
            .collect();
        return Ok((None, Some(candidates)));
    }
    let (cat, short) = distinct_tools.into_iter().next().unwrap();
    Ok((Some(format!("{cat}.{short}")), None))
}

fn score_search(entry: &OperationDef, terms: &[&str]) -> usize {
    let mut score = 0usize;
    let id_lower = entry.id.to_lowercase();
    let op_lower = entry.operation.to_lowercase();
    let tool_lower = entry.tool.to_lowercase();
    let cat_lower = entry.category.to_lowercase();
    let desc_lower = entry.description.to_lowercase();
    let eff_lower = entry.effects.to_lowercase();
    for term in terms {
        if op_lower == *term || id_lower == *term {
            score += 20;
        } else if op_lower.contains(term) {
            score += 8;
        } else if tool_lower == *term || cat_lower == *term {
            score += 6;
        } else if id_lower.contains(term) {
            score += 5;
        } else if desc_lower.contains(term) || eff_lower.contains(term) {
            score += 2;
        } else {
            return 0;
        }
    }
    score
}

pub fn help(params: UmbraHelp) -> Result<Value> {
    help_with(&operations(), params)
}

pub fn help_with(entries: &[OperationDef], params: UmbraHelp) -> Result<Value> {
    if params.limit == 0 || params.limit > 100 {
        return Err(DebugError::InvalidParameter {
            message: "limit must be between 1 and 100".into(),
        });
    }
    if let Some(ref cat) = params.category {
        validate_non_empty(cat, "category")?;
        if !entries.iter().any(|e| e.category == *cat) {
            return Err(DebugError::NotSupported {
                message: format!("Unknown category '{cat}'. Use umbra_help to list categories."),
            });
        }
    }

    if let Some(ref raw_id) = params.id {
        validate_non_empty(raw_id, "id")?;
        if let Some(exact) = entries.iter().find(|e| e.id == *raw_id) {
            return Ok(exact.detail_json());
        }
        let matches: Vec<&OperationDef> = entries
            .iter()
            .filter(|e| e.operation == *raw_id || format!("{}.{}", e.tool, e.operation) == *raw_id)
            .collect();
        if matches.len() > 1 {
            return Ok(json!({
                "ambiguous": true,
                "kind": "operation",
                "name": raw_id,
                "candidates": matches.into_iter().map(OperationDef::summary_json).collect::<Vec<_>>(),
            }));
        }
        if let Some(single) = matches.into_iter().next() {
            return Ok(single.detail_json());
        }
        return Err(DebugError::InvalidParameter {
            message: format!("Unknown Umbra operation '{raw_id}'"),
        });
    }

    let resolved_tool = if let Some(ref raw_tool) = params.tool {
        let (canonical, ambiguous) =
            resolve_tool_filter(entries, params.category.as_deref(), raw_tool)?;
        if let Some(candidates) = ambiguous {
            return Ok(json!({
                "ambiguous": true,
                "kind": "tool",
                "name": raw_tool,
                "candidates": candidates,
            }));
        }
        canonical
    } else {
        None
    };

    if let Some(ref op_name) = params.operation {
        validate_non_empty(op_name, "operation")?;
        let matches: Vec<&OperationDef> = entries
            .iter()
            .filter(|e| {
                (params
                    .category
                    .as_deref()
                    .is_none_or(|cat| e.category == cat))
                    && (resolved_tool
                        .as_deref()
                        .is_none_or(|t| e.canonical_tool() == t))
                    && (e.operation == *op_name || e.id == *op_name)
            })
            .collect();
        if matches.is_empty() {
            return Err(DebugError::InvalidParameter {
                message: format!("Unknown Umbra operation '{op_name}'"),
            });
        }
        if matches.len() > 1 {
            return Ok(json!({
                "ambiguous": true,
                "kind": "operation",
                "name": op_name,
                "candidates": matches.into_iter().map(OperationDef::summary_json).collect::<Vec<_>>(),
            }));
        }
        return Ok(matches[0].detail_json());
    }

    if let Some(ref raw_query) = params.query {
        let lowered = raw_query.trim().to_lowercase();
        if lowered.is_empty() || lowered.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "query must be non-empty without NUL".into(),
            });
        }
        let terms: Vec<&str> = lowered.split_whitespace().collect();
        let mut scored: Vec<(usize, &OperationDef)> = entries
            .iter()
            .filter(|e| {
                params
                    .category
                    .as_deref()
                    .is_none_or(|cat| e.category == cat)
                    && resolved_tool
                        .as_deref()
                        .is_none_or(|t| e.canonical_tool() == t)
            })
            .filter_map(|e| {
                let s = score_search(e, &terms);
                (s > 0).then_some((s, e))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        let total = scored.len();
        let ops: Vec<Value> = scored
            .into_iter()
            .skip(params.offset)
            .take(params.limit)
            .map(|(_, e)| e.summary_json())
            .collect();
        let end = params.offset.saturating_add(ops.len());
        return Ok(json!({
            "query": raw_query.trim(),
            "total": total,
            "offset": params.offset,
            "operations": ops,
            "next_offset": if end < total { Some(end) } else { None },
        }));
    }

    if let Some(ref tool_id) = resolved_tool {
        let matching: Vec<&OperationDef> = entries
            .iter()
            .filter(|e| e.canonical_tool() == *tool_id)
            .collect();
        let total = matching.len();
        let ops: Vec<Value> = matching
            .into_iter()
            .skip(params.offset)
            .take(params.limit)
            .map(OperationDef::summary_json)
            .collect();
        let end = params.offset.saturating_add(ops.len());
        return Ok(json!({
            "tool": tool_id,
            "total": total,
            "offset": params.offset,
            "operations": ops,
            "next_offset": if end < total { Some(end) } else { None },
        }));
    }

    let tool_rows = build_tool_index(entries, params.category.as_deref());
    if let Some(ref cat) = params.category {
        let total = tool_rows.len();
        let page: Vec<Value> = tool_rows
            .into_iter()
            .skip(params.offset)
            .take(params.limit)
            .collect();
        let end = params.offset.saturating_add(page.len());
        return Ok(json!({
            "category": cat,
            "total": total,
            "offset": params.offset,
            "tools": page,
            "next_offset": if end < total { Some(end) } else { None },
        }));
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in entries {
        *counts.entry(entry.category.as_str()).or_insert(0) += 1;
    }
    let categories: Vec<Value> = counts
        .into_iter()
        .map(|(name, op_count)| {
            let desc = CATEGORIES
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.description)
                .unwrap_or("Umbra tool category.");
            let tool_count = tool_rows
                .iter()
                .filter(|t| t["category"].as_str() == Some(name))
                .count();
            json!({
                "category": name,
                "description": desc,
                "tool_count": tool_count,
                "operation_count": op_count,
            })
        })
        .collect();
    let total_tools = tool_rows.len();
    let paged_tools: Vec<Value> = tool_rows
        .into_iter()
        .skip(params.offset)
        .take(params.limit)
        .collect();
    let end = params.offset.saturating_add(paged_tools.len());
    Ok(json!({
        "hierarchy": "Umbra -> Category -> Tool -> Operation",
        "categories": categories,
        "tools": paged_tools,
        "total_tools": total_tools,
        "next_offset": if end < total_tools { Some(end) } else { None },
        "dispatchers": {
            "umbra_read": "Read-only inspection and reference operations (accepts canonical id).",
            "umbra_call": "Mutating, lifecycle, execution, and scripting operations (accepts canonical id).",
        },
        "discovery": "Browse by category or tool, search globally with query, or fetch an exact operation schema by id. Call via umbra_read or umbra_call using canonical '<category>.<tool>.<operation>' IDs.",
    }))
}

fn build_tool_index(entries: &[OperationDef], category: Option<&str>) -> Vec<Value> {
    let mut grouped: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for entry in entries {
        if category.is_some_and(|cat| entry.category != cat) {
            continue;
        }
        let counts = grouped
            .entry((entry.category.clone(), entry.tool.clone()))
            .or_insert((0, 0));
        if entry.dispatcher == Dispatcher::Read {
            counts.0 += 1;
        } else {
            counts.1 += 1;
        }
    }
    grouped
        .into_iter()
        .map(|((cat, short), (reads, calls))| {
            let meta = TOOLS.iter().find(|t| t.category == cat && t.tool == short);
            json!({
                "id": format!("{cat}.{short}"),
                "category": cat,
                "tool": short,
                "description": meta.map(|m| m.description).unwrap_or("Umbra tool."),
                "runtime": meta.map(|m| m.runtime).unwrap_or("Checked on session creation."),
                "read_operations": reads,
                "call_operations": calls,
            })
        })
        .collect()
}

pub fn wrong_dispatcher_result(
    id: &str,
    attempted: Dispatcher,
    accepted: Dispatcher,
    reason: &str,
) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "error": {
            "code": "WRONG_DISPATCHER",
            "message": format!(
                "Operation '{id}' cannot run through {}; use {} ({reason})",
                attempted.as_str(),
                accepted.as_str()
            ),
            "id": id,
            "attempted_dispatcher": attempted.as_str(),
            "accepted_dispatcher": accepted.as_str(),
        }
    }))
}

fn non_canonical_error(entries: &[OperationDef], supplied: &str) -> CallToolResult {
    let candidates: Vec<Value> = entries
        .iter()
        .filter(|e| e.operation == supplied || format!("{}.{}", e.tool, e.operation) == supplied)
        .map(|e| json!({"id": e.id, "dispatcher": e.dispatcher.as_str()}))
        .collect();
    CallToolResult::structured_error(json!({
        "error": {
            "code": "INVALID_ARGUMENT",
            "message": format!(
                "Canonical operation ID '<category>.<tool>.<operation>' is required; got '{supplied}'"
            ),
            "id": supplied,
            "candidates": candidates,
        }
    }))
}

fn is_canonical_id(id: &str) -> bool {
    let mut parts = id.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(cat), Some(tool), Some(op), None) => {
            !cat.is_empty() && !tool.is_empty() && !op.is_empty()
        }
        _ => false,
    }
}

pub fn validate_read_admission(
    def: &OperationDef,
    arguments: &Value,
) -> std::result::Result<(), &'static str> {
    if def.mutates_state || def.dispatcher != Dispatcher::Read {
        return Err("operation mutates state or runs execution/scripting");
    }
    if matches!(
        def.handler,
        HandlerKind::EtwStart
            | HandlerKind::EtwStop
            | HandlerKind::EtwEvents
            | HandlerKind::TtdOpen
            | HandlerKind::TtdSeek
            | HandlerKind::TtdClose
    ) {
        return Err("handler changes trace or replay state");
    }
    if def.operation == "symbols_path"
        || def.operation == "execute_python"
        || def.operation == "evaluate"
        || def.operation == "command"
    {
        return Err("operation can mutate target, session, or host state");
    }
    if let Some(obj) = arguments.as_object() {
        if obj.contains_key("path") && def.category == "native" {
            return Err("native inspection operations cannot supply state-changing paths");
        }
    }
    Ok(())
}

pub async fn dispatch(
    mode: Dispatcher,
    session_manager: &SessionManager,
    ttd_manager: &TtdManager,
    static_manager: &StaticManager,
    params: UmbraDispatch,
) -> CallToolResult {
    let entries = operations();
    let trimmed = params.id.trim();
    if !is_canonical_id(trimmed) {
        return non_canonical_error(&entries, trimmed);
    }
    let Some(def) = entries.iter().find(|e| e.id == trimmed) else {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: format!("Unknown Umbra operation '{trimmed}'"),
        }));
    };
    if def.dispatcher != mode {
        return wrong_dispatcher_result(
            &def.id,
            mode,
            def.dispatcher,
            if def.dispatcher == Dispatcher::Call {
                "requires umbra_call"
            } else {
                "read-only operation requires umbra_read"
            },
        );
    }
    if mode == Dispatcher::Read {
        if let Err(reason) = validate_read_admission(def, &params.arguments) {
            return wrong_dispatcher_result(&def.id, mode, Dispatcher::Call, reason);
        }
    }
    if !params.arguments.is_object() {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: "arguments must be an object".into(),
        }));
    }
    let session_id = params.session_id.as_deref();
    if def.session_required && session_id.map(str::trim).unwrap_or_default().is_empty() {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: "session_id is required for this operation".into(),
        }));
    }
    let res = match def.handler {
        HandlerKind::NativeDbgEng => {
            crate::native::dispatch_dbgeng(
                session_manager,
                &def.operation,
                session_id,
                params.arguments,
            )
            .await
        }
        HandlerKind::NativeBackend => {
            session_manager
                .backends
                .call(&def.tool, &def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticIda => {
            static_manager
                .call(&def.tool, &def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticZydisDisassemble => {
            match serde_json::from_value::<ZydisDisassembleArgs>(params.arguments) {
                Ok(args) => zydis_disassemble(
                    &args.bytes,
                    args.address.map(|a| a.0).unwrap_or(0),
                    &args.arch,
                ),
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::EtwStart => match serde_json::from_value::<EtwStartArgs>(params.arguments) {
            Ok(args) => etw_start(
                session_manager,
                session_id.unwrap_or_default(),
                &args.provider_name,
            )
            .await
            .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::EtwStop => match serde_json::from_value::<EmptyArgs>(params.arguments) {
            Ok(_) => etw_stop(session_manager, session_id.unwrap_or_default())
                .await
                .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::EtwEvents => match serde_json::from_value::<EmptyArgs>(params.arguments) {
            Ok(_) => etw_events(session_manager, session_id.unwrap_or_default())
                .await
                .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::TtdOpen => match serde_json::from_value::<TtdOpenArgs>(params.arguments) {
            Ok(args) => ttd_open(ttd_manager, &args.trace_path, args.session_id)
                .await
                .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::TtdSeek => match serde_json::from_value::<TtdSeekArgs>(params.arguments) {
            Ok(args) => ttd_seek(
                ttd_manager,
                session_id.unwrap_or_default(),
                args.sequence,
                args.step,
            )
            .await
            .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::TtdClose => match serde_json::from_value::<EmptyArgs>(params.arguments) {
            Ok(_) => ttd_close(ttd_manager, session_id.unwrap_or_default())
                .await
                .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::PdbResolveType => {
            match serde_json::from_value::<PdbResolveTypeArgs>(params.arguments) {
                Ok(args) => pdb_resolve_type(&args.pdb_path, &args.type_name).and_then(serialize),
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::PdbListTypes => {
            match serde_json::from_value::<PdbListTypesArgs>(params.arguments) {
                Ok(args) => pdb_list_types(&args.pdb_path)
                    .map(|types| json!({"pdb_path": args.pdb_path, "types": types})),
                Err(e) => Err(e.into()),
            }
        }
    };
    crate::shared::to_call_tool_result(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ids_are_unique_and_complete() {
        let ops = operations();
        let ids: BTreeSet<_> = ops.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids.len(), ops.len());
        for expected in [
            "static.ida.open_database",
            "static.ida.list_databases",
            "static.ida.reference",
            "static.ida.execute_python",
            "static.ida.save_database",
            "static.ida.close_database",
            "static.ida.strings",
            "native.gdb.list_sessions",
            "native.dbgeng.read_memory",
            "symbols.pdb.resolve_type",
        ] {
            assert!(ids.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn help_omits_schemas_in_browse_and_includes_on_exact_lookup() {
        let root = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: None,
            query: None,
            offset: 0,
            limit: 50,
        })
        .unwrap();
        assert!(root.get("categories").is_some());
        assert!(root.get("tools").is_some());

        let search = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: None,
            query: Some("strings".into()),
            offset: 0,
            limit: 20,
        })
        .unwrap();
        let hits = search["operations"].as_array().unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0]["id"], "static.ida.strings");
        assert_eq!(hits[0]["dispatcher"], "umbra_read");
        assert!(hits[0].get("arguments_schema").is_none());

        let exact = help(UmbraHelp {
            id: Some("static.ida.strings".into()),
            category: None,
            tool: None,
            operation: None,
            query: None,
            offset: 0,
            limit: 20,
        })
        .unwrap();
        assert!(exact["arguments_schema"].is_object());
        assert_eq!(exact["dispatcher"], "umbra_read");
    }

    #[test]
    fn help_returns_candidates_for_ambiguous_short_names() {
        let mut synthetic = operations();
        let mut alt = synthetic
            .iter()
            .find(|e| e.id == "symbols.pdb.resolve_type")
            .unwrap()
            .clone();
        alt.id = "static.pdb.resolve_type".into();
        alt.category = "static".into();
        synthetic.push(alt);
        let ambig_tool = help_with(
            &synthetic,
            UmbraHelp {
                id: None,
                category: None,
                tool: Some("pdb".into()),
                operation: None,
                query: None,
                offset: 0,
                limit: 20,
            },
        )
        .unwrap();
        assert_eq!(ambig_tool["ambiguous"], true);
        assert_eq!(ambig_tool["candidates"].as_array().unwrap().len(), 2);

        let ambig_op = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: Some("read_memory".into()),
            query: None,
            offset: 0,
            limit: 20,
        })
        .unwrap();
        assert_eq!(ambig_op["ambiguous"], true);
        assert_eq!(ambig_op["candidates"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn dispatcher_partition_blocks_state_changers_from_umbra_read() {
        let ops = operations();
        let by_id: std::collections::HashMap<_, _> =
            ops.iter().map(|o| (o.id.as_str(), o)).collect();
        for mutating in [
            "static.ida.open_database",
            "static.ida.save_database",
            "static.ida.close_database",
            "static.ida.execute_python",
            "static.ida.rename",
            "static.ida.set_comment",
            "native.dbgeng.symbols_path",
            "native.dbgeng.poll_events",
            "native.dbgeng.command",
            "native.gdb.evaluate",
            "native.gdb.symbols_path",
            "instrumentation.etw.events",
            "replay.ttd.seek",
        ] {
            let def = by_id[mutating];
            assert_eq!(def.dispatcher, Dispatcher::Call, "{mutating}");
            assert!(validate_read_admission(def, &json!({})).is_err());
        }
    }

    #[tokio::test]
    async fn dispatch_rejects_wrong_dispatcher_and_non_canonical_id_before_execution() {
        let session_manager = SessionManager::new();
        let ttd_manager = TtdManager::new();
        let static_manager = StaticManager::default();
        for bad_read in [
            "static.ida.rename",
            "static.ida.set_comment",
            "static.ida.execute_python",
            "native.dbgeng.symbols_path",
        ] {
            let res = dispatch(
                Dispatcher::Read,
                &session_manager,
                &ttd_manager,
                &static_manager,
                UmbraDispatch {
                    id: bad_read.into(),
                    session_id: None,
                    arguments: json!({}),
                },
            )
            .await;
            assert_eq!(res.is_error, Some(true), "{bad_read}");
            let value = res.structured_content.unwrap();
            assert_eq!(value["error"]["code"], "WRONG_DISPATCHER");
            assert_eq!(value["error"]["accepted_dispatcher"], "umbra_call");
        }
        let non_canon = dispatch(
            Dispatcher::Read,
            &session_manager,
            &ttd_manager,
            &static_manager,
            UmbraDispatch {
                id: "strings".into(),
                session_id: None,
                arguments: json!({}),
            },
        )
        .await;
        assert_eq!(non_canon.is_error, Some(true));
        let value = non_canon.structured_content.unwrap();
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert!(value["error"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "static.ida.strings"));
    }
}
