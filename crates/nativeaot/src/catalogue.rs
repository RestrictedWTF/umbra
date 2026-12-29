use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_QUERY_LIMIT: usize = 50;
pub const MAX_QUERY_LIMIT: usize = 500;
pub const DEFAULT_DISASM_BYTES: usize = 512;
pub const DEFAULT_DISASM_INSNS: usize = 100;
pub const DEFAULT_EXPORT_MAX_TYPES: usize = 500;
pub const DEFAULT_EXPORT_MAX_METHODS: usize = 5_000;
pub const DEFAULT_EXPORT_MAX_STRINGS: usize = 5_000;
pub const DEFAULT_IDA_MAX_TYPES: usize = 50;
pub const DEFAULT_IDA_MAX_METHODS: usize = 200;
pub const DEFAULT_IDA_MAX_STRINGS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatcher {
    Read,
    Call,
}

impl Dispatcher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "umbra_read",
            Self::Call => "umbra_call",
        }
    }
}

pub struct OperationEntry {
    pub operation: &'static str,
    pub description: &'static str,
    pub session_required: bool,
    pub mutates_state: bool,
    pub dispatcher: Dispatcher,
    pub effects: &'static str,
    pub limitations: Option<&'static str>,
    pub schema: Value,
}

fn default_query_limit() -> usize {
    DEFAULT_QUERY_LIMIT
}

fn default_disasm_bytes() -> usize {
    DEFAULT_DISASM_BYTES
}

fn default_disasm_insns() -> usize {
    DEFAULT_DISASM_INSNS
}

fn default_export_max_types() -> usize {
    DEFAULT_EXPORT_MAX_TYPES
}

fn default_export_max_methods() -> usize {
    DEFAULT_EXPORT_MAX_METHODS
}

fn default_export_max_strings() -> usize {
    DEFAULT_EXPORT_MAX_STRINGS
}

fn default_ida_max_types() -> usize {
    DEFAULT_IDA_MAX_TYPES
}

fn default_ida_max_methods() -> usize {
    DEFAULT_IDA_MAX_METHODS
}

fn default_ida_max_strings() -> usize {
    DEFAULT_IDA_MAX_STRINGS
}

fn default_true() -> bool {
    true
}

fn default_ida_mode() -> String {
    "typed".to_string()
}

fn default_from_kind() -> String {
    "va".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotEmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotOpenArgs {
    pub path: String,
    #[serde(default)]
    pub rtr_header: Option<Address>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotSessionArgs {
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotTypesArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub named_only: bool,
    #[serde(default)]
    pub has_vtable: Option<bool>,
    #[serde(default)]
    pub base_type: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotTypeLayoutArgs {
    pub session_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub mt_address: Option<Address>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotMethodsArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub type_name: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotMethodAtArgs {
    pub session_id: String,
    pub address: Address,
    #[serde(default = "default_from_kind")]
    pub from: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotStringsArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub min_len: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotFrozenObjectsArgs {
    pub session_id: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub type_query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotDisassembleMethodArgs {
    pub session_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub address: Option<Address>,
    #[serde(default = "default_disasm_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_disasm_insns")]
    pub max_instructions: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotDispatchCellsArgs {
    pub session_id: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotExportArgs {
    pub session_id: String,
    pub output_dir: String,
    #[serde(default = "default_true")]
    pub write_hydrated_bin: bool,
    #[serde(default = "default_true")]
    pub write_dummy_dlls: bool,
    #[serde(default)]
    pub filter_prefix: Option<String>,
    #[serde(default = "default_export_max_types")]
    pub max_types: usize,
    #[serde(default = "default_export_max_methods")]
    pub max_methods: usize,
    #[serde(default = "default_export_max_strings")]
    pub max_strings: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeAotApplyToIdaArgs {
    pub session_id: String,
    pub ida_session_id: String,
    #[serde(default = "default_ida_mode")]
    pub mode: String,
    #[serde(default)]
    pub type_query: Option<String>,
    #[serde(default)]
    pub method_query: Option<String>,
    #[serde(default)]
    pub apply_hydrated_bytes: bool,
    #[serde(default = "default_true")]
    pub apply_types: bool,
    #[serde(default = "default_true")]
    pub apply_names: bool,
    #[serde(default = "default_true")]
    pub apply_signatures: bool,
    #[serde(default = "default_true")]
    pub apply_strings: bool,
    #[serde(default = "default_true")]
    pub apply_dispatch_cells: bool,
    #[serde(default = "default_true")]
    pub apply_comments: bool,
    #[serde(default)]
    pub replace_types: bool,
    #[serde(default = "default_ida_max_types")]
    pub max_types: usize,
    #[serde(default = "default_ida_max_methods")]
    pub max_methods: usize,
    #[serde(default = "default_ida_max_strings")]
    pub max_strings: usize,
    #[serde(default)]
    pub allow_unverified: bool,
}

fn schema_of<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Object(Default::default()))
}

pub fn nativeaot_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "open",
            description: "Parse a .NET NativeAOT PE/ELF/Mach-O binary, locate its ReadyToRun (RTR\\0) header, rehydrate DehydratedData (207) or fall back to relocation/SIMD pointer scan, crawl MethodTables, parse optional NativeFormat & StackTraceMetadata blobs, and extract frozen strings/objects.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Loads binary into memory, opens a stateful NativeAOT session (naot-N), and runs static recovery.",
            limitations: Some("Stripped binaries without NativeFormat/StackTraceMetadata recover structural names (System.Object, System.String, SzArrays, Class_<va>, vtbl_<n>)."),
            schema: schema_of::<NativeAotOpenArgs>(),
        },
        OperationEntry {
            operation: "sessions",
            description: "List active static.nativeaot sessions with summary metadata.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only session table inspection.",
            limitations: None,
            schema: schema_of::<NativeAotEmptyArgs>(),
        },
        OperationEntry {
            operation: "close",
            description: "Close an open static.nativeaot session and release its memory.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Removes the specified session_id from the in-memory manager.",
            limitations: None,
            schema: schema_of::<NativeAotSessionArgs>(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Return full session overview: binary fingerprint, .NET version string, RTR header/sections, hydration stats, MethodTable/method/string/frozen object counts, SIMD backend, and warnings.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only inspection of the indexed NativeAOT session.",
            limitations: None,
            schema: schema_of::<NativeAotSessionArgs>(),
        },
        OperationEntry {
            operation: "types",
            description: "Search and paginate recovered MethodTables (classes, structs, interfaces, enums, arrays) with optional name/kind/named_only/has_vtable/base_type filters.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only query over recovered MethodTables.",
            limitations: None,
            schema: schema_of::<NativeAotTypesArgs>(),
        },
        OperationEntry {
            operation: "type_layout",
            description: "Inspect a single MethodTable by name or MT address, including flags, base/data size, base/derived types, interfaces, vtable slots with inherited/overridden/introduced status, NativeFormat fields/properties, and generated C structs (<Type>_vtbl, <Type>_MT, <Type>).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only type layout and C struct generation.",
            limitations: None,
            schema: schema_of::<NativeAotTypeLayoutArgs>(),
        },
        OperationEntry {
            operation: "methods",
            description: "Search and paginate recovered methods unified from StackTraceMetadata, MethodTable vtables, and NativeFormat metadata.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only query over recovered methods.",
            limitations: None,
            schema: schema_of::<NativeAotMethodsArgs>(),
        },
        OperationEntry {
            operation: "method_at",
            description: "Resolve the nearest preceding recovered method for a VA, RVA, or file offset.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only binary search over sorted recovered methods.",
            limitations: None,
            schema: schema_of::<NativeAotMethodAtArgs>(),
        },
        OperationEntry {
            operation: "strings",
            description: "Search and paginate frozen System.String UTF-16LE literals recovered from FROZEN_OBJECT_REGION (206).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only query over recovered frozen string literals.",
            limitations: None,
            schema: schema_of::<NativeAotStringsArgs>(),
        },
        OperationEntry {
            operation: "frozen_objects",
            description: "Search and paginate non-string frozen arrays and class/struct instances recovered from FROZEN_OBJECT_REGION (206).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only query over recovered frozen objects.",
            limitations: None,
            schema: schema_of::<NativeAotFrozenObjectsArgs>(),
        },
        OperationEntry {
            operation: "disassemble_method",
            description: "Disassemble a recovered NativeAOT method (bounded to the next method VA or max_bytes/max_instructions) using iced-x86 (x86/x64) or Capstone (ARM64) with inline annotations for MethodTable refs, frozen strings, and method call targets.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only disassembly from the in-memory image.",
            limitations: None,
            schema: schema_of::<NativeAotDisassembleMethodArgs>(),
        },
        OperationEntry {
            operation: "dispatch_cells",
            description: "Search and paginate interface dispatch cells (209/210) and GVM dispatch cells (214/215) with resolved interface MethodTables, slots, and implementing method names.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only query over recovered dispatch cells.",
            limitations: Some("Interface dispatch cell tables are emitted on .NET 11+; .NET 10 scatters cells through data without a table."),
            schema: schema_of::<NativeAotDispatchCellsArgs>(),
        },
        OperationEntry {
            operation: "export",
            description: "Export offset-accurate types.h, dump.json (symbols, C declarations, prototypes), methods.json, strings.json, dispatch_cells.json, optional hydrated.bin, optional ECMA-335 dummy_dlls/*.dll with [Umbra.Address] attributes, and ida_apply.py, ghidra_apply.py, and binja_apply.py.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Creates output_dir if needed and writes exported analysis artifacts and optional dummy assemblies.",
            limitations: None,
            schema: schema_of::<NativeAotExportArgs>(),
        },
        OperationEntry {
            operation: "apply_to_ida",
            description: "Apply recovered NativeAOT types, method names, frozen string labels, comments, and optional rehydrated segment bytes to an open static.ida session after verifying SHA-256 identity.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Modifies the target IDA database via typed calls or batch_python.",
            limitations: Some("Requires an open static.ida session; refuses SHA-256 mismatch unless allow_unverified=true."),
            schema: schema_of::<NativeAotApplyToIdaArgs>(),
        },
    ]
}
