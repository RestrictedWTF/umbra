use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_INFO_TIMEOUT_MS: u32 = 15_000;
pub const DEFAULT_TIMEOUT_MS: u32 = 180_000;
pub const MAX_TIMEOUT_MS: u32 = 600_000;
pub const DEFAULT_QUERY_LIMIT: usize = 50;
pub const MAX_QUERY_LIMIT: usize = 500;
pub const DEFAULT_SAMPLE_STRINGS: usize = 20;
pub const MAX_SAMPLE_STRINGS: usize = 200;
pub const DEFAULT_DISASM_BYTES: usize = 512;
pub const DEFAULT_DISASM_INSNS: usize = 100;
pub const DEFAULT_EXPORT_MAX_TYPES: usize = 500;
pub const DEFAULT_EXPORT_MAX_METHODS: usize = 5_000;
pub const DEFAULT_IDA_MAX_TYPES: usize = 50;
pub const DEFAULT_IDA_MAX_METHODS: usize = 200;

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

fn default_sample_strings() -> usize {
    DEFAULT_SAMPLE_STRINGS
}

fn default_summary_kind() -> String {
    "summary".to_string()
}

fn default_export_mode() -> String {
    "unity_project".to_string()
}

fn default_true() -> bool {
    true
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

fn default_ida_max_types() -> usize {
    DEFAULT_IDA_MAX_TYPES
}

fn default_ida_max_methods() -> usize {
    DEFAULT_IDA_MAX_METHODS
}

fn default_ida_mode() -> String {
    "typed".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppOpenArgs {
    #[serde(default)]
    pub game_dir: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub metadata_path: Option<String>,
    #[serde(default)]
    pub code_registration: Option<Address>,
    #[serde(default)]
    pub metadata_registration: Option<Address>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppEmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppCloseArgs {
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppInspectArgs {
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppAssembliesArgs {
    pub session_id: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppTypesArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub assembly: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppTypeLayoutArgs {
    pub session_id: String,
    #[serde(default)]
    pub type_index: Option<u32>,
    #[serde(default)]
    pub full_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppMethodsArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub type_name: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub assembly: Option<String>,
    #[serde(default)]
    pub only_resolved: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppMethodAtArgs {
    pub session_id: String,
    pub address: Address,
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppStringsArgs {
    pub session_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppDisassembleMethodArgs {
    pub session_id: String,
    #[serde(default)]
    pub method_index: Option<u32>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub rva: Option<Address>,
    #[serde(default = "default_disasm_bytes")]
    pub byte_len: usize,
    #[serde(default = "default_disasm_insns")]
    pub max_instructions: usize,
    #[serde(default)]
    pub stop_at_ret: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppExportArgs {
    pub session_id: String,
    pub output_dir: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub assembly: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub types: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub include_header: bool,
    #[serde(default = "default_true")]
    pub include_script_json: bool,
    #[serde(default)]
    pub include_cs_stubs: bool,
    #[serde(default = "default_export_max_types")]
    pub max_types: usize,
    #[serde(default = "default_export_max_methods")]
    pub max_methods: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppApplyToIdaArgs {
    pub session_id: String,
    pub ida_session_id: String,
    #[serde(default)]
    pub assembly: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub types: Option<Vec<String>>,
    #[serde(default)]
    pub method_query: Option<String>,
    #[serde(default)]
    pub method_indices: Option<Vec<u32>>,
    #[serde(default = "default_ida_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub apply_types: bool,
    #[serde(default = "default_true")]
    pub apply_names: bool,
    #[serde(default)]
    pub apply_signatures: bool,
    #[serde(default = "default_true")]
    pub apply_comments: bool,
    #[serde(default = "default_true")]
    pub replace_types: bool,
    #[serde(default = "default_ida_max_types")]
    pub max_types: usize,
    #[serde(default = "default_ida_max_methods")]
    pub max_methods: usize,
    #[serde(default)]
    pub allow_unverified: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnityInfoArgs {
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cpp2IlDumpArgs {
    #[serde(default)]
    pub game_path: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub metadata_path: Option<String>,
    #[serde(default)]
    pub unity_version: Option<String>,
    pub output_dir: String,
    #[serde(default)]
    pub output_as: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub extra_args: Option<Vec<String>>,
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cpp2IlInspectMetadataArgs {
    pub path: String,
    #[serde(default = "default_sample_strings")]
    pub sample_strings: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppDumpArgs {
    pub binary_path: String,
    pub metadata_path: String,
    pub output_dir: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub extra_args: Option<Vec<String>>,
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Il2CppQueryDumpArgs {
    pub dump_dir: String,
    #[serde(default = "default_summary_kind")]
    pub kind: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssetRipperInspectArgs {
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssetRipperExportArgs {
    pub input_path: String,
    pub output_dir: String,
    #[serde(default = "default_export_mode")]
    pub mode: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

fn schema_for<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Null)
}

pub fn il2cpp_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "open",
            description: "Open a Unity IL2CPP binary and global-metadata.dat into a resident pure-Rust SIMD-accelerated session (supports PE/ELF/Mach-O, semantic iced-x86/capstone registration discovery, AVX2 pointer-table fallback, and v21-v39 metadata validation).",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Loads binary and metadata into memory (up to 8 concurrent sessions) and returns session_id, binary identity, registration provenance, and table health.",
            limitations: Some("No external dumper required; rejects sentinel 0x67676767 field offsets instead of reporting bogus layouts."),
            schema: schema_for::<Il2CppOpenArgs>(),
        },
        OperationEntry {
            operation: "sessions",
            description: "List active native unity.il2cpp sessions.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only session table inspection.",
            limitations: None,
            schema: schema_for::<Il2CppEmptyArgs>(),
        },
        OperationEntry {
            operation: "close",
            description: "Close a unity.il2cpp session and release its in-memory binary and metadata buffers.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Removes session_id from the in-memory registry.",
            limitations: None,
            schema: schema_for::<Il2CppCloseArgs>(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Inspect a loaded IL2CPP session summary including section permissions, binary SHA-256, metadata table health, strides, and registration provenance.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only in-memory query.",
            limitations: None,
            schema: schema_for::<Il2CppInspectArgs>(),
        },
        OperationEntry {
            operation: "assemblies",
            description: "List Unity/IL2CPP assemblies/images with type ranges and matched Il2CppCodeGenModule metadata.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated query.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppAssembliesArgs>(),
        },
        OperationEntry {
            operation: "types",
            description: "Search IL2CPP type names, namespaces and nested names with ASCII case folding and SIMD trigram filtering.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated query.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppTypesArgs>(),
        },
        OperationEntry {
            operation: "type_layout",
            description: "Inspect an IL2CPP type layout (fields with verified byte offsets and sentinel rejection, methods with RVAs/VAs, properties, and a clean C struct declaration).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only in-memory query.",
            limitations: Some("Suspicious 0x67676767 or >16 MiB field offsets are marked unresolved with suspicious_raw."),
            schema: schema_for::<Il2CppTypeLayoutArgs>(),
        },
        OperationEntry {
            operation: "methods",
            description: "Search IL2CPP methods by declaring type, method name or Owner::Method. Return signatures, tokens, RVAs/VAs and provenance.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated query.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppMethodsArgs>(),
        },
        OperationEntry {
            operation: "method_at",
            description: "Reverse-map a VA, RVA, or file offset to its owning IL2CPP method in O(log N) time.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only binary search over sorted native method pointers.",
            limitations: None,
            schema: schema_for::<Il2CppMethodAtArgs>(),
        },
        OperationEntry {
            operation: "strings",
            description: "Search IL2CPP string literals by substring. Match ASCII letters case-insensitively by default or set case_sensitive for an exact byte match.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only paginated query.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppStringsArgs>(),
        },
        OperationEntry {
            operation: "disassemble_method",
            description: "Disassemble a resolved IL2CPP method via iced-x86 (x86/x64) or Capstone (ARM64/ARM) with inline IL2CPP call-target annotation.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only disassembly bounded to the next method VA or byte_len.",
            limitations: Some("byte_len capped at 8192; max_instructions capped at 1000."),
            schema: schema_for::<Il2CppDisassembleMethodArgs>(),
        },
        OperationEntry {
            operation: "export",
            description: "Export scoped (or bounded full) il2cpp.h, script.json, and optional C# stubs without dumping bogus 0x67676767 offsets.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes selected artifacts into output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true."),
            schema: schema_for::<Il2CppExportArgs>(),
        },
        OperationEntry {
            operation: "apply_to_ida",
            description: "Verify binary SHA-256 identity and apply scoped IL2CPP structs, function names, signatures, and comments to an open static.ida session (surgical typed mode works with Python disabled; optional batch_python mode).",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates the target IDA database via static.ida typed ops or execute_python.",
            limitations: Some("Refuses SHA-256 mismatches even when allow_unverified=true; max_types capped at 500, max_methods capped at 2000."),
            schema: schema_for::<Il2CppApplyToIdaArgs>(),
        },
    ]
}

pub fn cpp2il_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect Cpp2IL CLI path and version.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CLI probe.",
            limitations: None,
            schema: schema_for::<UnityInfoArgs>(),
        },
        OperationEntry {
            operation: "dump",
            description: "Run headless Cpp2IL against a Unity game directory or explicit IL2CPP binary + global-metadata.dat pair.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns Cpp2IL and writes dummy assemblies/diffable-cs/ISIL artifacts to output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true."),
            schema: schema_for::<Cpp2IlDumpArgs>(),
        },
        OperationEntry {
            operation: "inspect_metadata",
            description: "Parse Unity global-metadata.dat headers offline (magic, version, table offsets/bounds, sample strings) or summarize a Cpp2IL output directory.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local file or directory inspection.",
            limitations: Some("sample_strings capped at 200."),
            schema: schema_for::<Cpp2IlInspectMetadataArgs>(),
        },
    ]
}

pub fn il2cppdumper_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect Perfare Il2CppDumper executable path.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only runtime check.",
            limitations: None,
            schema: schema_for::<UnityInfoArgs>(),
        },
        OperationEntry {
            operation: "dump",
            description: "Run Perfare Il2CppDumper headlessly (with RequireAnyKey=false) against an IL2CPP binary and global-metadata.dat.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns Il2CppDumper and writes dump.cs, script.json, stringliteral.json, il2cpp.h, and DummyDll to output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true; metadata v39 may require il2cpp_dumper_rs."),
            schema: schema_for::<Il2CppDumpArgs>(),
        },
        OperationEntry {
            operation: "query_dump",
            description: "Query IL2CPP dump artifacts (summary, methods, types, strings, metadata_usages) with bounded pagination and 0x67676767 offset warnings.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local search over script.json, stringliteral.json, and dump.cs.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppQueryDumpArgs>(),
        },
    ]
}

pub fn il2cpp_dumper_rs_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect standalone il2cpp-dumper-rs executable path and version.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CLI probe.",
            limitations: None,
            schema: schema_for::<UnityInfoArgs>(),
        },
        OperationEntry {
            operation: "dump",
            description: "Run standalone Rust il2cpp-dumper-rs out-of-process (supports IL2CPP metadata v16-v39) against an IL2CPP binary and global-metadata.dat.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns isolated il2cpp_dumper.exe process and writes dump artifacts to output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true; suspicious repeated 0x67676767 offsets should be checked via query_dump."),
            schema: schema_for::<Il2CppDumpArgs>(),
        },
        OperationEntry {
            operation: "query_dump",
            description: "Query IL2CPP dump artifacts (summary, methods, types, strings, metadata_usages) with bounded pagination and 0x67676767 offset warnings.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local search over script.json, stringliteral.json, and dump.cs.",
            limitations: Some("limit capped at 500."),
            schema: schema_for::<Il2CppQueryDumpArgs>(),
        },
    ]
}

pub fn assetripper_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect AssetRipper CLI path and version.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CLI probe.",
            limitations: None,
            schema: schema_for::<UnityInfoArgs>(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Parse Unity bundle headers offline (UnityFS/UnityRaw/UnityWeb) or inventory a Unity game/asset directory.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local file or directory inspection.",
            limitations: Some("Directory inventory is paginated (limit up to 500)."),
            schema: schema_for::<AssetRipperInspectArgs>(),
        },
        OperationEntry {
            operation: "export",
            description: "Export a Unity bundle/game directory as a Unity project or primary content using an ephemeral headless AssetRipper HTTP server.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns headless AssetRipper temporarily on localhost, loads input_path, exports to output_dir, and terminates the server.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true."),
            schema: schema_for::<AssetRipperExportArgs>(),
        },
    ]
}
