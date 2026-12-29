use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_MAX_BYTES: usize = 65_536;
pub const MAX_OUTPUT_BYTES: usize = 262_144;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 500;
pub const DEFAULT_LINES_LENGTH: u32 = 64;
pub const MAX_LINES_LENGTH: u32 = 65_536;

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

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

fn default_dump_sections() -> Vec<String> {
    vec!["summary".to_string(), "streams".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_lines_length() -> u32 {
    DEFAULT_LINES_LENGTH
}

fn default_kind_all() -> String {
    "all".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlvmPdbDumpArgs {
    pub pdb_path: String,
    #[serde(default = "default_dump_sections")]
    pub sections: Vec<String>,
    #[serde(default)]
    pub module_index: Option<u32>,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub llvm_pdbutil_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlvmPdbPrettyArgs {
    pub pdb_path: String,
    #[serde(default = "default_true")]
    pub classes: bool,
    #[serde(default)]
    pub enums: bool,
    #[serde(default)]
    pub typedefs: bool,
    #[serde(default)]
    pub functions: bool,
    #[serde(default)]
    pub compilands: bool,
    #[serde(default)]
    pub lines: bool,
    #[serde(default = "default_true")]
    pub class_layout: bool,
    #[serde(default)]
    pub include_types: Option<String>,
    #[serde(default)]
    pub include_symbols: Option<String>,
    #[serde(default)]
    pub include_compilands: Option<String>,
    #[serde(default)]
    pub min_class_padding: Option<u32>,
    #[serde(default)]
    pub min_type_size: Option<u32>,
    #[serde(default = "default_true")]
    pub no_compiler_generated: bool,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub llvm_pdbutil_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlvmPdbExplainArgs {
    pub pdb_path: String,
    pub offset: Address,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub llvm_pdbutil_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlvmPdbExportStreamArgs {
    pub pdb_path: String,
    pub stream_index: u32,
    pub output_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub llvm_pdbutil_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaInspectArgs {
    pub pdb_path: String,
    #[serde(default)]
    pub search_path: Option<String>,
    #[serde(default)]
    pub dia_dll_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaSymbolAtArgs {
    pub pdb_path: String,
    pub rva: Address,
    #[serde(default)]
    pub search_path: Option<String>,
    #[serde(default)]
    pub dia_dll_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaLinesArgs {
    pub pdb_path: String,
    #[serde(default)]
    pub rva: Option<Address>,
    #[serde(default = "default_lines_length")]
    pub length: u32,
    #[serde(default)]
    pub source_file: Option<String>,
    #[serde(default)]
    pub line_number: Option<u32>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub search_path: Option<String>,
    #[serde(default)]
    pub dia_dll_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaSearchSymbolsArgs {
    pub pdb_path: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default = "default_kind_all")]
    pub kind: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub search_path: Option<String>,
    #[serde(default)]
    pub dia_dll_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaResolveTypeArgs {
    pub pdb_path: String,
    pub type_name: String,
    #[serde(default)]
    pub search_path: Option<String>,
    #[serde(default)]
    pub dia_dll_path: Option<String>,
}

pub fn llvm_pdb_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "dump",
            description: "Dump MSF container and CodeView PDB streams (summary, streams, modules, files, lines, inlinees, TPI/IPI stats, publics, globals) via `llvm-pdbutil dump`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs read-only `llvm-pdbutil dump` over pdb_path with bounded output capture.",
            limitations: Some("Output capped at max_bytes (default 65536, max 262144). Requires llvm-pdbutil."),
            schema: schemars::schema_for!(LlvmPdbDumpArgs).to_value(),
        },
        OperationEntry {
            operation: "pretty",
            description: "Render human-readable C++/Rust class layouts, padding diagnostics, enums, typedefs, functions, and compilands via `llvm-pdbutil pretty --native`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs read-only native LLVM PDB pretty-printer over pdb_path.",
            limitations: Some("Uses --native reader (no COM DIA registration required); output capped at max_bytes."),
            schema: schemars::schema_for!(LlvmPdbPrettyArgs).to_value(),
        },
        OperationEntry {
            operation: "explain",
            description: "Explain the MSF block/stream meaning of a raw file offset inside a PDB via `llvm-pdbutil explain`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs read-only `llvm-pdbutil explain` over pdb_path at the given byte offset.",
            limitations: Some("Requires llvm-pdbutil (`UMBRA_LLVM_PDBUTIL`, PATH, or Scoop LLVM)."),
            schema: schemars::schema_for!(LlvmPdbExplainArgs).to_value(),
        },
        OperationEntry {
            operation: "export_stream",
            description: "Extract one raw MSF stream index from a PDB to output_path via `llvm-pdbutil export`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes the extracted raw stream bytes to output_path on disk.",
            limitations: Some("Refuses to overwrite an existing output_path unless overwrite=true."),
            schema: schemars::schema_for!(LlvmPdbExportStreamArgs).to_value(),
        },
    ]
}

pub fn dia_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "inspect",
            description: "Inspect a PDB (or PE/DLL via search_path) using registration-free Microsoft DIA (`msdia140.dll`): GUID, age, signature, machine, and symbol counts.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Loads msdia140.dll registration-free via DllGetClassObject and queries IDiaSession/IDiaSymbol metadata read-only.",
            limitations: Some("Windows only (requires msdia140.dll from Visual Studio DIA SDK or UMBRA_DIA_DLL)."),
            schema: schemars::schema_for!(DiaInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "symbol_at",
            description: "Resolve the nearest DIA symbol at RVA (with displacement, length, tag, undecorated name), source file/line mapping, and inline frames.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries IDiaSession::findSymbolByRVAEx, findLinesByRVA, and findInlineFramesByRVA read-only.",
            limitations: Some("Windows only (`msdia140.dll`)."),
            schema: schemars::schema_for!(DiaSymbolAtArgs).to_value(),
        },
        OperationEntry {
            operation: "lines",
            description: "Query DIA source-file and line-number mappings by `(rva, length)` or `(source_file, line_number)`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries IDiaSession line-number tables read-only without target execution.",
            limitations: Some("Windows only (`msdia140.dll`). Specify rva or source_file; paginated up to 500 entries."),
            schema: schemars::schema_for!(DiaLinesArgs).to_value(),
        },
        OperationEntry {
            operation: "search_symbols",
            description: "Search and paginate DIA symbols (`function`, `public`, `data`, `udt`, `enum`, `compiland`, or `all`) with undecorated names and RVAs.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Enumerates DIA global scope children read-only.",
            limitations: Some("Windows only (`msdia140.dll`). Paginated by offset and limit (max 500)."),
            schema: schemars::schema_for!(DiaSearchSymbolsArgs).to_value(),
        },
        OperationEntry {
            operation: "resolve_type",
            description: "Resolve a UDT or enum definition via DIA (`msdia140.dll`), returning fields, byte offsets, bitfield positions, sizes, type names, and base classes.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads DIA type symbols read-only without executing target code.",
            limitations: Some("Windows only (`msdia140.dll`)."),
            schema: schemars::schema_for!(DiaResolveTypeArgs).to_value(),
        },
    ]
}
