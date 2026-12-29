use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_TIMEOUT_MS: u32 = 120_000;
pub const MAX_TIMEOUT_MS: u32 = 600_000;
pub const DEFAULT_DIAPHORA_TIMEOUT_MS: u32 = 180_000;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 1_000;
pub const DEFAULT_MAX_FUNCTIONS: usize = 5_000;
pub const MAX_FUNCTIONS_LIMIT: usize = 50_000;
pub const DEFAULT_CFG_MAX_BLOCKS: usize = 200;
pub const MAX_CFG_BLOCKS: usize = 2_000;
pub const DEFAULT_CFG_MAX_INSTRUCTIONS: usize = 1_000;
pub const MAX_CFG_INSTRUCTIONS: usize = 10_000;
pub const DEFAULT_BINDIFF_MAX_BLOCKS: usize = 500;
pub const MAX_BINDIFF_BLOCKS: usize = 5_000;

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

fn default_true() -> bool {
    true
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_all() -> String {
    "all".to_string()
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_diaphora_timeout_ms() -> u32 {
    DEFAULT_DIAPHORA_TIMEOUT_MS
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_max_functions() -> usize {
    DEFAULT_MAX_FUNCTIONS
}

fn default_cfg_max_blocks() -> usize {
    DEFAULT_CFG_MAX_BLOCKS
}

fn default_cfg_max_instructions() -> usize {
    DEFAULT_CFG_MAX_INSTRUCTIONS
}

fn default_bindiff_max_blocks() -> usize {
    DEFAULT_BINDIFF_MAX_BLOCKS
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinExportExportArgs {
    pub binary_path: String,
    pub output_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default = "default_max_functions")]
    pub max_functions: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub idat_path: Option<String>,
    #[serde(default)]
    pub ghidra_dir: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinExportInspectArgs {
    pub binexport_path: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinExportFunctionCfgArgs {
    pub binexport_path: String,
    #[serde(default)]
    pub address: Option<Address>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_cfg_max_blocks")]
    pub max_blocks: usize,
    #[serde(default = "default_cfg_max_instructions")]
    pub max_instructions: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinDiffDiffArgs {
    pub primary_path: String,
    pub secondary_path: String,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub keep_db: bool,
    #[serde(default)]
    pub min_similarity: Option<f64>,
    #[serde(default)]
    pub max_similarity: Option<f64>,
    #[serde(default)]
    pub only_changed: bool,
    #[serde(default = "default_true")]
    pub include_unmatched: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub bindiff_path: Option<String>,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinDiffInspectArgs {
    pub bindiff_path: String,
    #[serde(default)]
    pub min_similarity: Option<f64>,
    #[serde(default)]
    pub max_similarity: Option<f64>,
    #[serde(default)]
    pub only_changed: bool,
    #[serde(default)]
    pub name_filter: Option<String>,
    #[serde(default = "default_true")]
    pub include_unmatched: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BinDiffFunctionDiffArgs {
    pub bindiff_path: String,
    #[serde(default)]
    pub primary_address: Option<Address>,
    #[serde(default)]
    pub secondary_address: Option<Address>,
    #[serde(default = "default_bindiff_max_blocks")]
    pub max_blocks: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaphoraExportArgs {
    pub binary_path: String,
    pub output_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default = "default_max_functions")]
    pub max_functions: usize,
    #[serde(default = "default_diaphora_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub diaphora_dir: Option<String>,
    #[serde(default)]
    pub idat_path: Option<String>,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaphoraDiffArgs {
    pub primary_db: String,
    pub secondary_db: String,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub keep_db: bool,
    #[serde(default = "default_all")]
    pub match_type: String,
    #[serde(default)]
    pub min_ratio: Option<f64>,
    #[serde(default)]
    pub max_ratio: Option<f64>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_diaphora_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub diaphora_dir: Option<String>,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiaphoraInspectArgs {
    pub diff_db: String,
    #[serde(default = "default_all")]
    pub match_type: String,
    #[serde(default)]
    pub min_ratio: Option<f64>,
    #[serde(default)]
    pub max_ratio: Option<f64>,
    #[serde(default)]
    pub name_filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

pub fn binexport_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "export",
            description: "Export a PE, ELF, or Mach-O binary into a BinExport2 protobuf database (`.BinExport`) using the built-in LIEF + Capstone exporter or optional headless IDA.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes a BinExport2 protobuf file to output_path on disk.",
            limitations: Some("Refuses to overwrite an existing output_path unless overwrite=true. Backends: auto, builtin, ida."),
            schema: schemars::schema_for!(BinExportExportArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Inspect an existing `.BinExport` database: metadata, sections, call-graph totals, and paginated function summaries.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads and decodes a BinExport2 protobuf file without executing target code.",
            limitations: Some("Paginated by offset and limit (default 100, max 1000 functions per call)."),
            schema: schemars::schema_for!(BinExportInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "function_cfg",
            description: "Extract basic blocks, instructions, and CFG edge types for one function inside a `.BinExport` database by address or name.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads one flow graph from a BinExport2 protobuf file on disk.",
            limitations: Some("Provide exactly one of address or name; bounded by max_blocks and max_instructions."),
            schema: schemars::schema_for!(BinExportFunctionCfgArgs).to_value(),
        },
    ]
}

pub fn bindiff_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "diff",
            description: "Diff two `.BinExport` databases with Google BinDiff (`bindiff.exe`) and return overall similarity, confidence, changed/matched functions, and unmatched functions.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Runs headless BinDiff CLI on primary_path and secondary_path and queries the resulting `.BinDiff` SQLite database.",
            limitations: Some("Requires BinDiff CLI (`UMBRA_BINDIFF_PATH`, `PATH`, or C:\\Dev\\bindiff). Temporary `.BinDiff` is deleted unless keep_db or output_dir is set."),
            schema: schemars::schema_for!(BinDiffDiffArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Query an existing `.BinDiff` SQLite database for overall similarity metrics, matched functions, changed functions (`only_changed=true`), and unmatched counts.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Opens and queries an existing `.BinDiff` SQLite database read-only.",
            limitations: Some("Paginated by offset and limit (default 100, max 1000 rows per call)."),
            schema: schemars::schema_for!(BinDiffInspectArgs).to_value(),
        },
        OperationEntry {
            operation: "function_diff",
            description: "Inspect basic-block and instruction-level pairings for one matched function pair inside a `.BinDiff` database.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries function, basicblock, and instruction matching rows from a `.BinDiff` SQLite database.",
            limitations: Some("Provide primary_address, secondary_address, or both; bounded by max_blocks."),
            schema: schemars::schema_for!(BinDiffFunctionDiffArgs).to_value(),
        },
    ]
}

pub fn diaphora_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "export",
            description: "Export a PE, ELF, or Mach-O binary into a Diaphora-compatible SQLite database (`.sqlite`) using the built-in LIEF + Capstone exporter.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes a Diaphora v3 SQLite database populated with functions, instructions, primes, hashes, and CFGs.",
            limitations: Some("Refuses to overwrite an existing output_path unless overwrite=true."),
            schema: schemars::schema_for!(DiaphoraExportArgs).to_value(),
        },
        OperationEntry {
            operation: "diff",
            description: "Diff two Diaphora SQLite databases using upstream Diaphora (`diaphora.py`) heuristics and return matched/unmatched functions and similarity ratios.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Runs headless `diaphora.py <primary_db> <secondary_db> -o <out>` and queries the generated `.diaphora` SQLite database.",
            limitations: Some("Requires Diaphora (`UMBRA_DIAPHORA_DIR` or C:\\Dev\\diaphora). Diff file is deleted unless keep_db or output_path is set."),
            schema: schemars::schema_for!(DiaphoraDiffArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Inspect an existing `.diaphora` SQLite diff database with match-type (`best`, `partial`, `unreliable`, `unmatched`), ratio, and name filters.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries a `.diaphora` SQLite diff database read-only.",
            limitations: Some("Paginated by offset and limit (default 100, max 1000 rows per call)."),
            schema: schemars::schema_for!(DiaphoraInspectArgs).to_value(),
        },
    ]
}
