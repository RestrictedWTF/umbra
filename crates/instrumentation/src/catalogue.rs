use models::{bytes_flexible, Address};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_QBDI_INFO_TIMEOUT_MS: u32 = 15_000;
pub const MAX_QBDI_INFO_TIMEOUT_MS: u32 = 120_000;
pub const DEFAULT_QBDI_TIMEOUT_MS: u32 = 30_000;
pub const MAX_QBDI_TIMEOUT_MS: u32 = 180_000;
pub const DEFAULT_BLOCK_PAGE_LIMIT: usize = 200;
pub const MAX_BLOCK_PAGE_LIMIT: usize = 2_000;
pub const DEFAULT_QBDI_SHELLCODE_STACK: usize = 65_536;
pub const DEFAULT_QBDI_EXPORT_STACK: usize = 131_072;
pub const MIN_QBDI_STACK: usize = 4_096;
pub const MAX_QBDI_STACK: usize = 1_048_576;
pub const MAX_QBDI_CODE_BYTES: usize = 262_144;
pub const MAX_QBDI_MEMORY_REGION_BYTES: usize = 1_048_576;
pub const MAX_QBDI_MEMORY_REGIONS: usize = 16;
pub const MAX_QBDI_CALL_ARGS: usize = 8;
pub const DEFAULT_QBDI_SHELLCODE_INSTRUCTIONS: usize = 1_000;
pub const DEFAULT_QBDI_EXPORT_INSTRUCTIONS: usize = 5_000;
pub const MAX_QBDI_SHELLCODE_INSTRUCTIONS: usize = 50_000;
pub const MAX_QBDI_EXPORT_INSTRUCTIONS: usize = 100_000;
pub const DEFAULT_QBDI_TRACE_LIMIT: usize = 200;
pub const MAX_QBDI_TRACE_LIMIT: usize = 5_000;
pub const DEFAULT_QBDI_MEMORY_LIMIT: usize = 500;
pub const MAX_QBDI_MEMORY_LIMIT: usize = 10_000;
pub const DEFAULT_QBDI_COVERAGE_MAX_BLOCKS: usize = 50_000;
pub const MAX_QBDI_COVERAGE_MAX_BLOCKS: usize = 500_000;
pub const DEFAULT_QBDI_COVERAGE_BLOCK_LIMIT: usize = 500;
pub const MAX_QBDI_COVERAGE_BLOCK_LIMIT: usize = 5_000;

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

#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Hex(String),
    Array(Vec<u8>),
}

fn opt_bytes_flexible<'de, D>(deserializer: D) -> std::result::Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(value) => bytes_flexible(value)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_qbdi_info_timeout_ms() -> u32 {
    DEFAULT_QBDI_INFO_TIMEOUT_MS
}

fn default_qbdi_timeout_ms() -> u32 {
    DEFAULT_QBDI_TIMEOUT_MS
}

fn default_block_limit() -> usize {
    DEFAULT_BLOCK_PAGE_LIMIT
}

fn default_simulator_type() -> String {
    "basic_counts".to_string()
}

fn default_shellcode_stack() -> usize {
    DEFAULT_QBDI_SHELLCODE_STACK
}

fn default_export_stack() -> usize {
    DEFAULT_QBDI_EXPORT_STACK
}

fn default_shellcode_instructions() -> usize {
    DEFAULT_QBDI_SHELLCODE_INSTRUCTIONS
}

fn default_export_instructions() -> usize {
    DEFAULT_QBDI_EXPORT_INSTRUCTIONS
}

fn default_qbdi_trace_limit() -> usize {
    DEFAULT_QBDI_TRACE_LIMIT
}

fn default_qbdi_memory_limit() -> usize {
    DEFAULT_QBDI_MEMORY_LIMIT
}

fn default_qbdi_coverage_max_blocks() -> usize {
    DEFAULT_QBDI_COVERAGE_MAX_BLOCKS
}

fn default_qbdi_coverage_block_limit() -> usize {
    DEFAULT_QBDI_COVERAGE_BLOCK_LIMIT
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamoRioParseDrcovArgs {
    pub log_path: String,
    #[serde(default)]
    pub module_filter: Option<String>,
    #[serde(default = "default_true")]
    pub include_blocks: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_block_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamoRioCoverageArgs {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub keep_logs: bool,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub module_filter: Option<String>,
    #[serde(default = "default_true")]
    pub include_blocks: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_block_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub drrun_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamoRioTraceArgs {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default = "default_simulator_type")]
    pub simulator_type: String,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub drrun_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamoRioRunArgs {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub tool_args: Vec<String>,
    #[serde(default)]
    pub client_path: Option<String>,
    #[serde(default)]
    pub client_args: Vec<String>,
    #[serde(default)]
    pub dr_args: Vec<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub drrun_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiInfoArgs {
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_qbdi_info_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiMemoryRegion {
    pub name: String,
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub data: Option<Vec<u8>>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default = "default_true")]
    pub writable: bool,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiCallArg {
    #[serde(default)]
    pub value: Option<Address>,
    #[serde(default)]
    pub buffer: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiTraceShellcodeArgs {
    #[serde(deserialize_with = "bytes_flexible")]
    #[schemars(with = "BytesInput")]
    pub code: Vec<u8>,
    #[serde(default)]
    pub args: Vec<QbdiCallArg>,
    #[serde(default)]
    pub registers: BTreeMap<String, Address>,
    #[serde(default)]
    pub memory_regions: Vec<QbdiMemoryRegion>,
    #[serde(default = "default_shellcode_stack")]
    pub stack_size: usize,
    #[serde(default = "default_shellcode_instructions")]
    pub max_instructions: usize,
    #[serde(default = "default_qbdi_trace_limit")]
    pub trace_limit: usize,
    #[serde(default = "default_true")]
    pub record_memory: bool,
    #[serde(default = "default_qbdi_memory_limit")]
    pub memory_limit: usize,
    #[serde(default = "default_qbdi_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiTraceExportArgs {
    pub library_path: String,
    #[serde(default)]
    pub export_name: Option<String>,
    #[serde(default)]
    pub rva: Option<Address>,
    #[serde(default)]
    pub args: Vec<QbdiCallArg>,
    #[serde(default)]
    pub buffers: Vec<QbdiMemoryRegion>,
    #[serde(default = "default_true")]
    pub module_only: bool,
    #[serde(default = "default_export_stack")]
    pub stack_size: usize,
    #[serde(default = "default_export_instructions")]
    pub max_instructions: usize,
    #[serde(default = "default_qbdi_trace_limit")]
    pub trace_limit: usize,
    #[serde(default = "default_true")]
    pub record_memory: bool,
    #[serde(default = "default_qbdi_memory_limit")]
    pub memory_limit: usize,
    #[serde(default = "default_qbdi_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiCoverageArgs {
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub code: Option<Vec<u8>>,
    #[serde(default)]
    pub library_path: Option<String>,
    #[serde(default)]
    pub export_name: Option<String>,
    #[serde(default)]
    pub rva: Option<Address>,
    #[serde(default)]
    pub args: Vec<QbdiCallArg>,
    #[serde(default)]
    pub buffers: Vec<QbdiMemoryRegion>,
    #[serde(default)]
    pub registers: BTreeMap<String, Address>,
    #[serde(default = "default_true")]
    pub module_only: bool,
    #[serde(default = "default_export_stack")]
    pub stack_size: usize,
    #[serde(default = "default_qbdi_coverage_max_blocks")]
    pub max_blocks: usize,
    #[serde(default = "default_qbdi_coverage_block_limit")]
    pub block_limit: usize,
    #[serde(default)]
    pub output_drcov_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_qbdi_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

pub fn dynamorio_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "parse_drcov",
            description: "Parse a DynamoRIO drcov (v2/v3 binary or text) coverage log into module tables, hit statistics, and paginated basic blocks offline.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads and decodes a drcov coverage file on disk without executing any target.",
            limitations: Some("Paginated by offset and limit (default 200, max 2000 basic blocks per call)."),
            schema: schemars::schema_for!(DynamoRioParseDrcovArgs).to_value(),
        },
        OperationEntry {
            operation: "coverage",
            description: "Launch an executable under DynamoRIO drcov (`drrun -t drcov`) with bounded timeout and return parsed module and basic-block coverage.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes the target binary under DynamoRIO dynamic binary instrumentation and collects drcov basic-block coverage.",
            limitations: Some("Requires DynamoRIO (`UMBRA_DRRUN_PATH`, `UMBRA_DYNAMORIO_DIR`, `PATH`, or C:\\Dev\\dynamorio). Logs are deleted unless keep_logs or output_dir is set."),
            schema: schemars::schema_for!(DynamoRioCoverageArgs).to_value(),
        },
        OperationEntry {
            operation: "trace",
            description: "Run DynamoRIO drmemtrace/drcachesim analysis (`basic_counts`, `opcode_mix`, `histogram`, `reuse_distance`, `cache`, `TLB`, `func_view`, or `offline`) on an executable.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes the target under DynamoRIO drcachesim/drmemtrace and returns parsed instruction/memory counts or offline trace file locations.",
            limitations: Some("Requires DynamoRIO; online opcode_mix automatically enables -instr_encodings. Stdout and stderr are capped at 64 KiB."),
            schema: schemars::schema_for!(DynamoRioTraceArgs).to_value(),
        },
        OperationEntry {
            operation: "run",
            description: "Launch an executable under DynamoRIO (`drrun`) with a built-in DynamoRIO tool (-t) or custom client DLL/SO (-c) and bounded stdout/stderr capture.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns the target process under DynamoRIO instrumentation.",
            limitations: Some("Specify either tool or client_path (not both). Timeout capped at 300000 ms."),
            schema: schemars::schema_for!(DynamoRioRunArgs).to_value(),
        },
    ]
}

pub fn qbdi_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Check PyQBDI runtime availability, version, host architecture, and supported operations in an isolated worker.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries the Python PyQBDI environment without executing target code.",
            limitations: Some("Requires Python with PyQBDI (`UMBRA_QBDI_PYTHON` or uv pyqbdi tool environment)."),
            schema: schemars::schema_for!(QbdiInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "trace_shellcode",
            description: "JIT-instrument and execute native machine code bytes under QBDI inside an isolated worker, returning instruction traces, memory accesses, registers, and output buffers.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes native machine code on the host CPU inside a disposable child process under QBDI DBI.",
            limitations: Some("Code must match host architecture and is capped at 256 KiB and 50000 instructions."),
            schema: schemars::schema_for!(QbdiTraceShellcodeArgs).to_value(),
        },
        OperationEntry {
            operation: "trace_export",
            description: "Load a native DLL/shared library in a disposable worker, invoke a named export or RVA under QBDI instrumentation, and capture instructions, return value, memory accesses, and buffers.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Loads and executes a native library function in an isolated child process under QBDI DBI.",
            limitations: Some("Library bitness must match the Python worker; provide exactly one of export_name or rva."),
            schema: schemars::schema_for!(QbdiTraceExportArgs).to_value(),
        },
        OperationEntry {
            operation: "coverage",
            description: "Collect basic-block execution coverage over native shellcode bytes or a library export using QBDI BASIC_BLOCK_ENTRY events, optionally exporting a drcov v2 log.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes native code or export in an isolated QBDI worker, records unique basic blocks, and optionally writes a drcov v2 file.",
            limitations: Some("Refuses to overwrite an existing output_drcov_path unless overwrite=true."),
            schema: schemars::schema_for!(QbdiCoverageArgs).to_value(),
        },
    ]
}
