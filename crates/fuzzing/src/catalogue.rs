use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub const DEFAULT_PAGE_LIMIT: usize = 50;
pub const MAX_PAGE_LIMIT: usize = 500;
pub const DEFAULT_PLOT_TAIL: usize = 10;
pub const MAX_PLOT_TAIL: usize = 100;
pub const DEFAULT_TIMEOUT_MS: u32 = 60_000;
pub const DEFAULT_SHORT_TIMEOUT_MS: u32 = 15_000;
pub const DEFAULT_SUBMIT_URL_TIMEOUT_MS: u32 = 30_000;
pub const DEFAULT_FUZZ_TIMEOUT_MS: u32 = 120_000;
pub const MAX_TIMEOUT_MS: u32 = 600_000;
pub const DEFAULT_DEBUG_ITERATIONS: u32 = 5;
pub const MAX_DEBUG_ITERATIONS: u32 = 100;
pub const DEFAULT_FUZZ_ITERATIONS: u32 = 1_000;
pub const MAX_FUZZ_ITERATIONS: u32 = 100_000;
pub const DEFAULT_FUZZ_DURATION_SECS: u32 = 10;
pub const MAX_FUZZ_DURATION_SECS: u32 = 300;
pub const DEFAULT_WINAFL_EXEC_TIMEOUT_MS: u32 = 5_000;
pub const DEFAULT_AFLPP_EXEC_TIMEOUT_MS: u32 = 1_000;
pub const MAX_EXEC_TIMEOUT_MS: u32 = 60_000;
pub const DEFAULT_SHOWMAP_LIMIT: usize = 200;
pub const MAX_SHOWMAP_LIMIT: usize = 2_000;
pub const DEFAULT_CAPE_LIMIT: usize = 50;
pub const MAX_CAPE_LIMIT: usize = 500;
pub const DEFAULT_IOC_LIMIT: usize = 100;
pub const MAX_IOC_LIMIT: usize = 1_000;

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

fn default_arch_x64() -> String {
    "x64".to_string()
}

fn default_crashes() -> String {
    "crashes".to_string()
}

fn default_tmin() -> String {
    "tmin".to_string()
}

fn default_true() -> bool {
    true
}

fn default_short_timeout_ms() -> u32 {
    DEFAULT_SHORT_TIMEOUT_MS
}

fn default_submit_url_timeout_ms() -> u32 {
    DEFAULT_SUBMIT_URL_TIMEOUT_MS
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_fuzz_timeout_ms() -> u32 {
    DEFAULT_FUZZ_TIMEOUT_MS
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_plot_tail() -> usize {
    DEFAULT_PLOT_TAIL
}

fn default_debug_iterations() -> u32 {
    DEFAULT_DEBUG_ITERATIONS
}

fn default_fuzz_iterations() -> u32 {
    DEFAULT_FUZZ_ITERATIONS
}

fn default_fuzz_duration_secs() -> u32 {
    DEFAULT_FUZZ_DURATION_SECS
}

fn default_winafl_exec_timeout_ms() -> u32 {
    DEFAULT_WINAFL_EXEC_TIMEOUT_MS
}

fn default_aflpp_exec_timeout_ms() -> u32 {
    DEFAULT_AFLPP_EXEC_TIMEOUT_MS
}

fn default_showmap_limit() -> usize {
    DEFAULT_SHOWMAP_LIMIT
}

fn default_cape_limit() -> usize {
    DEFAULT_CAPE_LIMIT
}

fn default_ioc_limit() -> usize {
    DEFAULT_IOC_LIMIT
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinAflInfoArgs {
    #[serde(default)]
    pub winafl_dir: Option<String>,
    #[serde(default)]
    pub dynamorio_dir: Option<String>,
    #[serde(default = "default_arch_x64")]
    pub arch: String,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AflInspectOutputArgs {
    pub output_dir: String,
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default = "default_crashes")]
    pub artifact_kind: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default = "default_plot_tail")]
    pub plot_tail: usize,
    #[serde(default)]
    pub include_preview_hex: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinAflDebugTargetArgs {
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    pub target_module: String,
    #[serde(default)]
    pub target_method: Option<String>,
    #[serde(default)]
    pub target_offset: Option<String>,
    #[serde(default)]
    pub coverage_modules: Vec<String>,
    #[serde(default = "default_debug_iterations")]
    pub fuzz_iterations: u32,
    #[serde(default)]
    pub nargs: Option<u32>,
    #[serde(default)]
    pub callconv: Option<String>,
    #[serde(default)]
    pub log_dir: Option<String>,
    #[serde(default = "default_arch_x64")]
    pub arch: String,
    #[serde(default)]
    pub winafl_dir: Option<String>,
    #[serde(default)]
    pub dynamorio_dir: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinAflFuzzArgs {
    pub input_dir: String,
    pub output_dir: String,
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    pub target_module: String,
    #[serde(default)]
    pub target_method: Option<String>,
    #[serde(default)]
    pub target_offset: Option<String>,
    #[serde(default)]
    pub coverage_modules: Vec<String>,
    #[serde(default = "default_fuzz_iterations")]
    pub fuzz_iterations: u32,
    #[serde(default)]
    pub nargs: Option<u32>,
    #[serde(default)]
    pub callconv: Option<String>,
    #[serde(default = "default_fuzz_duration_secs")]
    pub duration_seconds: u32,
    #[serde(default = "default_winafl_exec_timeout_ms")]
    pub exec_timeout_ms: u32,
    #[serde(default)]
    pub memory_limit_mb: Option<String>,
    #[serde(default)]
    pub dictionary_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_arch_x64")]
    pub arch: String,
    #[serde(default)]
    pub winafl_dir: Option<String>,
    #[serde(default)]
    pub dynamorio_dir: Option<String>,
    #[serde(default = "default_fuzz_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinAflMinimizeArgs {
    pub input_file: String,
    pub output_file: String,
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    pub target_module: String,
    #[serde(default)]
    pub target_method: Option<String>,
    #[serde(default)]
    pub target_offset: Option<String>,
    #[serde(default)]
    pub coverage_modules: Vec<String>,
    #[serde(default)]
    pub nargs: Option<u32>,
    #[serde(default)]
    pub callconv: Option<String>,
    #[serde(default = "default_winafl_exec_timeout_ms")]
    pub exec_timeout_ms: u32,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_arch_x64")]
    pub arch: String,
    #[serde(default)]
    pub winafl_dir: Option<String>,
    #[serde(default)]
    pub dynamorio_dir: Option<String>,
    #[serde(default = "default_fuzz_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AflppInfoArgs {
    #[serde(default)]
    pub aflpp_dir: Option<String>,
    #[serde(default)]
    pub use_wsl: Option<bool>,
    #[serde(default)]
    pub wsl_distro: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AflppShowmapArgs {
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    pub input_file: String,
    #[serde(default)]
    pub output_map: Option<String>,
    #[serde(default)]
    pub qemu_mode: bool,
    #[serde(default)]
    pub non_instrumented: bool,
    #[serde(default = "default_winafl_exec_timeout_ms")]
    pub exec_timeout_ms: u32,
    #[serde(default = "default_showmap_limit")]
    pub limit: usize,
    #[serde(default)]
    pub extra_env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub aflpp_dir: Option<String>,
    #[serde(default)]
    pub use_wsl: Option<bool>,
    #[serde(default)]
    pub wsl_distro: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AflppFuzzArgs {
    pub input_dir: String,
    pub output_dir: String,
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    #[serde(default = "default_fuzz_duration_secs")]
    pub duration_seconds: u32,
    #[serde(default = "default_aflpp_exec_timeout_ms")]
    pub exec_timeout_ms: u32,
    #[serde(default)]
    pub dictionary_path: Option<String>,
    #[serde(default)]
    pub qemu_mode: bool,
    #[serde(default)]
    pub non_instrumented: bool,
    #[serde(default)]
    pub extra_env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub aflpp_dir: Option<String>,
    #[serde(default)]
    pub use_wsl: Option<bool>,
    #[serde(default)]
    pub wsl_distro: Option<String>,
    #[serde(default = "default_fuzz_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AflppMinimizeArgs {
    #[serde(default = "default_tmin")]
    pub mode: String,
    pub input_path: String,
    pub output_path: String,
    pub target_path: String,
    #[serde(default)]
    pub target_args: Vec<String>,
    #[serde(default)]
    pub qemu_mode: bool,
    #[serde(default = "default_winafl_exec_timeout_ms")]
    pub exec_timeout_ms: u32,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub aflpp_dir: Option<String>,
    #[serde(default)]
    pub use_wsl: Option<bool>,
    #[serde(default)]
    pub wsl_distro: Option<String>,
    #[serde(default = "default_fuzz_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeInspectReportArgs {
    pub report_path: String,
    #[serde(default = "default_cape_limit")]
    pub signature_limit: usize,
    #[serde(default = "default_cape_limit")]
    pub process_limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeExtractIocsArgs {
    pub report_path: String,
    #[serde(default = "default_ioc_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeStatusArgs {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeTaskStatusArgs {
    #[serde(default)]
    pub task_id: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeGetReportArgs {
    pub task_id: u64,
    #[serde(default = "default_cape_limit")]
    pub signature_limit: usize,
    #[serde(default = "default_cape_limit")]
    pub process_limit: usize,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeSubmitFileArgs {
    pub file_path: String,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub task_timeout: Option<u32>,
    #[serde(default)]
    pub options: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub memory: bool,
    #[serde(default)]
    pub enforce_timeout: bool,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapeSubmitUrlArgs {
    pub url: String,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub task_timeout: Option<u32>,
    #[serde(default)]
    pub options: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_submit_url_timeout_ms")]
    pub timeout_ms: u32,
}

pub fn winafl_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect WinAFL (`afl-fuzz.exe`, `winafl.dll`, `afl-tmin.exe`) and DynamoRIO (`drrun.exe`) runtime paths and versions.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only WinAFL and DynamoRIO toolchain discovery.",
            limitations: Some("Live execution requires Windows and WinAFL/DynamoRIO binaries."),
            schema: schemars::schema_for!(WinAflInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect_output",
            description: "Parse offline WinAFL `fuzzer_stats`, `plot_data` tail, and paginated `crashes`/`queue`/`hangs` artifacts.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline inspection of an AFL/WinAFL output directory.",
            limitations: Some("Paginated (`limit <= 500`, `plot_tail <= 100`)."),
            schema: schemars::schema_for!(AflInspectOutputArgs).to_value(),
        },
        OperationEntry {
            operation: "debug_target",
            description: "Run a bounded WinAFL dry-run under `drrun.exe -c winafl.dll -debug` and return the generated WinAFL instrumentation log.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes the target binary under DynamoRIO instrumentation and writes a WinAFL debug log.",
            limitations: Some("Specify exactly one of `target_method` or `target_offset`; `fuzz_iterations` bounded to 1..=100."),
            schema: schemars::schema_for!(WinAflDebugTargetArgs).to_value(),
        },
        OperationEntry {
            operation: "fuzz",
            description: "Run a time-bounded WinAFL `afl-fuzz.exe` fuzzing campaign and return parsed `fuzzer_stats` and discovered artifact counts.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes target under WinAFL fuzzing and writes corpus, crashes, hangs, and stats under `output_dir`.",
            limitations: Some("`duration_seconds` 1..=300; refuses non-empty `output_dir` unless `overwrite: true`."),
            schema: schemars::schema_for!(WinAflFuzzArgs).to_value(),
        },
        OperationEntry {
            operation: "minimize",
            description: "Minimize a single WinAFL testcase with `afl-tmin.exe` using DynamoRIO instrumentation.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Runs target repeatedly via `afl-tmin.exe` and writes minimized bytes to `output_file`.",
            limitations: Some("Refuses existing `output_file` unless `overwrite: true`."),
            schema: schemars::schema_for!(WinAflMinimizeArgs).to_value(),
        },
    ]
}

pub fn aflpp_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect AFL++ tools (`afl-fuzz`, `afl-showmap`, `afl-tmin`, `afl-cmin`, `afl-cc`) natively on Linux or via WSL on Windows.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only AFL++ toolchain discovery.",
            limitations: Some("Live execution on Windows bridges to WSL unless a native `aflpp_dir` is provided."),
            schema: schemars::schema_for!(AflppInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect_output",
            description: "Parse offline AFL++ `fuzzer_stats`, `plot_data` tail, and paginated `crashes`/`queue`/`hangs` artifacts (auto-detecting `default/` layout).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline inspection of an AFL++ output directory.",
            limitations: Some("Paginated (`limit <= 500`, `plot_tail <= 100`)."),
            schema: schemars::schema_for!(AflInspectOutputArgs).to_value(),
        },
        OperationEntry {
            operation: "showmap",
            description: "Collect coverage edge tuple IDs and hit counts for one input via `afl-showmap`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes the target binary under `afl-showmap` and optionally writes `output_map`.",
            limitations: Some("Returns up to `limit` tuples (default 200, max 2000)."),
            schema: schemars::schema_for!(AflppShowmapArgs).to_value(),
        },
        OperationEntry {
            operation: "fuzz",
            description: "Run a time-bounded AFL++ `afl-fuzz -V <duration_seconds>` campaign and return parsed `fuzzer_stats` and artifact counts.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes target under `afl-fuzz` and writes queue, crashes, hangs, and stats under `output_dir`.",
            limitations: Some("`duration_seconds` 1..=300; refuses non-empty `output_dir` unless `overwrite: true`."),
            schema: schemars::schema_for!(AflppFuzzArgs).to_value(),
        },
        OperationEntry {
            operation: "minimize",
            description: "Minimize a single testcase (`mode: \"tmin\"` -> `afl-tmin`) or corpus directory (`mode: \"cmin\"` -> `afl-cmin`).",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Runs target repeatedly and writes minimized output to `output_path`.",
            limitations: Some("Refuses existing/non-empty `output_path` unless `overwrite: true`."),
            schema: schemars::schema_for!(AflppMinimizeArgs).to_value(),
        },
    ]
}

pub fn cape_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "inspect_report",
            description: "Summarize a local CAPEv2 `report.json` (Malscore/score, family detection, signatures, process tree, MITRE TTPs, and target hashes).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline inspection of a CAPEv2 JSON report.",
            limitations: Some("Bounded to `signature_limit` and `process_limit` (max 500 each)."),
            schema: schemars::schema_for!(CapeInspectReportArgs).to_value(),
        },
        OperationEntry {
            operation: "extract_iocs",
            description: "Extract deduplicated network, host, and sample IOCs (domains, hosts, IPs, URLs, mutexes, registry keys, dropped hashes, TTPs) from a CAPEv2 `report.json`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline IOC extraction from a CAPEv2 JSON report.",
            limitations: Some("Each IOC category is bounded to `limit` (default 100, max 1000)."),
            schema: schemars::schema_for!(CapeExtractIocsArgs).to_value(),
        },
        OperationEntry {
            operation: "status",
            description: "Query CAPEv2 server status and queue statistics via `/apiv2/cuckoo/status/`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only HTTP/HTTPS GET against configured CAPEv2 instance (`UMBRA_CAPE_URL`).",
            limitations: None,
            schema: schemars::schema_for!(CapeStatusArgs).to_value(),
        },
        OperationEntry {
            operation: "task_status",
            description: "Query CAPEv2 task status by `task_id` (`/apiv2/tasks/view/<id>/`) or `sha256` (`/apiv2/tasks/search/sha256/<hash>/`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only HTTP/HTTPS GET against configured CAPEv2 instance.",
            limitations: Some("Specify exactly one of `task_id` or `sha256`."),
            schema: schemars::schema_for!(CapeTaskStatusArgs).to_value(),
        },
        OperationEntry {
            operation: "get_report",
            description: "Fetch a completed CAPEv2 task JSON report (`/apiv2/tasks/get/report/<task_id>/json/`) and return a bounded summary.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only HTTP/HTTPS GET against configured CAPEv2 instance.",
            limitations: Some("Report download capped at 32 MiB; signatures and processes bounded to 500."),
            schema: schemars::schema_for!(CapeGetReportArgs).to_value(),
        },
        OperationEntry {
            operation: "submit_file",
            description: "Upload a sample file to CAPEv2 (`/apiv2/tasks/create/file/`) for dynamic sandbox analysis.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Submits sample binary to configured CAPEv2 server and schedules sandbox execution.",
            limitations: Some("Requires configured CAPEv2 endpoint (`base_url` or `UMBRA_CAPE_URL`)."),
            schema: schemars::schema_for!(CapeSubmitFileArgs).to_value(),
        },
        OperationEntry {
            operation: "submit_url",
            description: "Submit a URL to CAPEv2 (`/apiv2/tasks/create/url/`) for dynamic sandbox analysis.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Submits target URL to configured CAPEv2 server and schedules sandbox execution.",
            limitations: Some("Requires configured CAPEv2 endpoint (`base_url` or `UMBRA_CAPE_URL`)."),
            schema: schemars::schema_for!(CapeSubmitUrlArgs).to_value(),
        },
    ]
}
