use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub const DEFAULT_TIMEOUT_MS: u32 = 60_000;
pub const MAX_TIMEOUT_MS: u32 = 600_000;
pub const DEFAULT_VOLATILITY_TIMEOUT_MS: u32 = 120_000;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 1_000;
pub const DEFAULT_VFS_LIMIT: usize = 200;
pub const MAX_VFS_LIMIT: usize = 2_000;
pub const MAX_READ_BYTES: usize = 65_536;
pub const DEFAULT_VFS_READ_BYTES: usize = 8_192;
pub const DEFAULT_VOLATILITY_LIMIT: usize = 100;
pub const MAX_VOLATILITY_LIMIT: usize = 500;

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

fn default_volatility_timeout_ms() -> u32 {
    DEFAULT_VOLATILITY_TIMEOUT_MS
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_vfs_limit() -> usize {
    DEFAULT_VFS_LIMIT
}

fn default_vfs_read_size() -> usize {
    DEFAULT_VFS_READ_BYTES
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_utf8() -> String {
    "utf8".to_string()
}

fn default_all() -> String {
    "all".to_string()
}

fn default_volatility_limit() -> usize {
    DEFAULT_VOLATILITY_LIMIT
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemProcFsInfoArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemProcFsProcessesArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub include_terminated: bool,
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
pub struct MemProcFsModulesArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub pid: Option<u32>,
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
pub struct MemProcFsReadMemoryArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    pub address: Address,
    pub size: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemProcFsVfsListArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default = "default_root_path")]
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_vfs_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemProcFsVfsReadArgs {
    #[serde(default)]
    pub dump_path: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_vfs_read_size")]
    pub size: usize,
    #[serde(default = "default_utf8")]
    pub encoding: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolatilityInfoArgs {
    #[serde(default)]
    pub symbol_dirs: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolatilityPluginsArgs {
    #[serde(default = "default_all")]
    pub os_filter: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_volatility_limit")]
    pub limit: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolatilityRunPluginArgs {
    pub image_path: String,
    pub plugin: String,
    #[serde(default)]
    pub plugin_args: BTreeMap<String, Value>,
    #[serde(default)]
    pub symbol_dirs: Vec<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_volatility_limit")]
    pub limit: usize,
    #[serde(default = "default_volatility_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub python_path: Option<String>,
}

pub fn memprocfs_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect MemProcFS library metadata or open a memory dump / LeechCore device read-only to report memory model, OS detection, max physical address, and process count.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries MemProcFS runtime metadata or opens a memory source read-only without modifying target memory.",
            limitations: Some("Requires memprocfs Python package (`UMBRA_MEMPROCFS_PYTHON` or uv memprocfs). Raw non-OS dumps fall back to physical LeechCore inspection when >= 32 MiB."),
            schema: schemars::schema_for!(MemProcFsInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "processes",
            description: "List processes recovered by MemProcFS from a memory dump or device (`PID`, `PPID`, name, state, DTB, PEB, path).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads MemProcFS process structures from a memory image or acquisition device.",
            limitations: Some("Paginated by offset and limit (default 100, max 1000 processes)."),
            schema: schemars::schema_for!(MemProcFsProcessesArgs).to_value(),
        },
        OperationEntry {
            operation: "modules",
            description: "List loaded modules (`base`, `size`, `name`, `path`) for a specific PID or kernel (`pid` omitted) via MemProcFS.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads module tables from a memory dump or acquisition device via MemProcFS.",
            limitations: Some("Paginated by offset and limit (default 100, max 1000 modules)."),
            schema: schemars::schema_for!(MemProcFsModulesArgs).to_value(),
        },
        OperationEntry {
            operation: "read_memory",
            description: "Read physical memory (`pid` omitted) or a process's virtual address space (`pid` set) from a memory image or device via MemProcFS/LeechCore.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads bounded memory bytes (max 64 KiB) from a dump or physical acquisition device.",
            limitations: Some("Maximum size is 65536 bytes per call."),
            schema: schemars::schema_for!(MemProcFsReadMemoryArgs).to_value(),
        },
        OperationEntry {
            operation: "vfs_list",
            description: "List files and directories inside the MemProcFS virtual forensic filesystem (`/` root, `/sys`, `/name`, `/pid`, `/forensic`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Lists MemProcFS virtual filesystem entries read-only.",
            limitations: Some("Paginated by offset and limit (default 200, max 2000 entries)."),
            schema: schemars::schema_for!(MemProcFsVfsListArgs).to_value(),
        },
        OperationEntry {
            operation: "vfs_read",
            description: "Read a file inside the MemProcFS virtual forensic filesystem (e.g. `/sys/version.txt`, `/forensic/...`, process files).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Reads bounded bytes from the MemProcFS virtual filesystem.",
            limitations: Some("Maximum size is 65536 bytes per call."),
            schema: schemars::schema_for!(MemProcFsVfsReadArgs).to_value(),
        },
    ]
}

pub fn volatility_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Check Volatility 3 version, discovered plugin count, and configured symbol directories.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Initializes Volatility 3 framework plugin discovery without reading any memory dump.",
            limitations: Some("Requires volatility3 Python package (`UMBRA_VOLATILITY_PYTHON` or uv volatility3)."),
            schema: schemars::schema_for!(VolatilityInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "plugins",
            description: "List and search available Volatility 3 plugins filtered by OS (`all`, `windows`, `linux`, `mac`, `other`) or query keyword.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Queries Volatility 3 plugin registrations and docstrings read-only.",
            limitations: Some("Paginated by offset and limit (default 100, max 500 plugins)."),
            schema: schemars::schema_for!(VolatilityPluginsArgs).to_value(),
        },
        OperationEntry {
            operation: "run_plugin",
            description: "Execute a Volatility 3 forensic plugin (e.g. `banners.Banners`, `windows.pslist.PsList`, `windows.malfind.Malfind`) against a memory image read-only and return structured TreeGrid rows.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Analyzes image_path with Volatility 3 and returns paginated plugin output without writing extracted artifacts to disk.",
            limitations: Some("Rejects file-writing plugin_args (dump, output, output_dir, save); OS plugins require matching ISF symbol tables."),
            schema: schemars::schema_for!(VolatilityRunPluginArgs).to_value(),
        },
    ]
}
