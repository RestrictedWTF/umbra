use models::Address;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_PAGE_LIMIT: usize = 100;
pub const MAX_PAGE_LIMIT: usize = 500;
pub const MAX_READ_BYTES: usize = 65_536;
pub const DEFAULT_EVENT_LIMIT: usize = 100;
pub const MAX_EVENT_LIMIT: usize = 1_000;
pub const MAX_SCRIPT_BYTES: usize = 512 * 1024;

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

fn default_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_event_limit() -> usize {
    DEFAULT_EVENT_LIMIT
}

fn default_paused() -> bool {
    true
}

fn default_protection() -> String {
    "---".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaProcessesArgs {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaSpawnArgs {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_paused")]
    pub paused: bool,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaAttachArgs {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaEmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaDetachArgs {
    #[serde(default)]
    pub kill: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaModuleQueryArgs {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaModuleSymbolsArgs {
    pub module_name: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaRangesArgs {
    #[serde(default = "default_protection")]
    pub protection: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaReadBytesArgs {
    pub address: Address,
    pub size: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaLoadScriptArgs {
    pub source: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaRpcCallArgs {
    pub method: String,
    #[serde(default)]
    pub args: Vec<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaEventsArgs {
    #[serde(default = "default_event_limit")]
    pub limit: usize,
}

pub fn entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "processes",
            description: "Enumerate running processes visible to the local Frida device without opening a session.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local device process enumeration via Frida.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(FridaProcessesArgs).to_value(),
        },
        OperationEntry {
            operation: "spawn",
            description: "Spawn an executable under Frida instrumentation (paused at startup by default) and return a session_id.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Creates a live target process and attaches an isolated Frida instrumentation worker.",
            limitations: Some("Use instrumentation.frida.resume to continue execution when spawned paused."),
            schema: schemars::schema_for!(FridaSpawnArgs).to_value(),
        },
        OperationEntry {
            operation: "attach",
            description: "Attach Frida instrumentation to a running process by pid or process_name.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Attaches an isolated Frida instrumentation worker to the selected live process.",
            limitations: Some("Provide exactly one of pid or process_name."),
            schema: schemars::schema_for!(FridaAttachArgs).to_value(),
        },
        OperationEntry {
            operation: "resume",
            description: "Resume a target spawned paused under Frida.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Resumes execution of the spawned target process.",
            limitations: None,
            schema: schemars::schema_for!(FridaEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "detach",
            description: "Detach the Frida session, unload active scripts, and close the worker (optionally killing a disposable spawned target).",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Destroys Frida session state and terminates the worker process.",
            limitations: None,
            schema: schemars::schema_for!(FridaDetachArgs).to_value(),
        },
        OperationEntry {
            operation: "modules",
            description: "List loaded modules in an active Frida session with base address, size, and path.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only module enumeration via Umbra's fixed internal inspector agent.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(FridaModuleQueryArgs).to_value(),
        },
        OperationEntry {
            operation: "exports",
            description: "Enumerate exports for a named module in an active Frida session.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only export enumeration via Umbra's fixed internal inspector agent.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(FridaModuleSymbolsArgs).to_value(),
        },
        OperationEntry {
            operation: "imports",
            description: "Enumerate imports for a named module in an active Frida session.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only import enumeration via Umbra's fixed internal inspector agent.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(FridaModuleSymbolsArgs).to_value(),
        },
        OperationEntry {
            operation: "ranges",
            description: "Enumerate virtual memory ranges matching a Frida protection string (e.g., '---', 'r-x', 'rw-').",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only virtual memory map enumeration via Umbra's fixed internal inspector agent.",
            limitations: Some("Paginated (default limit 100, max 500)."),
            schema: schemars::schema_for!(FridaRangesArgs).to_value(),
        },
        OperationEntry {
            operation: "read_bytes",
            description: "Read raw live memory bytes from an active Frida session at the specified virtual address.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only live process memory inspection.",
            limitations: Some("Transfers are capped at 65536 bytes."),
            schema: schemars::schema_for!(FridaReadBytesArgs).to_value(),
        },
        OperationEntry {
            operation: "load_script",
            description: "Compile and load a JavaScript instrumentation script into the target session, buffering send() events.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Injects and runs user-supplied Frida JS hooks/probes in the live target.",
            limitations: Some("Source capped at 524288 bytes; event ring buffer holds 4096 messages."),
            schema: schemars::schema_for!(FridaLoadScriptArgs).to_value(),
        },
        OperationEntry {
            operation: "unload_script",
            description: "Unload the currently active user Frida script from the session.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Removes active user hooks/scripts from the target session.",
            limitations: None,
            schema: schemars::schema_for!(FridaEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "rpc_call",
            description: "Invoke an exported rpc.exports method on the loaded Frida user script.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Executes an exported JavaScript RPC function in the instrumented target.",
            limitations: Some("Requires an active script loaded with load_script."),
            schema: schemars::schema_for!(FridaRpcCallArgs).to_value(),
        },
        OperationEntry {
            operation: "events",
            description: "Drain buffered send()/log/detach messages from the Frida instrumentation session.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Removes returned events from the worker's bounded buffer (reports dropped_events and truncated).",
            limitations: Some("Drains up to 100 events by default (max 1000, 1 MiB budget)."),
            schema: schemars::schema_for!(FridaEventsArgs).to_value(),
        },
    ]
}
