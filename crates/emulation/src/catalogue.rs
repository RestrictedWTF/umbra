use models::{bytes_flexible, Address};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_RUN_TIMEOUT_MS: u32 = 5_000;
pub const MAX_RUN_TIMEOUT_MS: u32 = 60_000;
pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 10_000;
pub const MAX_INSTRUCTIONS_LIMIT: u64 = 1_000_000;
pub const DEFAULT_TRACE_LIMIT: usize = 256;
pub const MAX_TRACE_LIMIT: usize = 4_096;
pub const MAX_WRITE_BYTES: usize = 1024 * 1024;
pub const MAX_READ_BYTES: usize = 65_536;
pub const MAX_REGION_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_SPEAKEASY_TIMEOUT_MS: u32 = 45_000;
pub const DEFAULT_MAX_API_COUNT: usize = 2_000;
pub const MAX_API_COUNT_LIMIT: usize = 20_000;
pub const DEFAULT_SPEAKEASY_RUN_SECS: u32 = 15;
pub const MAX_SPEAKEASY_RUN_SECS: u32 = 120;
pub const DEFAULT_SPEAKEASY_TRACE: usize = 200;
pub const MAX_SPEAKEASY_TRACE: usize = 2_000;
pub const MAX_EXPORTS_LIMIT: usize = 64;
pub const MAX_ANGR_STEPS: usize = 10_000;
pub const MAX_ANGR_ACTIVE: usize = 512;
pub const MAX_TRITON_INSTRUCTIONS: usize = 10_000;
pub const MAX_QILING_INSTRUCTIONS: u64 = 2_000_000;
pub const DEFAULT_ANGR_TIMEOUT_MS: u32 = 60_000;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnicornArch {
    X86,
    X64,
    Arm,
    ArmThumb,
    Arm64,
    Mips32,
    Mips64,
    Riscv32,
    Riscv64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotAction {
    Save,
    Restore,
    List,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpeakeasyArch {
    X86,
    X64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TritonArch {
    X86,
    X64,
    Arm32,
    Arm64,
    Rv32,
    Rv64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QilingArch {
    X86,
    X64,
    Arm,
    Arm64,
    Mips,
    Riscv32,
    Riscv64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QilingOs {
    Linux,
    Windows,
    Macos,
    Freebsd,
    Dos,
    Uefi,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolicMemorySpec {
    pub address: Address,
    pub size: usize,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaintMemorySpec {
    pub address: Address,
    pub size: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryPatchSpec {
    pub address: Address,
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetRegisterSpec {
    pub name: String,
    pub value: Address,
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Hex(String),
    Bytes(Vec<u8>),
}

fn opt_bytes_flexible<'de, D>(d: D) -> std::result::Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(d)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(val) => bytes_flexible(val)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn default_endianness() -> Endianness {
    Endianness::Little
}

fn default_true() -> bool {
    true
}

fn default_permissions() -> String {
    "rwx".to_string()
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_run_timeout_ms() -> u32 {
    DEFAULT_RUN_TIMEOUT_MS
}

fn default_max_instructions() -> u64 {
    DEFAULT_MAX_INSTRUCTIONS
}

fn default_step_count() -> u64 {
    1
}

fn default_trace_limit() -> usize {
    DEFAULT_TRACE_LIMIT
}

fn default_speakeasy_timeout_ms() -> u32 {
    DEFAULT_SPEAKEASY_TIMEOUT_MS
}

fn default_max_api_count() -> usize {
    DEFAULT_MAX_API_COUNT
}

fn default_speakeasy_run_secs() -> u32 {
    DEFAULT_SPEAKEASY_RUN_SECS
}

fn default_speakeasy_trace() -> usize {
    DEFAULT_SPEAKEASY_TRACE
}

fn default_angr_timeout_ms() -> u32 {
    DEFAULT_ANGR_TIMEOUT_MS
}

fn default_angr_steps() -> usize {
    500
}

fn default_angr_active() -> usize {
    64
}

fn default_angr_limit() -> usize {
    100
}

fn default_triton_base() -> Address {
    Address(0x10_000)
}

fn default_triton_max_insns() -> usize {
    256
}

fn default_qiling_binary_insns() -> u64 {
    100_000
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornCreateArgs {
    pub arch: UnicornArch,
    #[serde(default = "default_endianness")]
    pub endianness: Endianness,
    #[serde(default = "default_true")]
    pub map_stack: bool,
    #[serde(default)]
    pub stack_address: Option<Address>,
    #[serde(default)]
    pub stack_size: Option<u64>,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornEmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornMapMemoryArgs {
    pub address: Address,
    pub size: u64,
    #[serde(default = "default_permissions")]
    pub permissions: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornUnmapMemoryArgs {
    pub address: Address,
    pub size: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornLoadBinaryArgs {
    pub path: String,
    #[serde(default)]
    pub module_base: Option<Address>,
    #[serde(default = "default_true")]
    pub set_pc: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornWriteMemoryArgs {
    pub address: Address,
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornReadMemoryArgs {
    pub address: Address,
    pub size: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornGetRegistersArgs {
    #[serde(default)]
    pub names: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornSetRegistersArgs {
    pub registers: BTreeMap<String, Address>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornRunArgs {
    #[serde(default)]
    pub start_address: Option<Address>,
    #[serde(default)]
    pub until_address: Option<Address>,
    #[serde(default)]
    pub stop_addresses: Vec<Address>,
    #[serde(default = "default_max_instructions")]
    pub max_instructions: u64,
    #[serde(default = "default_run_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub trace_instructions: bool,
    #[serde(default)]
    pub trace_memory: bool,
    #[serde(default = "default_trace_limit")]
    pub max_trace: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornStepArgs {
    #[serde(default = "default_step_count")]
    pub count: u64,
    #[serde(default)]
    pub trace_memory: bool,
    #[serde(default = "default_trace_limit")]
    pub max_trace: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnicornSnapshotArgs {
    pub action: SnapshotAction,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpeakeasyPeArgs {
    pub path: String,
    #[serde(default = "default_true")]
    pub run_exports: bool,
    #[serde(default)]
    pub export_names: Vec<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default = "default_max_api_count")]
    pub max_api_count: usize,
    #[serde(default = "default_speakeasy_run_secs")]
    pub emulation_timeout_secs: u32,
    #[serde(default = "default_speakeasy_trace")]
    pub max_trace_entries: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_speakeasy_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpeakeasyShellcodeArgs {
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub path: Option<String>,
    pub arch: SpeakeasyArch,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_max_api_count")]
    pub max_api_count: usize,
    #[serde(default = "default_speakeasy_run_secs")]
    pub emulation_timeout_secs: u32,
    #[serde(default = "default_speakeasy_trace")]
    pub max_trace_entries: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_speakeasy_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AngrCfgArgs {
    pub path: String,
    #[serde(default)]
    pub base_address: Option<Address>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_angr_limit")]
    pub limit: usize,
    #[serde(default)]
    pub function_address: Option<Address>,
    #[serde(default)]
    pub include_edges: bool,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_angr_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AngrSolvePathArgs {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub base_address: Option<Address>,
    #[serde(default)]
    pub start_address: Option<Address>,
    pub find_addresses: Vec<Address>,
    #[serde(default)]
    pub avoid_addresses: Vec<Address>,
    #[serde(default)]
    pub stdin_len: Option<usize>,
    #[serde(default)]
    pub argv_lens: Vec<usize>,
    #[serde(default)]
    pub symbolic_registers: Vec<String>,
    #[serde(default)]
    pub symbolic_memory: Vec<SymbolicMemorySpec>,
    #[serde(default)]
    pub initial_registers: BTreeMap<String, Address>,
    #[serde(default)]
    pub printable_ascii: bool,
    #[serde(default = "default_angr_steps")]
    pub max_steps: usize,
    #[serde(default = "default_angr_active")]
    pub max_active: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_angr_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AngrDisassembleBlockArgs {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub base_address: Option<Address>,
    pub address: Address,
    #[serde(default)]
    pub num_inst: Option<usize>,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonTaintTraceArgs {
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub path: Option<String>,
    pub arch: TritonArch,
    #[serde(default = "default_triton_base")]
    pub base_address: Address,
    #[serde(default)]
    pub start_address: Option<Address>,
    #[serde(default)]
    pub until_address: Option<Address>,
    #[serde(default = "default_triton_max_insns")]
    pub max_instructions: usize,
    #[serde(default)]
    pub tainted_registers: Vec<String>,
    #[serde(default)]
    pub tainted_memory: Vec<TaintMemorySpec>,
    #[serde(default)]
    pub initial_registers: BTreeMap<String, Address>,
    #[serde(default)]
    pub initial_memory: Vec<MemoryPatchSpec>,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonSolveConstraintsArgs {
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub path: Option<String>,
    pub arch: TritonArch,
    #[serde(default = "default_triton_base")]
    pub base_address: Address,
    #[serde(default)]
    pub start_address: Option<Address>,
    #[serde(default)]
    pub until_address: Option<Address>,
    #[serde(default = "default_triton_max_insns")]
    pub max_instructions: usize,
    #[serde(default)]
    pub symbolic_registers: Vec<String>,
    #[serde(default)]
    pub symbolic_memory: Vec<SymbolicMemorySpec>,
    #[serde(default)]
    pub initial_registers: BTreeMap<String, Address>,
    #[serde(default)]
    pub initial_memory: Vec<MemoryPatchSpec>,
    #[serde(default)]
    pub target_register: Option<TargetRegisterSpec>,
    #[serde(default)]
    pub target_memory: Option<MemoryPatchSpec>,
    #[serde(default)]
    pub printable_ascii: bool,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QilingShellcodeArgs {
    #[serde(default, deserialize_with = "opt_bytes_flexible")]
    #[schemars(with = "Option<BytesInput>")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub path: Option<String>,
    pub arch: QilingArch,
    pub ostype: QilingOs,
    #[serde(default)]
    pub rootfs: Option<String>,
    #[serde(default = "default_max_instructions")]
    pub max_instructions: u64,
    #[serde(default = "default_speakeasy_run_secs")]
    pub emulation_timeout_secs: u32,
    #[serde(default = "default_speakeasy_trace")]
    pub max_trace_entries: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_speakeasy_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QilingBinaryArgs {
    pub path: String,
    #[serde(default)]
    pub rootfs: Option<String>,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_qiling_binary_insns")]
    pub max_instructions: u64,
    #[serde(default = "default_speakeasy_run_secs")]
    pub emulation_timeout_secs: u32,
    #[serde(default = "default_speakeasy_trace")]
    pub max_trace_entries: usize,
    #[serde(default)]
    pub python_executable: Option<PathBuf>,
    #[serde(default = "default_speakeasy_timeout_ms")]
    pub timeout_ms: u32,
}

pub fn unicorn_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "create",
            description: "Create an isolated Unicorn CPU emulation session for x86, x64, ARM, ARM Thumb, ARM64, MIPS, or RISC-V.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Starts a sandboxed Unicorn worker process and returns a session_id.",
            limitations: Some("Maximum 16 concurrent Unicorn emulation sessions."),
            schema: schemars::schema_for!(UnicornCreateArgs).to_value(),
        },
        OperationEntry {
            operation: "close",
            description: "Close an active Unicorn emulation session and release its worker process.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Destroys guest memory, snapshots, and worker state.",
            limitations: None,
            schema: schemars::schema_for!(UnicornEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "map_memory",
            description: "Map a page-aligned virtual memory region inside the Unicorn sandbox.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Allocates guest memory in the isolated emulator instance.",
            limitations: Some("Address and size must be 4096-byte aligned; max 64 MiB per region and 256 MiB total."),
            schema: schemars::schema_for!(UnicornMapMemoryArgs).to_value(),
        },
        OperationEntry {
            operation: "unmap_memory",
            description: "Unmap a mapped virtual memory region inside the Unicorn sandbox.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Frees guest memory in the isolated emulator instance.",
            limitations: Some("Address and size must be 4096-byte aligned."),
            schema: schemars::schema_for!(UnicornUnmapMemoryArgs).to_value(),
        },
        OperationEntry {
            operation: "load_binary",
            description: "Parse a PE, ELF, or Mach-O binary, map its coalesced sections in Unicorn, copy file-backed bytes, and optionally set PC.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Maps guest image segments and updates PC if set_pc is true.",
            limitations: Some("Binary file size is capped at 64 MiB."),
            schema: schemars::schema_for!(UnicornLoadBinaryArgs).to_value(),
        },
        OperationEntry {
            operation: "write_memory",
            description: "Write bytes (hex string or byte array) into mapped Unicorn guest memory.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes bytes to mapped guest memory without touching host processes.",
            limitations: Some("Transfers are capped at 1 MiB."),
            schema: schemars::schema_for!(UnicornWriteMemoryArgs).to_value(),
        },
        OperationEntry {
            operation: "read_memory",
            description: "Read raw bytes from mapped Unicorn guest memory.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only guest memory inspection.",
            limitations: Some("Transfers are capped at 65536 bytes."),
            schema: schemars::schema_for!(UnicornReadMemoryArgs).to_value(),
        },
        OperationEntry {
            operation: "regions",
            description: "List mapped memory regions and permissions in the Unicorn sandbox.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only guest memory map query.",
            limitations: None,
            schema: schemars::schema_for!(UnicornEmptyArgs).to_value(),
        },
        OperationEntry {
            operation: "get_registers",
            description: "Read general-purpose, stack, and instruction pointer registers from the Unicorn CPU state.",
            session_required: true,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only emulator register query.",
            limitations: None,
            schema: schemars::schema_for!(UnicornGetRegistersArgs).to_value(),
        },
        OperationEntry {
            operation: "set_registers",
            description: "Write named registers in the Unicorn CPU state.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Mutates emulator register state.",
            limitations: None,
            schema: schemars::schema_for!(UnicornSetRegistersArgs).to_value(),
        },
        OperationEntry {
            operation: "run",
            description: "Execute instructions in the Unicorn sandbox up to until_address, stop_addresses, max_instructions, timeout_ms, or fault.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Runs emulated guest code in isolation and updates registers, memory, and optional traces.",
            limitations: Some("Bounded by max_instructions (default 10000, max 1000000), timeout_ms (default 5000, max 60000), and max_trace (max 4096)."),
            schema: schemars::schema_for!(UnicornRunArgs).to_value(),
        },
        OperationEntry {
            operation: "step",
            description: "Single-step 1 to 1000 instructions in the Unicorn sandbox with instruction and optional memory trace output.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Advances emulated guest execution and returns updated registers and trace.",
            limitations: Some("Count must be between 1 and 1000."),
            schema: schemars::schema_for!(UnicornStepArgs).to_value(),
        },
        OperationEntry {
            operation: "snapshot",
            description: "Save, restore, list, or delete named Unicorn CPU + mapped memory snapshots.",
            session_required: true,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Captures or restores full CPU context and mapped guest memory.",
            limitations: Some("Up to 8 snapshots and 256 MiB total snapshot memory per session."),
            schema: schemars::schema_for!(UnicornSnapshotArgs).to_value(),
        },
    ]
}

pub fn speakeasy_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "emulate_pe",
            description: "Emulate a Windows PE executable, DLL, or driver in a stateless Mandiant Speakeasy OS sandbox and collect bounded API, file, registry, network, and allocation events.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Spawns a disposable headless Speakeasy worker to emulate OS APIs without executing the target natively.",
            limitations: Some("Bounded by max_api_count (max 20000), emulation_timeout_secs (max 120), and max_trace_entries (max 2000)."),
            schema: schemars::schema_for!(SpeakeasyPeArgs).to_value(),
        },
        OperationEntry {
            operation: "emulate_shellcode",
            description: "Emulate raw x86 or x64 Windows shellcode (from hex/bytes or a binary file) in a stateless Speakeasy sandbox with API hooking.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Spawns a disposable headless Speakeasy worker to emulate shellcode API calls.",
            limitations: Some("Provide exactly one of bytes (max 1 MiB) or path (max 1 MiB); bounded by max_api_count and max_trace_entries."),
            schema: schemars::schema_for!(SpeakeasyShellcodeArgs).to_value(),
        },
    ]
}

pub fn angr_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "cfg",
            description: "Recover a normalized static CFGFast control-flow graph for a PE, ELF, or Mach-O binary using angr.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs headless angr CFGFast analysis in a disposable Python worker without native execution.",
            limitations: Some("Paginated (default limit 100, max 500 functions); edge lists capped at 500 per function."),
            schema: schemars::schema_for!(AngrCfgArgs).to_value(),
        },
        OperationEntry {
            operation: "solve_path",
            description: "Symbolically explore paths with angr + Z3 to find concrete inputs (stdin, argv, registers, or memory) reaching find_addresses while avoiding avoid_addresses.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs bounded headless symbolic execution in a disposable angr worker.",
            limitations: Some("Bounded by max_steps (max 10000), max_active (max 512), and timeout_ms."),
            schema: schemars::schema_for!(AngrSolvePathArgs).to_value(),
        },
        OperationEntry {
            operation: "disassemble_block",
            description: "Lift and disassemble one basic block from a binary or byte blob via angr Capstone and PyVEX IR.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs read-only block lifting and disassembly in an isolated angr worker.",
            limitations: Some("VEX IR statements are capped at 256 per block."),
            schema: schemars::schema_for!(AngrDisassembleBlockArgs).to_value(),
        },
    ]
}

pub fn triton_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "taint_trace",
            description: "Propagate dynamic data taint across x86, x64, ARM32, ARM64, or RISC-V machine code in Triton and report tainted registers and per-instruction status.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs bounded instruction-level taint analysis in an isolated Triton worker.",
            limitations: Some("Bounded by max_instructions (default 256, max 10000); trace entries capped at 512."),
            schema: schemars::schema_for!(TritonTaintTraceArgs).to_value(),
        },
        OperationEntry {
            operation: "solve_constraints",
            description: "Lift Triton symbolic expressions over concrete/symbolic instructions and solve target register or memory constraints with Z3.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs bounded symbolic execution and constraint solving in an isolated Triton worker.",
            limitations: Some("Bounded by max_instructions (default 256, max 10000); requires target_register or target_memory."),
            schema: schemars::schema_for!(TritonSolveConstraintsArgs).to_value(),
        },
    ]
}

pub fn qiling_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "emulate_shellcode",
            description: "Emulate raw shellcode for x86, x64, ARM, ARM64, MIPS, or RISC-V across Linux, Windows, macOS, FreeBSD, DOS, or UEFI using Qiling.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Spawns an isolated Qiling worker with an ephemeral sandbox rootfs unless rootfs is provided.",
            limitations: Some("Bounded by max_instructions (max 1000000), emulation_timeout_secs, and max_trace_entries."),
            schema: schemars::schema_for!(QilingShellcodeArgs).to_value(),
        },
        OperationEntry {
            operation: "emulate_binary",
            description: "Emulate an executable binary inside a bounded Qiling multi-OS sandbox.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Spawns an isolated Qiling worker against rootfs or a temporary sandbox directory.",
            limitations: Some("Complex dynamically linked binaries require a matching target rootfs path."),
            schema: schemars::schema_for!(QilingBinaryArgs).to_value(),
        },
    ]
}
