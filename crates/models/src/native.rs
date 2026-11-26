use crate::Address;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn default_timeout() -> u32 {
    5_000
}
fn default_results() -> u32 {
    256
}
fn default_pass_count() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepMode {
    Into,
    Over,
    Out,
    Branch,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointKind {
    #[default]
    Code,
    Write,
    ReadWrite,
    Execute,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionExecution {
    Break,
    SecondChance,
    Output,
    Ignore,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionContinuation {
    Handled,
    NotHandled,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BreakpointCondition {
    pub register: String,
    pub equals: Address,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeOperation {
    Status {},
    LastEvent {},
    ExceptionFilters {},
    ExceptionFilterSet {
        code: u32,
        execution: ExceptionExecution,
        continuation: ExceptionContinuation,
    },
    Launch {
        command_line: String,
        directory: Option<String>,
    },
    Terminate {},
    Step {
        mode: StepMode,
        #[serde(default = "default_timeout")]
        timeout_ms: u32,
    },
    RunUntil {
        address: Address,
        #[serde(default = "default_timeout")]
        timeout_ms: u32,
    },
    RegisterWrite {
        name: String,
        value: Address,
    },
    ThreadSelect {
        tid: u32,
    },
    ProcessSelect {
        pid: u32,
    },
    MemoryQuery {
        address: Address,
    },
    MemorySearch {
        address: Address,
        size: u32,
        pattern: Vec<u8>,
        #[serde(default = "default_results")]
        max_results: u32,
    },
    MemoryExport {
        address: Address,
        size: u32,
        path: String,
    },
    DumpWrite {
        path: String,
        #[serde(default)]
        full: bool,
    },
    SymbolsReload {
        #[serde(default)]
        module: String,
    },
    SymbolsPath {
        path: Option<String>,
    },
    SymbolAt {
        address: Address,
    },
    BreakpointCreate {
        address: Option<Address>,
        expression: Option<String>,
        #[serde(default)]
        kind: BreakpointKind,
        data_size: Option<u32>,
        #[serde(default = "default_pass_count")]
        pass_count: u32,
        #[serde(default)]
        one_shot: bool,
        condition: Option<BreakpointCondition>,
    },
    BreakpointUpdate {
        id: u32,
        enabled: Option<bool>,
        pass_count: Option<u32>,
    },
}
