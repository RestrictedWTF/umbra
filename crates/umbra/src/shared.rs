use crate::session::SessionManager;
use crate::ttd_manager::TtdManager;
use common::{DebugError, Result};
use disassembler::{decode_instructions, Arch};
use models::{EtwResult, TtdOpenResult, TtdSeekResult, TypeInfo};
use serde_json::{json, Value};

pub(crate) fn serialize<T: serde::Serialize>(value: T) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

pub(crate) fn error_code(error: &DebugError) -> &'static str {
    match error {
        DebugError::InvalidParameter { .. } => "INVALID_ARGUMENT",
        DebugError::SessionNotFound { .. } => "SESSION_NOT_FOUND",
        DebugError::NotAttached => "NOT_ATTACHED",
        DebugError::Timeout => "TIMEOUT",
        DebugError::NotSupported { .. } => "NOT_SUPPORTED",
        DebugError::Target { .. } => "TARGET_ERROR",
        _ => "DEBUGGER_ERROR",
    }
}

pub(crate) fn to_call_tool_result(result: Result<Value>) -> rmcp::model::CallToolResult {
    match result {
        Ok(value) => rmcp::model::CallToolResult::structured(value),
        Err(error) => rmcp::model::CallToolResult::structured_error(json!({
            "error": {
                "code": error_code(&error),
                "message": error.to_string(),
            }
        })),
    }
}

pub(crate) async fn etw_start(
    manager: &SessionManager,
    session_id: &str,
    provider_name: &str,
) -> Result<String> {
    manager.etw_start(session_id, provider_name).await
}

pub(crate) async fn etw_stop(manager: &SessionManager, session_id: &str) -> Result<String> {
    manager.etw_stop(session_id).await
}

pub(crate) async fn etw_events(
    manager: &SessionManager,
    session_id: &str,
    limit: Option<usize>,
) -> Result<EtwResult> {
    manager.etw_events(session_id, limit).await
}

pub(crate) async fn ttd_open(
    manager: &TtdManager,
    trace_path: &str,
    session_id: Option<String>,
) -> Result<TtdOpenResult> {
    manager.open(trace_path, session_id).await
}

pub(crate) async fn ttd_seek(
    manager: &TtdManager,
    session_id: &str,
    sequence: u64,
    step: u64,
) -> Result<TtdSeekResult> {
    manager.seek(session_id, sequence, step).await
}

pub(crate) async fn ttd_close(manager: &TtdManager, session_id: &str) -> Result<String> {
    manager.close(session_id).await
}

pub(crate) fn pdb_resolve_type(pdb_path: &str, type_name: &str) -> Result<TypeInfo> {
    symbols::resolve_type_from_pdb(pdb_path, type_name)
}

pub(crate) fn pdb_list_types(pdb_path: &str) -> Result<Vec<String>> {
    symbols::list_types_in_pdb(pdb_path)
}

pub(crate) fn zydis_disassemble(bytes: &[u8], address: u64, arch: &str) -> Result<Value> {
    if bytes.is_empty() || bytes.len() > 65_536 {
        return Err(DebugError::InvalidParameter {
            message: "bytes must contain between 1 and 65536 bytes".into(),
        });
    }
    let mode = match arch.trim().to_ascii_lowercase().as_str() {
        "x86" | "i386" | "32" => Arch::X86,
        "x64" | "amd64" | "x86_64" | "64" => Arch::X64,
        _ => {
            return Err(DebugError::InvalidParameter {
                message: "arch must be 'x86' or 'x64'".into(),
            })
        }
    };
    let instructions = decode_instructions(bytes, address, mode);
    Ok(json!({
        "address": format!("0x{address:x}"),
        "arch": match mode {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
        },
        "instructions": instructions,
    }))
}
