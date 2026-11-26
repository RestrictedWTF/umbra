mod handlers;
#[cfg(windows)]
mod registry_isolation;

use handlers::{dispatch, HostError, HostState};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn emit(line: Value) -> bool {
    let mut out = io::stdout().lock();
    if serde_json::to_writer(&mut out, &line).is_err() {
        return false;
    }
    if out.write_all(b"\n").is_err() {
        return false;
    }
    out.flush().is_ok()
}

fn main() {
    if !emit(json!({
        "hello": "umbra-ida-headless",
        "protocol": 1,
        "headless": true,
        "runtime_contract": 1,
    })) {
        return;
    }
    let mut state = HostState::new();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else {
            break;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let _ = emit(json!({
                    "id": 0,
                    "error": {"code": "invalid_parameter", "message": format!("Invalid JSON request: {e}")},
                }));
                continue;
            }
        };
        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
        let Some(op) = req.get("op").and_then(Value::as_str) else {
            if !emit(json!({
                "id": id,
                "error": {"code": "invalid_parameter", "message": "Missing operation field 'op'"},
            })) {
                break;
            }
            continue;
        };
        let args = req
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Default::default()));
        let mut exit_after = false;
        let response = match dispatch(&mut state, op, &args) {
            Ok((result, should_exit)) => {
                exit_after = should_exit;
                json!({"id": id, "result": result})
            }
            Err(HostError { code, message }) => {
                json!({"id": id, "error": {"code": code, "message": message}})
            }
        };
        if !emit(response) || exit_after {
            break;
        }
    }
}
