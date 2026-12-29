use super::{mi_parser::quote, worker::target_error, GdbSession};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::timeout;
use tokio::time::{timeout_at, Instant};

const MAX_MEMORY: u64 = 64 * 1024;
const MAX_SEARCH: u64 = 1024 * 1024;
const START_COMMAND: &str = "-interpreter-exec console \"starti&\"";

fn invalid(message: impl Into<String>) -> DebugError {
    DebugError::InvalidParameter {
        message: message.into(),
    }
}

fn text<'a>(arguments: &'a Value, key: &str) -> Result<&'a str> {
    let value = arguments[key]
        .as_str()
        .ok_or_else(|| invalid(format!("Missing string '{key}'")))?;
    if value.is_empty() || value.len() > 16 * 1024 || value.contains('\0') {
        return Err(invalid(format!("Invalid or oversized '{key}'")));
    }
    Ok(value)
}

fn optional_text<'a>(arguments: &'a Value, key: &str) -> Result<Option<&'a str>> {
    if arguments.get(key).is_none_or(Value::is_null) {
        Ok(None)
    } else {
        text(arguments, key).map(Some)
    }
}

fn integer(arguments: &Value, key: &str, default: Option<u64>, min: u64, max: u64) -> Result<u64> {
    let value = match arguments.get(key) {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| invalid(format!("Invalid integer '{key}'")))?,
        None => default.ok_or_else(|| invalid(format!("Missing integer '{key}'")))?,
    };
    if value < min || value > max {
        return Err(invalid(format!("'{key}' must be {min}..{max}")));
    }
    Ok(value)
}

fn boolean(arguments: &Value, key: &str, default: bool) -> Result<bool> {
    arguments.get(key).map_or(Ok(default), |value| {
        value
            .as_bool()
            .ok_or_else(|| invalid(format!("Invalid boolean '{key}'")))
    })
}

fn address(arguments: &Value, key: &str) -> Result<u64> {
    let value = text(arguments, key)?;
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| invalid(format!("'{key}' requires a hexadecimal address")))?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid(format!("Invalid hexadecimal '{key}'")));
    }
    u64::from_str_radix(digits, 16).map_err(|_| invalid(format!("'{key}' exceeds 64 bits")))
}

fn bytes(arguments: &Value, key: &str, limit: usize) -> Result<Vec<u8>> {
    let values = arguments[key]
        .as_array()
        .ok_or_else(|| invalid(format!("'{key}' requires bytes")))?;
    if values.is_empty() || values.len() > limit {
        return Err(invalid(format!("'{key}' requires 1..{limit} bytes")));
    }
    values
        .iter()
        .map(|value| {
            value
                .as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| invalid(format!("Invalid byte in '{key}'")))
        })
        .collect()
}

fn wait_duration(arguments: &Value) -> Result<Duration> {
    Ok(Duration::from_millis(integer(
        arguments,
        "timeout_ms",
        Some(5000),
        1,
        120_000,
    )?))
}

fn stopped(session: &GdbSession, writable: bool) -> Result<()> {
    let snapshot = session.worker.snapshot();
    if !snapshot.alive {
        return Err(target_error(
            snapshot
                .failure
                .unwrap_or_else(|| "GDB worker closed".into()),
        ));
    }
    if !snapshot.target {
        return Err(DebugError::NotAttached);
    }
    if snapshot.state != "stopped" {
        return Err(target_error("GDB target must be stopped"));
    }
    if writable && snapshot.core {
        return Err(DebugError::NotSupported {
            message: "Cannot modify a core-file target".into(),
        });
    }
    Ok(())
}

fn empty(session: &GdbSession) -> Result<()> {
    let snapshot = session.worker.snapshot();
    if !snapshot.alive {
        return Err(target_error("GDB worker closed"));
    }
    if snapshot.target {
        return Err(target_error("Detach the current GDB target first"));
    }
    Ok(())
}

async fn supports_async(session: &GdbSession) -> Result<()> {
    let features = session
        .worker
        .request("-list-target-features".into())
        .await?;
    if !features["features"].as_array().is_some_and(|features| {
        features
            .iter()
            .any(|feature| feature.as_str() == Some("async"))
    }) {
        let cleanup = session.worker.interrupt(false).await;
        if cleanup.is_err() {
            return Err(target_error(
                "Target lacks required GDB async support; interrupt failed",
            ));
        }
        session.worker.request("-target-detach".into()).await?;
        session.worker.update(|state| {
            state.target = false;
            state.state = "detached".into();
        });
        return Err(DebugError::NotSupported {
            message: "Target lacks required GDB asynchronous execution".into(),
        });
    }
    Ok(())
}

async fn select_program(session: &GdbSession, program: &str) -> Result<()> {
    session
        .worker
        .request(format!("-file-exec-and-symbols {}", quote(program)))
        .await?;
    Ok(())
}

pub(super) async fn dispatch(
    session: &GdbSession,
    operation: &str,
    arguments: Value,
) -> Result<Value> {
    if !arguments.is_object() {
        return Err(invalid("GDB arguments must be an object"));
    }
    let initial_state = session.worker.snapshot();
    let cancel_sequence = initial_state.cancel_sequence;
    match operation {
        "status" => Ok(session.worker.status()),
        "poll_events" => Ok(session.worker.poll()),
        "break" => session.worker.interrupt(false).await,
        "cancel" => session.worker.interrupt(true).await,
        "wait" => {
            if !session.worker.snapshot().target && session.worker.snapshot().state != "exited" {
                return Err(DebugError::NotAttached);
            }
            let sequence = session.worker.snapshot().cancel_sequence;
            let owner = session.worker.execution_owner();
            let mut guard = session.worker.wait_guard(owner);
            let result = match session
                .worker
                .wait_stopped(None, sequence, wait_duration(&arguments)?)
                .await
            {
                Err(DebugError::Timeout) => session
                    .worker
                    .recover_wait(owner)
                    .await
                    .and(Err(DebugError::Timeout)),
                result => result,
            };
            guard.complete();
            result
        }
        "launch" => launch(session, &arguments, cancel_sequence).await,
        "attach" => {
            empty(session)?;
            let pid = integer(&arguments, "pid", None, 1, u32::MAX as u64)?;
            let program = optional_text(&arguments, "program")?;
            let duration = wait_duration(&arguments)?;
            if let Some(program) = program {
                select_program(session, program).await?;
            }
            *session.launched.lock().await = false;
            check_cancel(session, cancel_sequence)?;
            session.worker.update(|state| {
                state.core = false;
                state.target = true;
                state.state = "attaching".into();
            });
            session
                .worker
                .request_timeout(format!("-target-attach {pid}"), duration)
                .await?;
            session.worker.update(|state| state.target = true);
            supports_async(session).await?;
            let sequence = session.worker.snapshot().cancel_sequence;
            session.worker.wait_stopped(None, sequence, duration).await
        }
        "open_dump" => {
            empty(session)?;
            let program = text(&arguments, "program")?;
            let path = text(&arguments, "path")?;
            select_program(session, program).await?;
            check_cancel(session, cancel_sequence)?;
            session
                .worker
                .request_timeout(
                    format!("-target-select core {}", quote(path)),
                    wait_duration(&arguments)?,
                )
                .await?;
            *session.launched.lock().await = false;
            session.worker.update(|state| {
                state.target = true;
                state.core = true;
                state.state = "stopped".into();
            });
            Ok(session.worker.status())
        }
        "connect" => {
            empty(session)?;
            let endpoint = text(&arguments, "endpoint")?;
            if endpoint.starts_with(['|', '-'])
                || endpoint.chars().any(char::is_whitespace)
                || endpoint.contains(['\r', '\n'])
                || !endpoint.contains(':')
            {
                return Err(invalid("GDB endpoint must be a host:port or transport endpoint without whitespace or pipes"));
            }
            let duration = wait_duration(&arguments)?;
            if let Some(program) = optional_text(&arguments, "program")? {
                select_program(session, program).await?;
            }
            *session.launched.lock().await = false;
            check_cancel(session, cancel_sequence)?;
            session.worker.update(|state| {
                state.core = false;
                state.target = true;
                state.state = "connecting".into();
            });
            session
                .worker
                .request_timeout(
                    format!("-target-select remote {}", quote(endpoint)),
                    duration,
                )
                .await?;
            session.worker.update(|state| state.target = true);
            supports_async(session).await?;
            let sequence = session.worker.snapshot().cancel_sequence;
            session.worker.wait_stopped(None, sequence, duration).await
        }
        "detach" => session.worker.shutdown().await,
        "resume" => {
            stopped(session, true)?;
            execute(session, "-exec-continue", None).await
        }
        "step" => {
            stopped(session, true)?;
            let command = match text(&arguments, "mode")? {
                "into" => "-exec-step-instruction",
                "over" => "-exec-next-instruction",
                "out" => "-exec-finish",
                "branch" => {
                    return branch_step(
                        session,
                        wait_duration(&arguments)?,
                        cancel_sequence,
                        initial_state.interrupt_sequence,
                    )
                    .await;
                }
                _ => return Err(invalid("Unknown step mode")),
            };
            execute(session, command, Some(wait_duration(&arguments)?)).await
        }
        "run_until" => {
            stopped(session, true)?;
            let location = address(&arguments, "address")?;
            let duration = wait_duration(&arguments)?;
            execute(
                session,
                &format!("-exec-until *0x{location:x}&"),
                Some(duration),
            )
            .await
        }
        "read_memory" => {
            stopped(session, false)?;
            let address = address(&arguments, "address")?;
            let size = integer(&arguments, "size", None, 1, MAX_MEMORY)?;
            read_memory(session, address, size).await
        }
        "write_memory" => {
            stopped(session, true)?;
            let address = address(&arguments, "address")?;
            let data = bytes(&arguments, "data", MAX_MEMORY as usize)?;
            address
                .checked_add(data.len() as u64)
                .ok_or_else(|| invalid("Memory range overflow"))?;
            let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
            session
                .worker
                .request(format!("-data-write-memory-bytes 0x{address:x} {hex}"))
                .await?;
            Ok(json!({"address":format!("0x{address:x}"), "bytes_written":data.len()}))
        }
        "get_registers" => {
            stopped(session, false)?;
            let names = session
                .worker
                .request("-data-list-register-names".into())
                .await?;
            let registers = session
                .worker
                .request("-data-list-register-values x".into())
                .await?;
            let names = names["register-names"]
                .as_array()
                .ok_or_else(|| target_error("GDB omitted register names"))?;
            let values = registers["register-values"]
                .as_array()
                .ok_or_else(|| target_error("GDB omitted registers"))?;
            let result: Vec<_> = values.iter().map(|value| {
                let index = value["number"].as_str().and_then(|index| index.parse::<usize>().ok());
                json!({"number":index, "name":index.and_then(|index| names.get(index)), "value":value["value"]})
            }).collect();
            Ok(json!({"registers":result}))
        }
        "register_write" => {
            stopped(session, true)?;
            let name = text(&arguments, "name")?.trim_start_matches('$');
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(invalid("Invalid register name"));
            }
            let value = text(&arguments, "value")?;
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .ok_or_else(|| invalid("Register value must use hexadecimal notation"))?;
            if digits.is_empty()
                || digits.len() > 1024
                || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(invalid("Invalid register value"));
            }
            let names = session
                .worker
                .request("-data-list-register-names".into())
                .await?;
            let index = names["register-names"]
                .as_array()
                .and_then(|names| {
                    names
                        .iter()
                        .position(|candidate| candidate.as_str() == Some(name))
                })
                .ok_or_else(|| invalid("Unknown GDB register"))?;
            session
                .worker
                .request(format!("-data-write-register-values x {index} {value}"))
                .await?;
            Ok(json!({"name":name, "value":value, "written":true}))
        }
        "stack_trace" => {
            stopped(session, false)?;
            let max_frames = integer(&arguments, "max_frames", Some(64), 1, 1024)?;
            let frames = session
                .worker
                .request(format!("-stack-list-frames 0 {}", max_frames - 1))
                .await?;
            let frames = frames["stack"]
                .as_array()
                .ok_or_else(|| target_error("GDB omitted stack frames"))?;
            let frames: Vec<_> = frames
                .iter()
                .map(|frame| frame.get("frame").unwrap_or(frame).clone())
                .collect();
            Ok(json!({"frames":frames, "possibly_truncated":frames.len() as u64 == max_frames}))
        }
        "list_threads" => {
            if !session.worker.snapshot().target {
                return Err(DebugError::NotAttached);
            }
            let data = session.worker.request("-thread-info".into()).await?;
            Ok(
                json!({"threads":data["threads"], "current_thread_id":data["current-thread-id"], "id_kind":"gdb-mi-thread-id"}),
            )
        }
        "thread_select" => {
            stopped(session, false)?;
            let tid = integer(&arguments, "tid", None, 1, u64::MAX)?;
            let data = session
                .worker
                .request(format!("-thread-select {tid}"))
                .await?;
            Ok(json!({"thread_id":tid, "protocol":data}))
        }
        "list_modules" => {
            stopped(session, false)?;
            let data = session
                .worker
                .request("-file-list-shared-libraries".into())
                .await?;
            Ok(
                json!({"shared_libraries":data["shared-libraries"], "includes_main_executable":false}),
            )
        }
        "breakpoint_create" => create_breakpoint(session, &arguments).await,
        "breakpoint_update" => update_breakpoint(session, &arguments).await,
        "remove_breakpoint" => {
            stopped(session, true)?;
            let id = breakpoint_id(&arguments)?;
            session
                .worker
                .request(format!("-break-delete {id}"))
                .await?;
            Ok(json!({"id":id, "removed":true}))
        }
        "list_breakpoints" => {
            stopped(session, false)?;
            let data = session.worker.request("-break-list".into()).await?;
            Ok(json!({"protocol":data}))
        }
        "lookup_symbol" => {
            stopped(session, false)?;
            let symbol = text(&arguments, "symbol")?;
            let data = session
                .worker
                .request(format!(
                    "-data-evaluate-expression {}",
                    quote(&format!("&({symbol})"))
                ))
                .await?;
            Ok(json!({"symbol":symbol, "value":data["value"]}))
        }
        "symbol_at" | "resolve_type" | "memory_query" | "symbols_reload" => {
            stopped(session, false)?;
            match operation {
                "symbol_at" | "memory_query" => {
                    address(&arguments, "address")?;
                }
                "resolve_type" => {
                    text(&arguments, "type_name")?;
                }
                "symbols_reload" => {
                    optional_text(&arguments, "module")?;
                }
                _ => unreachable!(),
            }
            let duration = if operation == "symbols_reload" {
                wait_duration(&arguments)?
            } else {
                session.worker.timeout
            };
            super::native_api::request(session, operation, arguments, Instant::now() + duration)
                .await
        }
        "dump_write" => {
            stopped(session, true)?;
            super::native_api::dump_write(
                session,
                text(&arguments, "path")?,
                boolean(&arguments, "full", false)?,
                wait_duration(&arguments)?,
            )
            .await
        }
        "evaluate" => {
            stopped(session, false)?;
            let expression = text(&arguments, "expression")?;
            let data = session
                .worker
                .request(format!("-data-evaluate-expression {}", quote(expression)))
                .await?;
            Ok(
                json!({"expression":expression, "value":data["value"], "inferior_calls_allowed":false}),
            )
        }
        "disassemble" => {
            stopped(session, false)?;
            let address = address(&arguments, "address")?;
            let count = integer(&arguments, "count", Some(16), 1, 1024)?;
            let end = address
                .checked_add(count * 16)
                .ok_or_else(|| invalid("Disassembly range overflow"))?;
            let data = session
                .worker
                .request(format!(
                    "-data-disassemble -s 0x{address:x} -e 0x{end:x} -- 2"
                ))
                .await?;
            let instructions = data["asm_insns"]
                .as_array()
                .ok_or_else(|| target_error("GDB omitted disassembly"))?;
            let returned: Vec<_> = instructions.iter().take(count as usize).cloned().collect();
            Ok(
                json!({"address":format!("0x{address:x}"), "instructions":returned, "requested_count":count}),
            )
        }
        "terminate" => terminate(session).await,
        "restart" => {
            if !*session.launched.lock().await {
                return Err(DebugError::NotSupported {
                    message: "Restart requires a target launched by this session".into(),
                });
            }
            if session.worker.snapshot().target {
                terminate(session).await?;
            }
            execute(session, START_COMMAND, Some(session.worker.timeout)).await
        }
        "symbols_path" => {
            if let Some(path) = optional_text(&arguments, "path")? {
                if session.worker.snapshot().target {
                    stopped(session, false)?;
                }
                if path.starts_with(char::is_whitespace) || path.contains(['\r', '\n']) {
                    return Err(invalid("GDB symbol search paths cannot start with whitespace or contain line breaks"));
                }
                session
                    .worker
                    .request(format!("-gdb-set solib-search-path {path}"))
                    .await?;
            }
            let data = session
                .worker
                .request("-gdb-show solib-search-path".into())
                .await?;
            Ok(json!({"path":data["value"], "setting":"solib-search-path"}))
        }
        "memory_search" => memory_search(session, &arguments).await,
        "memory_export" => {
            stopped(session, false)?;
            let address = address(&arguments, "address")?;
            let size = integer(&arguments, "size", None, 1, MAX_MEMORY)?;
            let path = text(&arguments, "path")?;
            let memory = read_memory(session, address, size).await?;
            if memory["complete"] != true {
                return Err(target_error(
                    "Memory export requires a complete contiguous read",
                ));
            }
            let data = memory["segments"][0]["data"]
                .as_array()
                .ok_or_else(|| target_error("Memory export data missing"))?;
            let data: Vec<_> = data
                .iter()
                .map(|byte| byte.as_u64().unwrap_or_default() as u8)
                .collect();
            let mut file = timeout(
                session.worker.timeout,
                tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path),
            )
            .await
            .map_err(|_| DebugError::Timeout)??;
            use tokio::io::AsyncWriteExt;
            timeout(session.worker.timeout, file.write_all(&data))
                .await
                .map_err(|_| DebugError::Timeout)??;
            Ok(json!({"path":path, "bytes_written":data.len(), "address":format!("0x{address:x}")}))
        }
        _ => Err(DebugError::NotSupported {
            message: format!("GDB operation '{operation}' is not implemented"),
        }),
    }
}

fn check_cancel(session: &GdbSession, sequence: u64) -> Result<()> {
    if session.worker.snapshot().cancel_sequence == sequence {
        Ok(())
    } else {
        Err(target_error("GDB operation cancelled"))
    }
}

async fn launch(session: &GdbSession, arguments: &Value, cancel_sequence: u64) -> Result<Value> {
    empty(session)?;
    let program = text(arguments, "program")?;
    let duration = wait_duration(arguments)?;
    let args: Vec<String> = match arguments.get("args") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| invalid("'args' must contain strings"))?,
        None => Vec::new(),
    };
    if args.len() > 1024
        || args
            .iter()
            .any(|arg| arg.len() > 16 * 1024 || arg.contains(['\0', '\r', '\n']))
        || args.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err(invalid("Target arguments exceed GDB limits"));
    }
    #[cfg(windows)]
    if args.iter().any(|arg| arg.contains(['<', '>'])) {
        return Err(DebugError::NotSupported { message: "Windows GDB rewrites redirection characters; '<' and '>' target arguments are unsupported".into() });
    }
    let environment: BTreeMap<String, String> = match arguments.get("env") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| invalid("'env' must map names to strings"))?,
        None => BTreeMap::new(),
    };
    if environment.len() > 256
        || environment.iter().any(|(name, value)| {
            name.is_empty()
                || name.contains(['=', '\0', '\r', '\n'])
                || name.chars().any(char::is_whitespace)
                || name.starts_with('-')
                || name.len() > 1024
                || value.contains(['\0', '\r', '\n'])
                || value.starts_with(char::is_whitespace)
                || value.len() > 16 * 1024
        })
    {
        return Err(invalid("Invalid or oversized target environment"));
    }
    let cwd = optional_text(arguments, "cwd")?;
    select_program(session, program).await?;
    if let Some(cwd) = cwd {
        session
            .worker
            .request(format!("-environment-cd {}", quote(cwd)))
            .await?;
    }
    session
        .worker
        .request(format!(
            "-exec-arguments{}",
            args.iter()
                .map(|arg| format!(" {}", target_argument(arg)))
                .collect::<String>()
        ))
        .await?;
    for (name, value) in environment {
        session
            .worker
            .request(format!("-gdb-set environment {name}={value}"))
            .await?;
    }
    *session.launched.lock().await = true;
    check_cancel(session, cancel_sequence)?;
    session.worker.update(|state| state.core = false);
    let result = execute(session, START_COMMAND, Some(duration)).await?;
    supports_async(session).await?;
    Ok(result)
}

#[cfg(not(windows))]
fn target_argument(argument: &str) -> String {
    format!(
        "\"{}\"",
        argument.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

#[cfg(windows)]
fn target_argument(argument: &str) -> String {
    let mut output = String::from("\"");
    let mut backslashes = 0usize;
    for character in argument.chars() {
        if character == '\\' {
            backslashes += 1;
            continue;
        }
        if character == '"' {
            output.push_str(&"\\".repeat(backslashes * 2 + 1));
        } else {
            output.push_str(&"\\".repeat(backslashes));
        }
        output.push(character);
        backslashes = 0;
    }
    output.push_str(&"\\".repeat(backslashes * 2));
    output.push('"');
    output
}

async fn execute(session: &GdbSession, command: &str, wait: Option<Duration>) -> Result<Value> {
    let before = session.worker.snapshot();
    session.worker.update(|state| {
        state.state = "running".into();
        state.target = true;
    });
    if let Err(error) = session
        .worker
        .request_timeout(command.into(), wait.unwrap_or(session.worker.timeout))
        .await
    {
        session.worker.update(|state| {
            if !matches!(&error, DebugError::Timeout)
                && !state.closing
                && state.stop_sequence == before.stop_sequence
                && state.run_sequence == before.run_sequence
            {
                state.state = before.state.clone();
                state.target = before.target;
            }
        });
        if let Err(recovery) = session
            .worker
            .recover_wait(session.worker.execution_owner())
            .await
        {
            return Err(target_error(format!(
                "{error}; execution recovery failed: {recovery}"
            )));
        }
        return Err(error);
    }
    if let Some(duration) = wait {
        match session
            .worker
            .wait_stopped(Some(before.stop_sequence), before.cancel_sequence, duration)
            .await
        {
            Ok(value) => Ok(value),
            Err(error) => {
                if let Err(recovery) = session
                    .worker
                    .recover_wait(session.worker.execution_owner())
                    .await
                {
                    return Err(target_error(format!(
                        "{error}; execution recovery failed: {recovery}"
                    )));
                }
                Err(error)
            }
        }
    } else {
        Ok(session.worker.status())
    }
}

fn branch_architecture(frame: &Value) -> Result<disassembler::Arch> {
    match frame["arch"].as_str() {
        Some("i386" | "i386:intel") => Ok(disassembler::Arch::X86),
        Some(
            "i386:x86-64" | "i386:x86-64:intel" | "i386:x86_64" | "i386:x64-32"
            | "i386:x64-32:intel",
        ) => Ok(disassembler::Arch::X64),
        _ => Err(DebugError::NotSupported {
            message: "Branch stepping requires a positively identified x86/x64 frame architecture"
                .into(),
        }),
    }
}

fn branch_status(session: &GdbSession, count: u64, transfer: bool, interrupted: bool) -> Value {
    let mut state = session.worker.status();
    state["branch_step"] = json!({"instructions_executed":count,
        "control_transfer_executed":transfer,"interrupted":interrupted,"step_limit":4096});
    state
}

async fn branch_step(
    session: &GdbSession,
    duration: Duration,
    cancel: u64,
    interrupt: u64,
) -> Result<Value> {
    let deadline = Instant::now() + duration;
    let result = timeout_at(deadline, async {
        for count in 1..=4096u64 {
            check_cancel(session, cancel)?;
            if session.worker.snapshot().interrupt_sequence != interrupt {
                return Ok(branch_status(session, count - 1, false, true));
            }
            stopped(session, true)?;
            let frame = session.worker.request("-stack-info-frame".into()).await?;
            let arch = branch_architecture(&frame["frame"])?;
            let pc = frame["frame"]["addr"]
                .as_str()
                .and_then(|value| value.strip_prefix("0x"))
                .and_then(|value| u64::from_str_radix(value, 16).ok())
                .ok_or_else(|| target_error("GDB omitted current frame address"))?;
            let mut data = Vec::new();
            let mut decoded = None;
            for offset in 0..15u64 {
                let location = pc
                    .checked_add(offset)
                    .ok_or_else(|| invalid("Instruction address overflow"))?;
                let memory = read_memory(session, location, 1).await?;
                let byte = memory["segments"][0]["data"][0]
                    .as_u64()
                    .ok_or_else(|| target_error("Cannot read the complete current instruction"))?;
                data.push(byte as u8);
                if let Ok(instruction) = disassembler::decode_control_flow(&data, arch) {
                    decoded = Some(instruction);
                    break;
                }
            }
            let instruction = decoded
                .ok_or_else(|| target_error("Cannot decode the current x86/x64 instruction"))?;
            check_cancel(session, cancel)?;
            let before = session.worker.snapshot();
            if let Err(error) = session.worker.branch_instruction(deadline, interrupt).await {
                session.worker.update(|state| {
                    if !matches!(&error, DebugError::Timeout)
                        && !state.closing
                        && state.stop_sequence == before.stop_sequence
                        && state.run_sequence == before.run_sequence
                    {
                        state.state = before.state.clone();
                    }
                });
                check_cancel(session, cancel)?;
                if session.worker.snapshot().interrupt_sequence != interrupt {
                    return Ok(branch_status(session, count - 1, false, true));
                }
                return Err(error);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(DebugError::Timeout)?;
            let state = session
                .worker
                .wait_stopped(Some(before.stop_sequence), cancel, remaining)
                .await?;
            check_cancel(session, cancel)?;
            let reason = state["last_stop"]["reason"].as_str();
            let interrupted = session.worker.snapshot().interrupt_sequence != interrupt
                || reason != Some("end-stepping-range");
            if interrupted || instruction.is_control_transfer {
                return Ok(branch_status(
                    session,
                    count,
                    instruction.is_control_transfer && reason == Some("end-stepping-range"),
                    interrupted,
                ));
            }
        }
        Err(target_error(
            "Branch step reached its 4096-instruction limit",
        ))
    })
    .await
    .unwrap_or(Err(DebugError::Timeout));
    if result.is_err() {
        session
            .worker
            .recover_wait(session.worker.execution_owner())
            .await?;
    }
    result
}

async fn terminate(session: &GdbSession) -> Result<Value> {
    if session.worker.snapshot().core {
        return Err(DebugError::NotSupported {
            message: "Cannot terminate a core-file target".into(),
        });
    }
    if !session.worker.snapshot().target {
        return Err(DebugError::NotAttached);
    }
    session.worker.interrupt(false).await?;
    session
        .worker
        .request(format!("-interpreter-exec console {}", quote("kill")))
        .await?;
    session.worker.update(|state| {
        state.target = false;
        state.state = "exited".into();
        state.stop_sequence = state.stop_sequence.wrapping_add(1);
    });
    Ok(session.worker.status())
}

fn breakpoint_id(arguments: &Value) -> Result<&str> {
    let id = text(arguments, "id")?;
    if id.len() > 32 || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(
            "Breakpoint ID requires a parent GDB breakpoint number",
        ));
    }
    Ok(id)
}

async fn create_breakpoint(session: &GdbSession, arguments: &Value) -> Result<Value> {
    stopped(session, true)?;
    let kind = arguments
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("code");
    let one_shot = boolean(arguments, "one_shot", false)?;
    let pass_count = integer(arguments, "pass_count", Some(1), 1, u32::MAX as u64)?;
    let condition = optional_text(arguments, "condition")?;
    let location = match (
        arguments.get("address").filter(|value| !value.is_null()),
        optional_text(arguments, "expression")?,
    ) {
        (Some(_), None) => format!("*0x{:x}", address(arguments, "address")?),
        (None, Some(expression)) => expression.to_owned(),
        _ => {
            return Err(invalid(
                "Specify exactly one breakpoint address or expression",
            ))
        }
    };
    let data = match kind {
        "code" | "execute" => {
            if arguments
                .get("data_size")
                .is_some_and(|value| !value.is_null())
            {
                return Err(invalid("Code breakpoints do not use data_size"));
            }
            let mut command = String::from("-break-insert");
            if kind == "execute" {
                command.push_str(" -h");
            }
            if one_shot {
                command.push_str(" -t");
            }
            if pass_count > 1 {
                command.push_str(&format!(" -i {}", pass_count - 1));
            }
            if let Some(condition) = condition {
                command.push_str(&format!(" -c {}", quote(condition)));
            }
            command.push_str(&format!(" -- {}", quote(&location)));
            session.worker.request(command).await?
        }
        "write" | "read_write" => {
            let expression = if arguments
                .get("address")
                .is_some_and(|value| !value.is_null())
            {
                let size = if arguments.get("data_size").is_none_or(Value::is_null) {
                    1
                } else {
                    integer(arguments, "data_size", None, 1, 8)?
                };
                if !matches!(size, 1 | 2 | 4 | 8) {
                    return Err(invalid("Watchpoint data_size must be 1, 2, 4, or 8"));
                }
                format!(
                    "*((char (*)[{size}])0x{:x})",
                    address(arguments, "address")?
                )
            } else {
                if arguments
                    .get("data_size")
                    .is_some_and(|value| !value.is_null())
                {
                    return Err(invalid("Expression watchpoints infer their data size"));
                }
                location
            };
            let data = session
                .worker
                .request(format!(
                    "-break-watch {}{}",
                    if kind == "read_write" { "-a " } else { "" },
                    quote(&expression)
                ))
                .await?;
            let id = data["wpt"]["number"]
                .as_str()
                .or_else(|| data["hw-awpt"]["number"].as_str())
                .ok_or_else(|| target_error("GDB omitted watchpoint number"))?;
            let followup = async {
                if pass_count > 1 {
                    session
                        .worker
                        .request(format!("-break-after {id} {}", pass_count - 1))
                        .await?;
                }
                if let Some(condition) = condition {
                    session
                        .worker
                        .request(format!("-break-condition {id} {}", quote(condition)))
                        .await?;
                }
                if one_shot {
                    if !id.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(target_error("Invalid GDB watchpoint identifier"));
                    }
                    session
                        .worker
                        .request(format!(
                            "-interpreter-exec console {}",
                            quote(&format!("enable delete {id}"))
                        ))
                        .await?;
                }
                Ok::<(), DebugError>(())
            }
            .await;
            if let Err(error) = followup {
                if let Err(cleanup) = session.worker.request(format!("-break-delete {id}")).await {
                    return Err(target_error(format!(
                        "{error}; watchpoint rollback failed: {cleanup}"
                    )));
                }
                return Err(error);
            }
            data
        }
        _ => return Err(invalid("Unknown breakpoint kind")),
    };
    let id = data["bkpt"]["number"]
        .as_str()
        .or_else(|| data["wpt"]["number"].as_str())
        .or_else(|| data["hw-awpt"]["number"].as_str());
    Ok(json!({"id":id, "kind":kind, "protocol":data}))
}

async fn update_breakpoint(session: &GdbSession, arguments: &Value) -> Result<Value> {
    stopped(session, true)?;
    let id = breakpoint_id(arguments)?;
    let enabled = arguments
        .get("enabled")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid("Invalid breakpoint enabled value"))
        })
        .transpose()?;
    let pass_count = if arguments
        .get("pass_count")
        .is_some_and(|value| !value.is_null())
    {
        Some(integer(arguments, "pass_count", None, 1, u32::MAX as u64)?)
    } else {
        None
    };
    let condition = match arguments.get("condition") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.len() <= 16 * 1024 && !value.contains('\0') => {
            Some(value.as_str())
        }
        _ => return Err(invalid("Invalid breakpoint condition")),
    };
    let mut applied = Vec::new();
    let result = async {
        if let Some(enabled) = enabled {
            session
                .worker
                .request(format!(
                    "-break-{} {id}",
                    if enabled { "enable" } else { "disable" }
                ))
                .await?;
            applied.push("enabled");
        }
        if let Some(pass_count) = pass_count {
            session
                .worker
                .request(format!("-break-after {id} {}", pass_count - 1))
                .await?;
            applied.push("pass_count");
        }
        if let Some(condition) = condition {
            session
                .worker
                .request(format!(
                    "-break-condition {id}{}",
                    if condition.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", quote(condition))
                    }
                ))
                .await?;
            applied.push("condition");
        }
        Ok::<(), DebugError>(())
    }
    .await;
    match result {
        Ok(()) => Ok(json!({"id":id, "updated":applied})),
        Err(error) => Err(target_error(format!(
            "Breakpoint update failed after applying {applied:?}: {error}"
        ))),
    }
}

async fn read_memory(session: &GdbSession, address: u64, size: u64) -> Result<Value> {
    let end = address
        .checked_add(size)
        .ok_or_else(|| invalid("Memory range overflow"))?;
    let data = match session
        .worker
        .request(format!("-data-read-memory-bytes 0x{address:x} {size}"))
        .await
    {
        Ok(data) => data,
        Err(DebugError::Target { message })
            if session.worker.snapshot().alive
                && !session.worker.snapshot().closing
                && [
                    "unable to read memory",
                    "cannot access memory",
                    "cannot read memory",
                ]
                .iter()
                .any(|fragment| message.to_ascii_lowercase().contains(fragment)) =>
        {
            return Ok(
                json!({"address":format!("0x{address:x}"), "requested_size":size,
                "bytes_read":0, "complete":false, "segments":[], "read_error":message}),
            );
        }
        Err(error) => return Err(error),
    };
    let memory = data["memory"]
        .as_array()
        .ok_or_else(|| target_error("GDB omitted memory blocks"))?;
    let mut segments: Vec<(u64, Vec<u8>)> = Vec::new();
    for block in memory {
        let begin = block["begin"]
            .as_str()
            .and_then(|value| value.strip_prefix("0x"))
            .and_then(|value| u64::from_str_radix(value, 16).ok())
            .ok_or_else(|| target_error("Invalid GDB memory block address"))?;
        let contents = block["contents"]
            .as_str()
            .ok_or_else(|| target_error("GDB memory contents missing"))?;
        let (pairs, remainder) = contents.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() || pairs.len() > MAX_MEMORY as usize {
            return Err(target_error("Invalid GDB memory block length"));
        }
        let decoded: Vec<u8> = pairs
            .iter()
            .map(|&[high, low]| {
                let high = (high as char)
                    .to_digit(16)
                    .ok_or_else(|| target_error("Invalid GDB memory hex"))?;
                let low = (low as char)
                    .to_digit(16)
                    .ok_or_else(|| target_error("Invalid GDB memory hex"))?;
                Ok((high * 16 + low) as u8)
            })
            .collect::<Result<Vec<_>>>()?;
        let block_end = begin
            .checked_add(decoded.len() as u64)
            .ok_or_else(|| target_error("GDB memory block overflow"))?;
        if begin < address || block_end > end {
            return Err(target_error("GDB returned memory outside requested range"));
        }
        segments.push((begin, decoded));
    }
    segments.sort_by_key(|(begin, _)| *begin);
    let mut merged: Vec<(u64, Vec<u8>)> = Vec::new();
    for (begin, data) in segments {
        if let Some((previous, bytes)) = merged.last_mut() {
            let previous_end = *previous + bytes.len() as u64;
            if begin < previous_end {
                return Err(target_error("Overlapping GDB memory blocks"));
            }
            if begin == previous_end {
                bytes.extend(data);
                continue;
            }
        }
        merged.push((begin, data));
    }
    let read: usize = merged.iter().map(|(_, bytes)| bytes.len()).sum();
    let segments: Vec<_> = merged
        .into_iter()
        .map(|(begin, data)| json!({"address":format!("0x{begin:x}"), "data":data}))
        .collect();
    Ok(
        json!({"address":format!("0x{address:x}"), "requested_size":size, "bytes_read":read,
        "complete":read as u64 == size, "segments":segments}),
    )
}

async fn memory_search(session: &GdbSession, arguments: &Value) -> Result<Value> {
    stopped(session, false)?;
    let start = address(arguments, "address")?;
    let size = integer(arguments, "size", None, 1, MAX_SEARCH)?;
    start
        .checked_add(size)
        .ok_or_else(|| invalid("Memory search range overflow"))?;
    let pattern = bytes(arguments, "pattern", 4096)?;
    let max_results = integer(arguments, "max_results", Some(256), 1, 4096)?;
    let mut matches = Vec::new();
    let mut offset = 0u64;
    let mut tail = Vec::new();
    let mut holes = Vec::new();
    let mut scanned = 0u64;
    let mut end_of_previous = start;
    while offset < size && matches.len() < max_results as usize {
        let count = (size - offset).min(MAX_MEMORY);
        let current = start + offset;
        let memory = read_memory(session, current, count).await?;
        scanned += memory["bytes_read"].as_u64().unwrap_or_default();
        if memory["complete"] != true {
            holes.push(json!({"address":format!("0x{current:x}"), "size":count}));
        }
        for segment in memory["segments"]
            .as_array()
            .ok_or_else(|| target_error("Memory search segments missing"))?
        {
            let segment_address = address(segment, "address")?;
            let data: Vec<u8> = segment["data"]
                .as_array()
                .ok_or_else(|| target_error("Memory search data missing"))?
                .iter()
                .map(|byte| byte.as_u64().unwrap_or_default() as u8)
                .collect();
            if segment_address != end_of_previous {
                tail.clear();
            }
            let base = segment_address - tail.len() as u64;
            tail.extend_from_slice(&data);
            if tail.len() >= pattern.len() {
                for (index, window) in tail.windows(pattern.len()).enumerate() {
                    if window == pattern {
                        matches.push(format!("0x{:x}", base + index as u64));
                    }
                    if matches.len() >= max_results as usize {
                        break;
                    }
                }
            }
            end_of_previous = segment_address + data.len() as u64;
            let keep = (pattern.len() - 1).min(tail.len());
            tail = tail[tail.len() - keep..].to_vec();
            if matches.len() >= max_results as usize {
                break;
            }
        }
        if end_of_previous != current + count {
            tail.clear();
        }
        offset += count;
    }
    Ok(
        json!({"matches":matches, "bytes_read":scanned, "requested_size":size, "partial_ranges":holes,
        "result_limit_reached":matches.len() >= max_results as usize, "range_processed":offset == size && matches.len() < max_results as usize}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_decoder_requires_explicit_x86_architecture() {
        assert_eq!(
            branch_architecture(&json!({"arch":"i386"})).unwrap(),
            disassembler::Arch::X86
        );
        assert_eq!(
            branch_architecture(&json!({"arch":"i386:x86-64"})).unwrap(),
            disassembler::Arch::X64
        );
        assert_eq!(
            branch_architecture(&json!({"arch":"i386:x64-32"})).unwrap(),
            disassembler::Arch::X64
        );
        assert!(matches!(
            branch_architecture(&json!({"arch":"aarch64","addr":"0xffffffffffffffff"})),
            Err(DebugError::NotSupported { .. })
        ));
        assert!(matches!(
            branch_architecture(&json!({"addr":"0x1000","pointer_size":8})),
            Err(DebugError::NotSupported { .. })
        ));
    }

    #[test]
    fn validates_hex_addresses_and_bytes() {
        assert_eq!(
            address(&json!({"address":"0xffffffffffffffff"}), "address").unwrap(),
            u64::MAX
        );
        assert!(address(&json!({"address":"0x10;quit"}), "address").is_err());
        assert!(address(&json!({"address":"0x10000000000000000"}), "address").is_err());
        assert_eq!(
            bytes(&json!({"data":[0,255]}), "data", 2).unwrap(),
            vec![0, 255]
        );
        assert!(bytes(&json!({"data":[256]}), "data", 2).is_err());
        assert!(bytes(&json!({"data":[1,2,3]}), "data", 2).is_err());
    }

    #[test]
    fn preserves_empty_and_unicode_arguments() {
        assert_eq!(target_argument(""), "\"\"");
        assert_eq!(target_argument("é x"), "\"é x\"");
    }

    #[cfg(windows)]
    #[test]
    fn quotes_windows_backslashes_and_quotes() {
        assert_eq!(target_argument("a\\"), "\"a\\\\\"");
        assert_eq!(target_argument("a\\\"b"), "\"a\\\\\\\"b\"");
        assert_eq!(target_argument("C:\\x y"), "\"C:\\x y\"");
    }

    #[cfg(not(windows))]
    #[test]
    fn quotes_unix_gdb_arguments_without_shell_expansion() {
        assert_eq!(target_argument("a\\\"b"), "\"a\\\\\\\"b\"");
        assert_eq!(target_argument("$(x) *"), "\"$(x) *\"");
    }
}
