use crate::{BackendFuture, RuntimeConfig, Session};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{oneshot, Mutex};
use tokio::time::{timeout, Duration, Instant};

mod operations;
mod transport;

pub(crate) const OPERATIONS: &[&str] = &[
    "launch",
    "attach",
    "open_dump",
    "connect",
    "detach",
    "status",
    "resume",
    "run_until",
    "break",
    "cancel",
    "wait",
    "step",
    "read_memory",
    "write_memory",
    "get_registers",
    "register_write",
    "stack_trace",
    "list_threads",
    "thread_select",
    "list_modules",
    "breakpoint_create",
    "breakpoint_update",
    "remove_breakpoint",
    "list_breakpoints",
    "lookup_symbol",
    "symbol_at",
    "resolve_type",
    "evaluate",
    "disassemble",
    "poll_events",
    "terminate",
    "restart",
    "symbols_path",
    "memory_query",
    "memory_search",
    "memory_export",
    "dump_write",
];

struct Core {
    wire: Arc<transport::Transport>,
    operations: Mutex<operations::Operations>,
    timeout_ms: u32,
}

struct LldbSession {
    core: Arc<Core>,
}

pub(crate) async fn create(config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    if !(1..=60_000).contains(&config.timeout_ms) {
        return Err(invalid("timeout_ms must be between 1 and 60000"));
    }
    let wire = transport::Transport::spawn(&config).await?;
    let session = LldbSession {
        core: Arc::new(Core {
            wire: wire.clone(),
            operations: Mutex::new(operations::Operations::default()),
            timeout_ms: config.timeout_ms.min(5000),
        }),
    };
    let initialization = wire
        .request(
            "initialize",
            json!({
                "adapterID": "lldb", "clientID": "umbra", "clientName": "Umbra",
                "pathFormat": "path", "linesStartAt1": true, "columnsStartAt1": true,
                "supportsVariableType": true, "supportsVariablePaging": true,
                "supportsMemoryReferences": true, "supportsRunInTerminalRequest": false,
                "supportsStartDebuggingRequest": false, "supportsProgressReporting": false,
                "$__lldb_sourceInitFile": false
            }),
            Duration::from_millis(config.timeout_ms.into()),
        )
        .await;
    match initialization {
        Ok(capabilities) => {
            wire.set_capabilities(capabilities);
            if !wire.capability("supportTerminateDebuggee") {
                let _ = wire.close(false).await;
                return Err(unsupported(
                    "Adapter cannot guarantee target-preserving disconnect",
                ));
            }
            Ok(Arc::new(session))
        }
        Err(error) => {
            let cleanup = wire.close(false).await;
            Err(with_cleanup(error, cleanup))
        }
    }
}

impl Session for LldbSession {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a> {
        let core = self.core.clone();
        let operation = operation.to_owned();
        Box::pin(async move {
            let (send, receive) = oneshot::channel();
            let (acknowledge, receipt) = oneshot::channel();
            tokio::spawn(async move {
                core.dispatch(&operation, arguments, send, receipt).await;
            });
            let result = receive
                .await
                .map_err(|_| target("LLDB operation supervisor stopped"))?;
            acknowledge.send(()).map_err(|_| {
                target("LLDB result delivery expired; execution recovery was requested")
            })?;
            result
        })
    }

    fn is_closed(&self) -> bool {
        self.core.wire.is_closed()
    }
}

impl Drop for LldbSession {
    fn drop(&mut self) {
        self.core.wire.request_close();
    }
}

impl Core {
    fn validate(&self, operation: &str, arguments: &Value) -> Result<Duration> {
        if operation == "symbols_reload" {
            return Err(unsupported(
                "LLDB cannot force existing symbols to reload with module-only arguments; an owned format-aware symbol snapshot is required",
            ));
        }
        if !OPERATIONS.contains(&operation) {
            return Err(unsupported(format!(
                "LLDB operation '{operation}' is not implemented"
            )));
        }
        if !arguments.is_object() {
            return Err(invalid("Arguments must be an object"));
        }
        if serde_json::to_vec(arguments)?.len() > transport::MAX_FRAME {
            return Err(invalid("LLDB arguments exceed the protocol size limit"));
        }
        let milliseconds = arguments
            .get("timeout_ms")
            .map(|v| {
                v.as_u64()
                    .filter(|n| (1..=60_000).contains(n))
                    .ok_or_else(|| invalid("timeout_ms must be between 1 and 60000"))
            })
            .transpose()?
            .unwrap_or(self.timeout_ms.into());
        Ok(Duration::from_millis(milliseconds))
    }

    async fn dispatch(
        &self,
        operation: &str,
        arguments: Value,
        mut delivery: oneshot::Sender<Result<Value>>,
        receipt: oneshot::Receiver<()>,
    ) {
        if delivery.is_closed() {
            return;
        }
        let started = Instant::now();
        let duration = match self.validate(operation, &arguments) {
            Ok(duration) => duration,
            Err(error) => {
                deliver(delivery, receipt, Err(error)).await;
                return;
            }
        };
        if matches!(
            operation,
            "status" | "poll_events" | "detach" | "terminate" | "break" | "cancel"
        ) {
            let result = self.control(operation, duration).await;
            deliver(delivery, receipt, result).await;
            return;
        }
        let mut operations = match timeout(duration, self.operations.lock()).await {
            Ok(operations) => operations,
            Err(_) => {
                deliver(delivery, receipt, Err(DebugError::Timeout)).await;
                return;
            }
        };
        if delivery.is_closed() {
            return;
        }
        let generation_before = self.wire.lock().execution_generation;
        let tracks_caller = operation == "run_until"
            || (operation == "step"
                && arguments.get("mode").and_then(Value::as_str) == Some("branch"));
        let remaining = if tracks_caller {
            duration.saturating_sub(started.elapsed())
        } else {
            duration
        };
        let mut result = if remaining.is_zero() {
            Err(DebugError::Timeout)
        } else if tracks_caller {
            tokio::select! {
                result = self.run(&mut operations, operation, arguments, remaining) => result,
                _ = delivery.closed() => Err(with_cleanup(
                    target(format!("LLDB {operation} caller was dropped")), self.wire.recover().await,
                )),
            }
        } else {
            self.run(&mut operations, operation, arguments, remaining)
                .await
        };
        if operation == "run_until" {
            let cleanup = operations.cleanup_run_until(&self.wire).await;
            if let Err(error) = cleanup {
                result = Err(match result {
                    Ok(_) => error,
                    Err(original) => target(format!(
                        "{original}; temporary breakpoint cleanup failed: {error}"
                    )),
                });
            }
        }
        let generation_after = self.wire.lock().execution_generation;
        let acknowledged = deliver(delivery, receipt, result).await;
        if !acknowledged && generation_after != generation_before {
            let owns_execution = {
                let state = self.wire.lock();
                state.execution_generation == generation_after
                    && state.target
                    && matches!(state.phase.as_str(), "starting" | "running")
            };
            if owns_execution {
                let _ = self.wire.recover().await;
            }
        }
        drop(operations);
    }

    async fn control(&self, operation: &str, duration: Duration) -> Result<Value> {
        match operation {
            "status" => Ok(self.wire.status()),
            "poll_events" => Ok(self.wire.poll_events()),
            "detach" => self.wire.close(false).await,
            "terminate" => self.wire.close(true).await,
            "break" | "cancel" => {
                {
                    let mut state = self.wire.lock();
                    state.interrupt_generation = state.interrupt_generation.wrapping_add(1);
                }
                match timeout(
                    duration,
                    self.wire.interrupt(operation == "cancel", duration),
                )
                .await
                {
                    Ok(Ok(status)) => Ok(status),
                    Ok(Err(DebugError::NotAttached)) => Err(DebugError::NotAttached),
                    Ok(Err(error)) => Err(with_cleanup(error, self.wire.close(false).await)),
                    Err(_) => Err(with_cleanup(
                        DebugError::Timeout,
                        self.wire.close(false).await,
                    )),
                }
            }
            _ => Err(unsupported("Unknown LLDB control operation")),
        }
    }

    async fn run(
        &self,
        operations: &mut operations::Operations,
        operation: &str,
        arguments: Value,
        duration: Duration,
    ) -> Result<Value> {
        let result = timeout(
            duration,
            operations.call(&self.wire, operation, arguments, duration),
        )
        .await;
        match result {
            Ok(Ok(value)) => {
                if serde_json::to_vec(&value)?.len() > transport::MAX_FRAME {
                    return Err(target(
                        "LLDB operation result exceeds the output size limit",
                    ));
                }
                Ok(value)
            }
            Ok(Err(error)) if !matches!(error, DebugError::Timeout) => {
                let uncertain = {
                    let state = self.wire.lock();
                    state.target
                        && matches!(state.phase.as_str(), "starting" | "running")
                        && matches!(operation, "resume" | "step" | "restart" | "run_until")
                };
                if uncertain {
                    Err(with_cleanup(error, self.wire.recover().await))
                } else {
                    Err(error)
                }
            }
            Ok(Err(error)) => {
                let recovery = self.wire.recover().await;
                Err(with_cleanup(error, recovery))
            }
            Err(_) => {
                let recovery = self.wire.recover().await;
                Err(with_cleanup(DebugError::Timeout, recovery))
            }
        }
    }
}

async fn deliver(
    delivery: oneshot::Sender<Result<Value>>,
    receipt: oneshot::Receiver<()>,
    result: Result<Value>,
) -> bool {
    if delivery.send(result).is_err() {
        return false;
    }
    matches!(timeout(Duration::from_secs(1), receipt).await, Ok(Ok(())))
}

fn invalid(message: impl Into<String>) -> DebugError {
    DebugError::InvalidParameter {
        message: message.into(),
    }
}

fn target(message: impl Into<String>) -> DebugError {
    DebugError::Target {
        message: message.into(),
    }
}

fn unsupported(message: impl Into<String>) -> DebugError {
    DebugError::NotSupported {
        message: message.into(),
    }
}

fn with_cleanup(error: DebugError, cleanup: Result<Value>) -> DebugError {
    match cleanup {
        Ok(_) => error,
        Err(cleanup) => target(format!("{error}; recovery/cleanup failed: {cleanup}")),
    }
}
