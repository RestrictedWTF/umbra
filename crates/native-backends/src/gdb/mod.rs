mod mi_parser;
mod native_api;
mod operations;
mod worker;

use crate::{BackendFuture, RuntimeConfig, Session};
use common::Result;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Mutex;
use worker::Worker;

pub(crate) const OPERATIONS: &[&str] = &[
    "launch",
    "attach",
    "open_dump",
    "connect",
    "detach",
    "status",
    "resume",
    "break",
    "cancel",
    "wait",
    "step",
    "run_until",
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
    "symbols_reload",
    "memory_query",
    "memory_search",
    "memory_export",
    "dump_write",
];

pub(crate) async fn create(config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    Ok(Arc::new(GdbSession {
        worker: Worker::spawn(config).await?,
        operations: Mutex::new(()),
        launched: Mutex::new(false),
        native_api: Mutex::new(false),
    }))
}

struct GdbSession {
    worker: Arc<Worker>,
    operations: Mutex<()>,
    launched: Mutex<bool>,
    native_api: Mutex<bool>,
}

impl Session for GdbSession {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a> {
        Box::pin(async move {
            let bypass = matches!(
                operation,
                "break" | "cancel" | "wait" | "status" | "poll_events" | "detach"
            );
            let _operation = if bypass {
                None
            } else {
                Some(self.operations.lock().await)
            };
            let mut cancellation = if matches!(
                operation,
                "launch"
                    | "attach"
                    | "connect"
                    | "open_dump"
                    | "resume"
                    | "step"
                    | "run_until"
                    | "restart"
            ) {
                Some(self.worker.guard())
            } else {
                None
            };
            let result = operations::dispatch(self, operation, arguments).await;
            let state = self.worker.snapshot();
            if result.is_ok()
                || state.closing
                || matches!(
                    state.state.as_str(),
                    "empty" | "stopped" | "exited" | "detached" | "closed"
                )
            {
                if let Some(cancellation) = cancellation.as_mut() {
                    cancellation.complete();
                }
            }
            result
        })
    }

    fn is_closed(&self) -> bool {
        !self.worker.snapshot().alive
    }
}
