use common::{DebugError, Result};
use debugger::DebugEvent;
use debugger::DebugSession;
use models::{
    AttachResult, BreakpointListResult, BreakpointSetResult, DisassemblyResult, DriverListResult,
    EtwResult, ExtensionResult, HandleListResult, MemoryRegion, MemoryWriteResult,
    ModuleListResult, ProcessListResult, RegisterState, SessionCreateParams, SessionInfo,
    StackTraceResult, SymbolLookupResult, ThreadListResult, TypeResolveResult,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

const MAX_SESSIONS: usize = 16;

fn validate_session_id(id: &str) -> Result<()> {
    if id.trim().is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return Err(DebugError::InvalidParameter {
            message: "session_id must contain 1 to 256 bytes of non-control text".into(),
        });
    }
    Ok(())
}

async fn cleanup_failed_session(session: &DebugSession, error: DebugError) -> DebugError {
    match session.shutdown().await {
        Ok(()) => error,
        Err(cleanup) => DebugError::Target {
            message: format!("{error}; session cleanup failed: {cleanup}"),
        },
    }
}

pub struct SessionEntry {
    pub id: String,
    pub session: Arc<DebugSession>,
    launch: Option<(String, Option<String>)>,
}

#[derive(Clone, Default)]
pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<String, SessionEntry>>>,
    lifecycle: Arc<Mutex<()>>,
    pub(crate) backends: Arc<native_backends::Manager>,
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("session_count", &"<opaque>")
            .finish()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn get(&self, session_id: &str) -> Result<Arc<DebugSession>> {
        let sessions = self.sessions.read().await;
        sessions
            .get(session_id)
            .map(|e| e.session.clone())
            .ok_or_else(|| DebugError::SessionNotFound {
                id: session_id.to_string(),
            })
    }

    pub async fn create(&self, params: SessionCreateParams) -> Result<AttachResult> {
        if !matches!(params.target_type.as_str(), "process" | "kernel" | "dump") {
            return Err(DebugError::InvalidParameter {
                message: "target_type must be process, kernel, or dump".into(),
            });
        }
        if params.target_type == "process"
            && params
                .target
                .parse::<u32>()
                .ok()
                .filter(|pid| *pid > 0)
                .is_none()
        {
            return Err(DebugError::InvalidParameter {
                message: "pid must be a positive operating-system process ID".into(),
            });
        }
        let id = params
            .session_id
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        validate_session_id(&id)?;
        let target = params.target.clone();

        {
            let sessions = self.sessions.write().await;
            if sessions.contains_key(&id) {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Session ID '{}' already exists. Destroy it first before reusing the ID.",
                        id
                    ),
                });
            }
            if sessions.len() >= MAX_SESSIONS {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Maximum number of sessions ({}) reached. Destroy an existing session first.",
                        MAX_SESSIONS
                    ),
                });
            }
        }

        let mut session =
            DebugSession::create(params.target_type.clone(), params.target.clone()).await?;
        session.id = id.clone();

        if params.target_type == "process" {
            match params.target.parse::<u32>() {
                Ok(pid) => {
                    if let Err(e) = session.attach_process(pid).await {
                        return Err(cleanup_failed_session(&session, e).await);
                    }
                }
                Err(_) => {
                    return Err(common::DebugError::InvalidParameter {
                        message: format!("Invalid PID for process target: {}", params.target),
                    });
                }
            }
        } else if params.target_type == "kernel" {
            if let Err(e) = session.attach_kernel(&params.target).await {
                return Err(cleanup_failed_session(&session, e).await);
            }
        } else if params.target_type == "dump" {
            if let Err(e) = session.open_dump_file(&params.target).await {
                return Err(cleanup_failed_session(&session, e).await);
            }
        } else {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "Unknown target_type '{}'. Supported: process, kernel, dump",
                    params.target_type
                ),
            });
        }

        {
            let mut sessions = self.sessions.write().await;
            if sessions.contains_key(&id) {
                drop(sessions);
                return Err(cleanup_failed_session(&session, DebugError::InvalidParameter {
                    message: format!(
                        "Session ID '{}' was created concurrently by another request. Try again with a different ID.",
                        id
                    ),
                }).await);
            }
            if sessions.len() >= MAX_SESSIONS {
                drop(sessions);
                return Err(cleanup_failed_session(
                    &session,
                    DebugError::InvalidParameter {
                        message: format!(
                            "Maximum number of sessions ({}) reached concurrently. Try again.",
                            MAX_SESSIONS
                        ),
                    },
                )
                .await);
            }
            sessions.insert(
                id.clone(),
                SessionEntry {
                    id: id.clone(),
                    session: Arc::new(session),
                    launch: None,
                },
            );
        }

        Ok(AttachResult {
            session_id: id,
            status: "attached".to_string(),
            target,
        })
    }

    pub async fn destroy(&self, session_id: String) -> Result<String> {
        let _lifecycle = self.lifecycle.lock().await;
        let session = self.get(&session_id).await?;
        let sid = session_id.clone();
        match tokio::task::spawn_blocking(move || etw::stop_trace(&sid))
            .await
            .map_err(|e| DebugError::Target {
                message: format!("ETW cleanup task failed: {e}"),
            })? {
            Ok(_) | Err(DebugError::InvalidParameter { .. }) => {}
            Err(error) => return Err(error),
        }
        session.shutdown().await?;
        {
            let mut sessions = self.sessions.write().await;
            if sessions
                .get(&session_id)
                .is_some_and(|entry| Arc::ptr_eq(&entry.session, &session))
            {
                sessions.remove(&session_id);
            }
        }
        Ok(format!("Session {} destroyed", session_id))
    }

    pub async fn destroy_all(&self) -> Result<()> {
        let ids: Vec<_> = self.sessions.read().await.keys().cloned().collect();
        let mut failures = Vec::new();
        if let Err(error) = self.backends.close_all().await {
            failures.push(error.to_string());
        }
        for id in ids {
            if let Err(error) = self.destroy(id.clone()).await {
                failures.push(format!("{id}: {error}"));
            }
        }
        if let Err(error) = tokio::task::spawn_blocking(etw::force_stop_trace)
            .await
            .map_err(|e| DebugError::Target {
                message: e.to_string(),
            })
            .and_then(|r| r)
        {
            failures.push(error.to_string());
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(DebugError::Target {
                message: failures.join("; "),
            })
        }
    }

    pub async fn launch(
        &self,
        command_line: String,
        directory: Option<String>,
        session_id: Option<String>,
    ) -> Result<serde_json::Value> {
        let id = session_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        validate_session_id(&id)?;
        {
            let sessions = self.sessions.read().await;
            if sessions.contains_key(&id) || sessions.len() >= MAX_SESSIONS {
                return Err(DebugError::InvalidParameter {
                    message: "Session ID already exists or session limit reached".into(),
                });
            }
        }
        let mut session = DebugSession::create("process".into(), command_line.clone()).await?;
        session.id = id.clone();
        let mut output = match session
            .native(models::native::NativeOperation::Launch {
                command_line: command_line.clone(),
                directory: directory.clone(),
            })
            .await
        {
            Ok(value) => value,
            Err(error) => {
                let cleanup = session.shutdown().await;
                return Err(match cleanup {
                    Ok(()) => error,
                    Err(cleanup) => DebugError::Target {
                        message: format!("{error}; cleanup failed: {cleanup}"),
                    },
                });
            }
        };
        let session = Arc::new(session);
        {
            let mut sessions = self.sessions.write().await;
            if sessions.contains_key(&id) || sessions.len() >= MAX_SESSIONS {
                drop(sessions);
                let _ = session
                    .native(models::native::NativeOperation::Terminate {})
                    .await;
                session.shutdown().await?;
                return Err(DebugError::InvalidParameter {
                    message:
                        "Concurrent session creation used this ID or reached the session limit"
                            .into(),
                });
            }
            sessions.insert(
                id.clone(),
                SessionEntry {
                    id: id.clone(),
                    session,
                    launch: Some((command_line, directory)),
                },
            );
        }
        output["session_id"] = serde_json::Value::String(id);
        Ok(output)
    }

    pub async fn restart(&self, id: &str) -> Result<serde_json::Value> {
        let (session, launch) = {
            let sessions = self.sessions.read().await;
            let entry = sessions
                .get(id)
                .ok_or_else(|| DebugError::SessionNotFound { id: id.into() })?;
            (entry.session.clone(), entry.launch.clone())
        };
        let (command_line, directory) = launch.ok_or_else(|| DebugError::NotSupported {
            message: "Only targets launched by Umbra can be restarted".into(),
        })?;
        let state = session
            .native(models::native::NativeOperation::Status {})
            .await?;
        if state["state"] != "no_target" {
            if state["state"] == "running" {
                session.break_execution().await?;
            }
            session
                .native(models::native::NativeOperation::Terminate {})
                .await?;
        }
        self.destroy(id.into()).await?;
        self.launch(command_line, directory, Some(id.into())).await
    }

    pub async fn list(&self) -> Result<Vec<SessionInfo>> {
        let sessions = self.sessions.read().await;
        Ok(sessions
            .values()
            .map(|e| SessionInfo {
                id: e.id.clone(),
                target_type: e.session.target_type.clone(),
                target: e.session.target.clone(),
                status: "active".to_string(),
            })
            .collect())
    }

    pub async fn break_execution(&self, session_id: &str) -> Result<String> {
        let session = self.get(session_id).await?;
        session.break_execution().await?;
        Ok("Execution broken".to_string())
    }

    pub async fn resume(&self, session_id: &str) -> Result<String> {
        let session = self.get(session_id).await?;
        session.resume().await?;
        Ok("Execution resumed".to_string())
    }

    pub async fn step(&self, session_id: &str) -> Result<String> {
        let session = self.get(session_id).await?;
        session.step().await?;
        Ok("Step executed".to_string())
    }

    pub async fn read_memory(
        &self,
        session_id: &str,
        address: u64,
        size: u32,
    ) -> Result<MemoryRegion> {
        let session = self.get(session_id).await?;
        let data = session.read_memory(address, size).await?;
        let hex = common::to_hex(&data);
        let truncated = data.len() < size as usize;
        Ok(MemoryRegion {
            address,
            size: data.len(),
            data,
            hex,
            truncated,
        })
    }

    pub async fn write_memory(
        &self,
        session_id: &str,
        address: u64,
        data: Vec<u8>,
    ) -> Result<MemoryWriteResult> {
        let session = self.get(session_id).await?;
        let written = session.write_memory(address, &data).await?;
        Ok(MemoryWriteResult {
            address,
            bytes_written: written,
            status: "ok".to_string(),
        })
    }

    pub async fn get_registers(&self, session_id: &str) -> Result<RegisterState> {
        let session = self.get(session_id).await?;
        session.get_registers().await
    }

    pub async fn stack_trace(
        &self,
        session_id: &str,
        max_frames: Option<u32>,
    ) -> Result<StackTraceResult> {
        let session = self.get(session_id).await?;
        let max = max_frames.unwrap_or(64);
        let frames = session.stack_trace(max).await?;
        Ok(StackTraceResult { frames })
    }

    pub async fn list_modules(&self, session_id: &str) -> Result<ModuleListResult> {
        let session = self.get(session_id).await?;
        let modules = session.list_modules().await?;
        Ok(ModuleListResult { modules })
    }

    pub async fn list_processes(&self, session_id: &str) -> Result<ProcessListResult> {
        let session = self.get(session_id).await?;
        let processes = session.list_processes().await?;
        Ok(ProcessListResult { processes })
    }

    pub async fn list_threads(&self, session_id: &str) -> Result<ThreadListResult> {
        let session = self.get(session_id).await?;
        let threads = session.list_threads().await?;
        Ok(ThreadListResult { threads })
    }

    pub async fn lookup_symbol(
        &self,
        session_id: &str,
        symbol: String,
    ) -> Result<SymbolLookupResult> {
        let session = self.get(session_id).await?;
        let sym = session.lookup_symbol(&symbol).await?;
        Ok(SymbolLookupResult { symbols: vec![sym] })
    }

    pub async fn resolve_type(
        &self,
        session_id: &str,
        type_name: String,
    ) -> Result<TypeResolveResult> {
        let session = self.get(session_id).await?;
        let t = session.resolve_type(&type_name).await?;
        Ok(TypeResolveResult { types: vec![t] })
    }

    pub async fn disassemble(
        &self,
        session_id: &str,
        address: u64,
        count: Option<u32>,
    ) -> Result<DisassemblyResult> {
        let session = self.get(session_id).await?;
        let (instructions, truncated) = session.disassemble(address, count).await?;
        let end_address = instructions
            .last()
            .map(|i| i.address + i.length as u64)
            .unwrap_or(address);
        Ok(DisassemblyResult {
            instructions,
            start_address: address,
            end_address,
            truncated,
        })
    }

    pub async fn set_breakpoint(
        &self,
        session_id: &str,
        address: u64,
    ) -> Result<BreakpointSetResult> {
        let session = self.get(session_id).await?;
        session.set_breakpoint(address).await
    }

    pub async fn remove_breakpoint(&self, session_id: &str, id: u32) -> Result<String> {
        let session = self.get(session_id).await?;
        session.remove_breakpoint(id).await?;
        Ok(format!("Breakpoint {} removed", id))
    }

    pub async fn list_breakpoints(&self, session_id: &str) -> Result<BreakpointListResult> {
        let session = self.get(session_id).await?;
        let breakpoints = session.list_breakpoints().await?;
        Ok(BreakpointListResult { breakpoints })
    }

    pub async fn list_drivers(&self, session_id: &str) -> Result<DriverListResult> {
        let session = self.get(session_id).await?;
        let drivers = session.list_drivers().await?;
        Ok(DriverListResult { drivers })
    }

    pub async fn list_handles(&self, session_id: &str, pid: u32) -> Result<HandleListResult> {
        let session = self.get(session_id).await?;
        let handles = session.list_handles(pid).await?;
        Ok(HandleListResult { handles })
    }

    pub async fn invoke_extension(
        &self,
        session_id: &str,
        command: String,
    ) -> Result<ExtensionResult> {
        let session = self.get(session_id).await?;
        session.invoke_extension(&command).await
    }

    pub async fn etw_start(&self, session_id: &str, provider_name: &str) -> Result<String> {
        let _lifecycle = self.lifecycle.lock().await;
        self.get(session_id).await?;
        let session_id = session_id.to_string();
        let provider_name = provider_name.to_string();
        tokio::task::spawn_blocking(move || etw::start_trace(&session_id, &provider_name))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("ETW start thread panicked: {}", e),
            })?
    }

    pub async fn etw_stop(&self, session_id: &str) -> Result<String> {
        let _lifecycle = self.lifecycle.lock().await;
        self.get(session_id).await?;
        let session_id = session_id.to_string();
        tokio::task::spawn_blocking(move || etw::stop_trace(&session_id))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("ETW stop thread panicked: {}", e),
            })?
    }

    pub async fn etw_events(&self, session_id: &str, limit: Option<usize>) -> Result<EtwResult> {
        etw::validate_drain_limit(limit)?;
        self.get(session_id).await?;
        let session_id = session_id.to_string();
        tokio::task::spawn_blocking(move || etw::events(&session_id, limit))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("ETW events task panicked: {}", e),
            })?
    }

    pub async fn poll_events(&self, session_id: &str) -> Result<Vec<DebugEvent>> {
        let session = self.get(session_id).await?;
        session.poll_events().await
    }
}
