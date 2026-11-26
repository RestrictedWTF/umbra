use crate::{catalogue::Operation, create, RuntimeConfig, Session};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore};

const MAX_SESSIONS: usize = 16;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(12);

type CleanupTasks = Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<Result<Value>>>>>;

struct Entry {
    backend: String,
    target: Value,
    session: Arc<dyn Session>,
    _permit: OwnedSemaphorePermit,
}

struct PendingSession {
    session: Arc<dyn Session>,
    armed: bool,
    permit: Option<OwnedSemaphorePermit>,
    cleanups: CleanupTasks,
}

impl Drop for PendingSession {
    fn drop(&mut self) {
        if self.armed {
            let session = self.session.clone();
            let permit = self.permit.take();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let cleanup = runtime.spawn(async move {
                    let _permit = permit;
                    let result =
                        tokio::time::timeout(CLEANUP_TIMEOUT, session.call("detach", json!({})))
                            .await
                            .map_err(|_| DebugError::Timeout)
                            .and_then(|result| result);
                    if let Err(error) = &result {
                        eprintln!("Cancelled native session cleanup failed: {error}");
                    }
                    result
                });
                let mut cleanups = self.cleanups.lock().unwrap();
                cleanups.retain(|task| !task.is_finished());
                cleanups.push(cleanup);
            }
        }
    }
}

pub struct Manager {
    sessions: RwLock<HashMap<String, Entry>>,
    lifecycle: Mutex<()>,
    next_id: AtomicU64,
    closing: AtomicBool,
    stopping: Notify,
    capacity: Arc<Semaphore>,
    cleanups: CleanupTasks,
}

impl Default for Manager {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            stopping: Notify::new(),
            capacity: Arc::new(Semaphore::new(MAX_SESSIONS)),
            cleanups: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

impl Manager {
    pub async fn call(
        &self,
        backend: &str,
        operation: &str,
        session_id: Option<&str>,
        arguments: Value,
    ) -> Result<Value> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(DebugError::NotAttached);
        }
        if !matches!(backend, "gdb" | "lldb" | "x64dbg") {
            return Err(DebugError::NotSupported {
                message: format!("Unknown native backend '{backend}'"),
            });
        }
        let request = Operation::parse(operation, arguments)?;
        if operation == "list_sessions" {
            let sessions = self.sessions.read().await;
            let entries: Vec<_> = sessions
                .iter()
                .filter(|(_, entry)| entry.backend == backend)
                .map(|(id, entry)| {
                    json!({"session_id":id,"tool":entry.backend,"target":entry.target})
                })
                .collect();
            return Ok(json!({"tool":backend,"sessions":entries}));
        }
        if !crate::supported_operations(backend).contains(&operation) {
            return Err(DebugError::NotSupported {
                message: format!("Backend '{backend}' does not implement '{operation}'"),
            });
        }
        let arguments = request.arguments()?;
        if request.creates_session() {
            return self
                .open(backend, operation, session_id, request, arguments)
                .await;
        }
        let id =
            session_id
                .filter(|id| !id.is_empty())
                .ok_or_else(|| DebugError::InvalidParameter {
                    message: "session_id is required for this operation".into(),
                })?;
        let session = self.session(backend, id).await?;
        let result = tokio::time::timeout(
            Duration::from_millis(request.timeout_ms() as u64 + 10000),
            session.call(operation, arguments),
        )
        .await
        .map_err(|_| DebugError::Timeout)??;
        if operation == "detach" {
            self.sessions.write().await.remove(id);
        }
        Ok(result)
    }

    async fn session(&self, backend: &str, id: &str) -> Result<Arc<dyn Session>> {
        let sessions = self.sessions.read().await;
        let entry = sessions
            .get(id)
            .ok_or_else(|| DebugError::SessionNotFound { id: id.into() })?;
        if entry.backend != backend {
            return Err(DebugError::InvalidParameter {
                message: format!("Session '{id}' belongs to '{}'", entry.backend),
            });
        }
        Ok(entry.session.clone())
    }

    async fn open(
        &self,
        backend: &str,
        operation: &str,
        supplied_id: Option<&str>,
        request: Operation,
        arguments: Value,
    ) -> Result<Value> {
        let _lifecycle = self.lifecycle.lock().await;
        let stopping = self.stopping.notified();
        tokio::pin!(stopping);
        stopping.as_mut().enable();
        if self.closing.load(Ordering::SeqCst) {
            return Err(DebugError::NotAttached);
        }
        let permit = self.capacity.clone().try_acquire_owned().map_err(|_| {
            DebugError::InvalidParameter {
                message: "native worker session limit reached, including pending cleanup".into(),
            }
        })?;
        let id = match supplied_id {
            Some(id)
                if !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) =>
            {
                id.to_string()
            }
            Some(_) => {
                return Err(DebugError::InvalidParameter {
                    message: "session_id must contain 1 to 128 letters, digits, '_' or '-'".into(),
                });
            }
            None => format!(
                "{backend}-{}-{}",
                std::process::id(),
                self.next_id.fetch_add(1, Ordering::Relaxed)
            ),
        };
        {
            let sessions = self.sessions.read().await;
            if sessions.contains_key(&id) || sessions.len() >= MAX_SESSIONS {
                return Err(DebugError::InvalidParameter {
                    message: "session_id already exists or the backend session limit was reached"
                        .into(),
                });
            }
        }
        let creation = tokio::time::timeout(
            Duration::from_millis(request.timeout_ms() as u64 + 10000),
            create(
                backend,
                RuntimeConfig {
                    executable: request.runtime(),
                    timeout_ms: request.timeout_ms(),
                },
            ),
        );
        let worker = tokio::select! {
            biased;
            _ = &mut stopping => return Err(DebugError::NotAttached),
            result = creation => result.map_err(|_| DebugError::Timeout)??,
        };
        let mut pending = PendingSession {
            session: worker.clone(),
            armed: true,
            permit: Some(permit),
            cleanups: self.cleanups.clone(),
        };
        let opening = tokio::time::timeout(
            Duration::from_millis(request.timeout_ms() as u64 + 10000),
            worker.call(operation, arguments.clone()),
        );
        let opened = tokio::select! {
            biased;
            _ = &mut stopping => return Err(DebugError::NotAttached),
            result = opening => result.map_err(|_| DebugError::Timeout).and_then(|result| result),
        };
        let mut result = match opened {
            Ok(result) => result,
            Err(error) => {
                let cleanup =
                    tokio::time::timeout(CLEANUP_TIMEOUT, worker.call("detach", json!({}))).await;
                if matches!(cleanup, Ok(Ok(_))) {
                    pending.armed = false;
                    return Err(error);
                }
                return Err(DebugError::Target {
                    message: format!("{error}; failed session cleanup: {cleanup:?}"),
                });
            }
        };
        let target = json!({"operation":operation,"program":arguments.get("program"),"pid":arguments.get("pid"),"endpoint":arguments.get("endpoint"),"path":arguments.get("path")});
        self.sessions.write().await.insert(
            id.clone(),
            Entry {
                backend: backend.into(),
                target,
                session: worker,
                _permit: pending.permit.take().unwrap(),
            },
        );
        pending.armed = false;
        if !result.is_object() {
            result = json!({"result":result});
        }
        result["session_id"] = json!(id);
        result["tool"] = json!(backend);
        Ok(result)
    }

    pub async fn close_all(&self) -> Result<()> {
        self.closing.store(true, Ordering::SeqCst);
        self.stopping.notify_waiters();
        let _lifecycle = self.lifecycle.lock().await;
        let sessions: Vec<_> = self
            .sessions
            .read()
            .await
            .iter()
            .map(|(id, entry)| (id.clone(), entry.session.clone()))
            .collect();
        let mut tasks = tokio::task::JoinSet::new();
        let cleanups = std::mem::take(&mut *self.cleanups.lock().unwrap());
        for cleanup in cleanups {
            tasks.spawn(async move {
                let result = cleanup
                    .await
                    .map_err(|error| DebugError::Target {
                        message: format!("cancelled session cleanup task failed: {error}"),
                    })
                    .and_then(|result| result);
                (None, result)
            });
        }
        for (id, session) in sessions {
            tasks.spawn(async move {
                let result =
                    tokio::time::timeout(CLEANUP_TIMEOUT, session.call("detach", json!({})))
                        .await
                        .map_err(|_| DebugError::Timeout)
                        .and_then(|result| result);
                (Some(id), result)
            });
        }
        let mut errors = Vec::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((id, Ok(_))) => {
                    if let Some(id) = id {
                        self.sessions.write().await.remove(&id);
                    }
                }
                Ok((id, Err(error))) => errors.push(format!(
                    "{}: {error}",
                    id.as_deref().unwrap_or("cancelled opening")
                )),
                Err(error) => errors.push(format!("backend cleanup task failed: {error}")),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(DebugError::Target {
                message: errors.join("; "),
            })
        }
    }
}
