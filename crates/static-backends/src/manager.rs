use crate::catalogue::Operation;
use crate::{create, reference, RuntimeConfig, Session};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

const MAX_DATABASES: usize = 16;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);

struct Entry {
    tool: String,
    target: Value,
    session: Arc<dyn Session>,
    _permit: OwnedSemaphorePermit,
}

struct PendingSession {
    session: Arc<dyn Session>,
    armed: bool,
    permit: Option<OwnedSemaphorePermit>,
    cleanups: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<Result<Value>>>>>,
}

impl Drop for PendingSession {
    fn drop(&mut self) {
        if self.armed {
            let session = self.session.clone();
            let permit = self.permit.take();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let cleanup = runtime.spawn(async move {
                    let _permit = permit;
                    tokio::time::timeout(
                        CLEANUP_TIMEOUT,
                        session.call("close_database", json!({"save": false})),
                    )
                    .await
                    .map_err(|_| DebugError::Timeout)
                    .and_then(|result| result)
                });
                if let Ok(mut guard) = self.cleanups.lock() {
                    guard.retain(|task| !task.is_finished());
                    guard.push(cleanup);
                }
            }
        }
    }
}

pub struct StaticManager {
    sessions: RwLock<HashMap<String, Entry>>,
    lifecycle: Mutex<()>,
    next_id: AtomicU64,
    closing: AtomicBool,
    permits: Arc<Semaphore>,
    cleanups: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<Result<Value>>>>>,
}

impl Default for StaticManager {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            lifecycle: Mutex::new(()),
            next_id: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            permits: Arc::new(Semaphore::new(MAX_DATABASES)),
            cleanups: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

impl StaticManager {
    pub async fn call(
        &self,
        tool: &str,
        operation: &str,
        session_id: Option<&str>,
        arguments: Value,
    ) -> Result<Value> {
        if tool != "ida" {
            return Err(DebugError::NotSupported {
                message: format!("Unknown static tool '{tool}'"),
            });
        }
        let parsed = Operation::parse(operation, arguments)?;
        let normalized = parsed.arguments()?;
        match &parsed {
            Operation::ListDatabases {} => {
                if session_id.is_some() {
                    return Err(DebugError::InvalidParameter {
                        message: "list_databases does not accept session_id".into(),
                    });
                }
                return Ok(json!({ "databases": self.list_databases().await }));
            }
            Operation::Reference {
                query,
                offset,
                limit,
            } => {
                let ida_dir = crate::ida::find_ida_install_dir();
                return reference::lookup(query, *offset, *limit, ida_dir.as_deref());
            }
            Operation::OpenDatabase { executable, .. } => {
                let requested_id = validate_optional_session_id(session_id)?;
                if self.closing.load(Ordering::Acquire) {
                    return Err(DebugError::InvalidParameter {
                        message: "Server is shutting down".into(),
                    });
                }
                let _guard = self.lifecycle.lock().await;
                if self.closing.load(Ordering::Acquire) {
                    return Err(DebugError::InvalidParameter {
                        message: "Server is shutting down".into(),
                    });
                }
                if let Some(ref existing_id) = requested_id {
                    if self.sessions.read().await.contains_key(existing_id) {
                        return Err(DebugError::InvalidParameter {
                            message: format!("IDA database session '{existing_id}' already exists"),
                        });
                    }
                }
                let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
                    DebugError::InvalidParameter {
                        message: format!(
                            "Maximum number of static databases ({MAX_DATABASES}) reached"
                        ),
                    }
                })?;
                let id = requested_id.unwrap_or_else(|| {
                    format!("ida-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
                });
                let worker = create(
                    tool,
                    RuntimeConfig {
                        executable: executable.clone(),
                        timeout_ms: parsed.timeout_ms(),
                    },
                )
                .await?;
                let mut pending = PendingSession {
                    session: worker.clone(),
                    armed: true,
                    permit: Some(permit),
                    cleanups: self.cleanups.clone(),
                };
                let mut result = match worker.call("open_database", normalized.clone()).await {
                    Ok(value) => value,
                    Err(error) => {
                        pending.armed = false;
                        let cleanup = worker.call("shutdown", json!({})).await;
                        return match cleanup {
                            Ok(_) | Err(DebugError::Target { .. }) => Err(error),
                            Err(cleanup_error) => Err(DebugError::Target {
                                message: format!(
                                    "{error}; IDA worker cleanup failed: {cleanup_error}"
                                ),
                            }),
                        };
                    }
                };
                if let Some(object) = result.as_object_mut() {
                    object.insert("session_id".into(), json!(id));
                    object.insert("database_id".into(), json!(id));
                }
                let entry_permit = pending.permit.take().ok_or_else(|| DebugError::Target {
                    message: "Missing IDA session capacity permit".into(),
                })?;
                self.sessions.write().await.insert(
                    id.clone(),
                    Entry {
                        tool: tool.to_string(),
                        target: result.clone(),
                        session: worker,
                        _permit: entry_permit,
                    },
                );
                pending.armed = false;
                return Ok(result);
            }
            _ => {}
        }

        let id = session_id
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| DebugError::InvalidParameter {
                message: "session_id is required for this static.ida operation".into(),
            })?;
        let entry_session = {
            let guard = self.sessions.read().await;
            let entry = guard
                .get(id)
                .ok_or_else(|| DebugError::SessionNotFound { id: id.to_string() })?;
            entry.session.clone()
        };

        if matches!(parsed, Operation::CloseDatabase { .. }) {
            let _guard = self.lifecycle.lock().await;
            let result = entry_session.call("close_database", normalized).await;
            let removed = self.sessions.write().await.remove(id);
            if removed.is_none() {
                return Err(DebugError::SessionNotFound { id: id.to_string() });
            }
            let mut value = result?;
            if let Some(object) = value.as_object_mut() {
                object.insert("session_id".into(), json!(id));
                object.insert("database_id".into(), json!(id));
            }
            return Ok(value);
        }

        let mut value = entry_session.call(operation, normalized).await?;
        if let Some(object) = value.as_object_mut() {
            object.entry("session_id").or_insert_with(|| json!(id));
        }
        Ok(value)
    }

    pub async fn list_databases(&self) -> Vec<Value> {
        let guard = self.sessions.read().await;
        let mut items: Vec<Value> = guard
            .iter()
            .map(|(id, entry)| {
                let mut value = entry.target.clone();
                if let Some(object) = value.as_object_mut() {
                    object.insert("session_id".into(), json!(id));
                    object.insert("database_id".into(), json!(id));
                    object.insert("tool".into(), json!(entry.tool));
                }
                value
            })
            .collect();
        items.sort_by(|a, b| a["session_id"].as_str().cmp(&b["session_id"].as_str()));
        items
    }

    pub async fn close_all(&self) -> Result<()> {
        self.closing.store(true, Ordering::Release);
        let _guard = self.lifecycle.lock().await;
        let drained: Vec<(String, Entry)> = self.sessions.write().await.drain().collect();
        let mut errors = Vec::new();
        for (id, entry) in drained {
            match tokio::time::timeout(
                CLEANUP_TIMEOUT,
                entry.session.call("close_database", json!({"save": false})),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => errors.push(format!("{id}: {error}")),
                Err(_) => errors.push(format!("{id}: close_database timed out")),
            }
        }
        let pending_tasks: Vec<_> = self
            .cleanups
            .lock()
            .map(|mut guard| guard.drain(..).collect())
            .unwrap_or_default();
        for task in pending_tasks {
            if let Ok(Err(error)) = task.await {
                errors.push(error.to_string());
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

fn validate_optional_session_id(session_id: Option<&str>) -> Result<Option<String>> {
    match session_id {
        None => Ok(None),
        Some(id) => {
            if id.trim().is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
                return Err(DebugError::InvalidParameter {
                    message: "session_id must contain 1 to 256 bytes of non-control text".into(),
                });
            }
            Ok(Some(id.to_string()))
        }
    }
}
