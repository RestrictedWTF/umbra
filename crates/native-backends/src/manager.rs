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
        .map_err(|_| DebugError::Timeout)
        .and_then(|result| result);
        if operation == "detach" {
            if result.is_ok() || session.is_closed() {
                let mut sessions = self.sessions.write().await;
                if sessions
                    .get(id)
                    .is_some_and(|entry| Arc::ptr_eq(&entry.session, &session))
                {
                    sessions.remove(id);
                }
            }
            return result;
        }
        result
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
                (None, result, true)
            });
        }
        for (id, session) in sessions {
            tasks.spawn(async move {
                let result =
                    tokio::time::timeout(CLEANUP_TIMEOUT, session.call("detach", json!({})))
                        .await
                        .map_err(|_| DebugError::Timeout)
                        .and_then(|result| result);
                let retired = result.is_ok() || session.is_closed();
                (Some(id), result, retired)
            });
        }
        let mut errors = Vec::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((id, outcome, retired)) => {
                    if let (Some(id), true) = (&id, retired) {
                        self.sessions.write().await.remove(id);
                    }
                    if let Err(error) = outcome {
                        errors.push(format!(
                            "{}: {error}",
                            id.as_deref().unwrap_or("cancelled opening")
                        ));
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BackendFuture;
    use std::sync::atomic::AtomicUsize;

    struct MockSession {
        closed: AtomicBool,
        detach_attempts: AtomicUsize,
        fail_until_attempt: usize,
    }

    impl MockSession {
        fn new(closed: bool, fail_until_attempt: usize) -> Arc<Self> {
            Arc::new(Self {
                closed: AtomicBool::new(closed),
                detach_attempts: AtomicUsize::new(0),
                fail_until_attempt,
            })
        }
    }

    impl Session for MockSession {
        fn call<'a>(&'a self, operation: &'a str, _arguments: Value) -> BackendFuture<'a> {
            let op = operation.to_owned();
            Box::pin(async move {
                if op == "detach" {
                    let attempt = self.detach_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if self.closed.load(Ordering::Acquire) {
                        return Err(DebugError::Target {
                            message: "x64dbg worker is closed".into(),
                        });
                    }
                    if attempt <= self.fail_until_attempt {
                        return Err(DebugError::Target {
                            message: "Target detach timed out".into(),
                        });
                    }
                    self.closed.store(true, Ordering::Release);
                    return Ok(json!({"detached": true}));
                }
                Ok(json!({}))
            })
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Acquire)
        }
    }

    impl Manager {
        async fn insert_mock_session(&self, backend: &str, id: &str, session: Arc<dyn Session>) {
            let permit = self.capacity.clone().try_acquire_owned().unwrap();
            self.sessions.write().await.insert(
                id.to_string(),
                Entry {
                    backend: backend.to_string(),
                    target: json!({"operation": "launch"}),
                    session,
                    _permit: permit,
                },
            );
        }
    }

    #[tokio::test]
    async fn recoverable_detach_failure_preserves_session_for_retry_while_closed_worker_frees_slot()
    {
        let manager = Manager::default();
        let recoverable = MockSession::new(false, 1);
        manager
            .insert_mock_session("x64dbg", "s-recover", recoverable.clone())
            .await;

        let err = manager
            .call("x64dbg", "detach", Some("s-recover"), json!({}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Target detach timed out"));
        assert_eq!(manager.capacity.available_permits(), MAX_SESSIONS - 1);
        assert!(manager.sessions.read().await.contains_key("s-recover"));

        let retry = manager
            .call("x64dbg", "detach", Some("s-recover"), json!({}))
            .await
            .unwrap();
        assert_eq!(retry["detached"], true);
        assert_eq!(manager.capacity.available_permits(), MAX_SESSIONS);
        assert!(!manager.sessions.read().await.contains_key("s-recover"));

        for i in 0..(MAX_SESSIONS - 1) {
            manager
                .insert_mock_session("x64dbg", &format!("live-{i}"), MockSession::new(false, 0))
                .await;
        }
        let dead = MockSession::new(true, 0);
        manager
            .insert_mock_session("x64dbg", "dead-worker", dead)
            .await;
        assert_eq!(manager.capacity.available_permits(), 0);

        let blocked = manager
            .call("x64dbg", "launch", None, json!({"program": "C:\\test.exe"}))
            .await
            .unwrap_err();
        assert!(blocked.to_string().contains("session limit reached"));

        let dead_err = manager
            .call("x64dbg", "detach", Some("dead-worker"), json!({}))
            .await
            .unwrap_err();
        assert!(dead_err.to_string().contains("x64dbg worker is closed"));
        assert!(!manager.sessions.read().await.contains_key("dead-worker"));
        assert_eq!(manager.capacity.available_permits(), 1);

        manager
            .insert_mock_session("x64dbg", "reused-slot", MockSession::new(false, 0))
            .await;
        assert_eq!(manager.capacity.available_permits(), 0);
    }

    #[tokio::test]
    async fn close_all_retires_closed_workers_while_reporting_cleanup_errors() {
        let manager = Manager::default();
        manager
            .insert_mock_session("x64dbg", "dead-close", MockSession::new(true, 0))
            .await;
        manager
            .insert_mock_session("x64dbg", "live-ok", MockSession::new(false, 0))
            .await;

        let err = manager.close_all().await.unwrap_err();
        assert!(err.to_string().contains("dead-close"));
        assert!(manager.sessions.read().await.is_empty());
        assert_eq!(manager.capacity.available_permits(), MAX_SESSIONS);
    }
}
