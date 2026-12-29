use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

use common::{DebugError, Result};
use models::{TtdOpenResult, TtdSeekResult};
use uuid::Uuid;

pub struct TtdManager {
    traces: RwLock<HashMap<String, Arc<Mutex<ttd::TtdTrace>>>>,
}

impl Default for TtdManager {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_optional_id(session_id: Option<String>) -> Result<String> {
    match session_id {
        None => Ok(Uuid::new_v4().to_string()),
        Some(id) => {
            if id.trim().is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
                return Err(DebugError::InvalidParameter {
                    message: "session_id must contain 1 to 256 non-control bytes".into(),
                });
            }
            Ok(id)
        }
    }
}

impl TtdManager {
    pub fn new() -> Self {
        Self {
            traces: RwLock::new(HashMap::new()),
        }
    }

    pub async fn open(
        &self,
        trace_path: &str,
        session_id: Option<String>,
    ) -> Result<TtdOpenResult> {
        if trace_path.trim().is_empty() || trace_path.len() > 32_768 || trace_path.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "trace_path must contain 1 to 32768 non-NUL bytes".into(),
            });
        }
        let id = validate_optional_id(session_id)?;
        if self.traces.read().await.contains_key(&id) {
            return Err(DebugError::InvalidParameter {
                message: format!("TTD session '{}' already exists", id),
            });
        }
        let path = trace_path.to_string();
        let (trace, first, last) = tokio::task::spawn_blocking(move || -> Result<_> {
            let trace = ttd::open_trace(&path)?;
            let first = ttd::position_to_model(trace.first_position());
            let last = ttd::position_to_model(trace.last_position());
            Ok((trace, first, last))
        })
        .await
        .map_err(|e| DebugError::Com {
            message: format!("TTD open thread panicked: {}", e),
        })??;

        let mut traces = self.traces.write().await;
        if traces.contains_key(&id) {
            return Err(DebugError::InvalidParameter {
                message: format!("TTD session '{}' already exists", id),
            });
        }
        traces.insert(id.clone(), Arc::new(Mutex::new(trace)));

        Ok(TtdOpenResult {
            session_id: id,
            first,
            last,
            status: "opened".to_string(),
        })
    }

    pub async fn seek(&self, session_id: &str, sequence: u64, step: u64) -> Result<TtdSeekResult> {
        let trace = {
            let traces = self.traces.read().await;
            traces.get(session_id).cloned()
        }
        .ok_or_else(|| DebugError::SessionNotFound {
            id: session_id.to_string(),
        })?;
        tokio::task::spawn_blocking(move || {
            let guard = trace.lock().map_err(|_| DebugError::Com {
                message: "TTD session lock poisoned".into(),
            })?;
            ttd::seek(&guard, sequence, step)
        })
        .await
        .map_err(|e| DebugError::Com {
            message: format!("TTD seek thread panicked: {}", e),
        })?
    }

    pub async fn close(&self, session_id: &str) -> Result<String> {
        let removed = self.traces.write().await.remove(session_id);
        match removed {
            Some(trace) => {
                let _ = tokio::task::spawn_blocking(move || drop(trace)).await;
                Ok(format!("TTD session {} closed", session_id))
            }
            None => Err(DebugError::SessionNotFound {
                id: session_id.to_string(),
            }),
        }
    }

    pub async fn close_all(&self) {
        let drained: Vec<_> = self
            .traces
            .write()
            .await
            .drain()
            .map(|(_, trace)| trace)
            .collect();
        if !drained.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(drained)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_rejects_invalid_paths_and_session_ids() {
        let manager = TtdManager::new();
        assert!(matches!(
            manager.open("", None).await,
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            manager.open("a\0b.run", None).await,
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            manager.open("C:\\sample.run", Some("\n".into())).await,
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            manager.seek("missing", 1, 0).await,
            Err(DebugError::SessionNotFound { .. })
        ));
    }
}
