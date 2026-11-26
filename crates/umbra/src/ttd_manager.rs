use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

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
        let id = session_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        if self.traces.read().await.contains_key(&id) {
            return Err(DebugError::InvalidParameter {
                message: format!("TTD session '{}' already exists", id),
            });
        }
        let path = trace_path.to_string();
        let trace = tokio::task::spawn_blocking(move || ttd::open_trace(&path))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("TTD open thread panicked: {}", e),
            })??;

        let first = ttd::position_to_model(trace.first_position());
        let last = ttd::position_to_model(trace.last_position());
        self.traces
            .write()
            .await
            .insert(id.clone(), Arc::new(Mutex::new(trace)));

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
        let guard = trace.lock().await;
        ttd::seek(&guard, sequence, step)
    }

    pub async fn close(&self, session_id: &str) -> Result<String> {
        if self.traces.write().await.remove(session_id).is_some() {
            Ok(format!("TTD session {} closed", session_id))
        } else {
            Err(DebugError::SessionNotFound {
                id: session_id.to_string(),
            })
        }
    }

    pub async fn close_all(&self) {
        self.traces.write().await.clear();
    }
}
