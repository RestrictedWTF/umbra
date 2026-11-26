use super::{mi_parser::quote, worker::target_error, GdbSession};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::time::{timeout_at, Instant};

pub(super) async fn request(
    session: &GdbSession,
    operation: &str,
    arguments: Value,
    deadline: Instant,
) -> Result<Value> {
    let mut installed = timeout_at(deadline, session.native_api.lock())
        .await
        .map_err(|_| DebugError::Timeout)?;
    if !*installed {
        let source = serde_json::to_string(include_str!("native_api.py"))?;
        let command = format!("python exec({source})");
        match session
            .worker
            .request_timeout(
                format!("-interpreter-exec console {}", quote(&command)),
                remaining(deadline)?,
            )
            .await
        {
            Ok(_) => *installed = true,
            Err(DebugError::Target { message }) if session.worker.snapshot().alive => {
                return Err(DebugError::NotSupported {
                    message: format!("Owned GDB API requires Python with gdb.MICommand: {message}"),
                });
            }
            Err(error) => return Err(error),
        }
    }
    drop(installed);
    let input = serde_json::to_string(&json!({"operation":operation,"arguments":arguments}))?;
    let response = session
        .worker
        .request_timeout(
            format!("-umbra-native {}", quote(&input)),
            remaining(deadline)?,
        )
        .await?;
    let value: Value = serde_json::from_str(
        response["umbra"]
            .as_str()
            .ok_or_else(|| target_error("GDB omitted owned API response"))?,
    )?;
    match value["ok"].as_bool() {
        Some(true) => Ok(value["result"].clone()),
        Some(false) => {
            let message = value["message"]
                .as_str()
                .unwrap_or("Owned GDB API operation failed")
                .to_owned();
            if value["kind"] == "unsupported" {
                Err(DebugError::NotSupported { message })
            } else {
                Err(target_error(message))
            }
        }
        None => Err(target_error("Malformed owned GDB API response")),
    }
}

fn remaining(deadline: Instant) -> Result<std::time::Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(DebugError::Timeout)
}

struct DumpStage {
    directory: PathBuf,
    worker: Arc<super::worker::Worker>,
    complete: bool,
    in_flight: bool,
}

impl Drop for DumpStage {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        let directory = self.directory.clone();
        let worker = self.worker.clone();
        let in_flight = self.in_flight;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if in_flight {
                    let _ = worker.shutdown().await;
                }
                let cleanup = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    match tokio::fs::remove_file(directory.join("core")).await {
                        Ok(()) => (),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error),
                    }
                    tokio::fs::remove_dir(&directory).await
                })
                .await;
                let failure = match cleanup {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some("Core staging filesystem cleanup exceeded two seconds".into()),
                };
                if let Some(error) = failure {
                    worker.update(|state| {
                        state.cleanup_error = Some(format!(
                            "Core staging cleanup failed at {}: {error}",
                            directory.display()
                        ));
                    });
                }
            });
        }
    }
}

impl DumpStage {
    async fn cleanup(&mut self) -> Result<()> {
        if self.in_flight {
            self.worker.shutdown().await?;
            self.in_flight = false;
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        match timeout_at(
            deadline,
            tokio::fs::remove_file(self.directory.join("core")),
        )
        .await
        .map_err(|_| DebugError::Timeout)?
        {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        timeout_at(deadline, tokio::fs::remove_dir(&self.directory))
            .await
            .map_err(|_| DebugError::Timeout)??;
        self.complete = true;
        Ok(())
    }
}

pub(super) async fn dump_write(
    session: &GdbSession,
    path: &str,
    full: bool,
    duration: std::time::Duration,
) -> Result<Value> {
    let cancel_sequence = session.worker.snapshot().cancel_sequence;
    let destination = Path::new(path);
    if !destination.is_absolute() || path.contains(['\r', '\n', '\0']) {
        return Err(DebugError::InvalidParameter {
            message: "Core destination must be absolute without line breaks".into(),
        });
    }
    let parent = destination
        .parent()
        .ok_or_else(|| DebugError::InvalidParameter {
            message: "Core destination requires a parent directory".into(),
        })?;
    let deadline = Instant::now() + duration;
    if timeout_at(deadline, tokio::fs::symlink_metadata(destination))
        .await
        .map_err(|_| DebugError::Timeout)?
        .map(|_| true)
        .or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(false)
            } else {
                Err(error)
            }
        })?
    {
        return Err(DebugError::InvalidParameter {
            message: "Core destination already exists".into(),
        });
    }
    static NEXT_STAGE: AtomicU64 = AtomicU64::new(1);
    let mut directory = None;
    for _ in 0..16 {
        let candidate = parent.join(format!(
            ".umbra-core-{}-{}",
            std::process::id(),
            NEXT_STAGE.fetch_add(1, Ordering::Relaxed)
        ));
        #[allow(unused_mut)]
        let mut builder = tokio::fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match timeout_at(deadline, builder.create(&candidate))
            .await
            .map_err(|_| DebugError::Timeout)?
        {
            Ok(()) => {
                directory = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
    }
    let mut stage = DumpStage {
        directory: directory
            .ok_or_else(|| target_error("Cannot reserve core staging directory"))?,
        worker: session.worker.clone(),
        complete: false,
        in_flight: false,
    };
    let staging = stage.directory.join("core");
    stage.in_flight = true;
    let result = request(
        session,
        "dump_write",
        json!({"path":staging,"full":full}),
        deadline,
    )
    .await;
    stage.in_flight =
        matches!(&result, Err(DebugError::Timeout)) || session.worker.snapshot().closing;
    let result = async {
        let mut result = result?;
        let state = session.worker.snapshot();
        if !state.alive || state.closing || state.cancel_sequence != cancel_sequence {
            return Err(target_error("Core generation cancelled before publication"));
        }
        timeout_at(deadline, tokio::fs::hard_link(&staging, destination))
            .await
            .map_err(|_| DebugError::Timeout)??;
        result["path"] = json!(path);
        result["written"] = json!(true);
        Ok::<_, DebugError>(result)
    }
    .await;
    if let Err(cleanup) = stage.cleanup().await {
        return Err(target_error(format!(
            "Core generation result: {result:?}; staging cleanup failed: {cleanup}"
        )));
    }
    result
}
