use common::Result;
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

mod gdb;
mod lldb;
mod x64dbg;

pub mod catalogue;
mod manager;
pub use manager::Manager;

pub type BackendFuture<'a> = Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;

#[derive(Clone)]
pub struct RuntimeConfig {
    pub executable: Option<PathBuf>,
    pub timeout_ms: u32,
}

pub trait Session: Send + Sync {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a>;

    fn is_closed(&self) -> bool {
        false
    }
}

pub async fn create(backend: &str, config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    match backend {
        "gdb" => gdb::create(config).await,
        "lldb" => lldb::create(config).await,
        "x64dbg" => x64dbg::create(config).await,
        _ => Err(common::DebugError::NotSupported {
            message: format!("Unknown native backend '{backend}'"),
        }),
    }
}

pub fn supported_operations(backend: &str) -> &'static [&'static str] {
    match backend {
        "gdb" => gdb::OPERATIONS,
        "lldb" => lldb::OPERATIONS,
        "x64dbg" => x64dbg::OPERATIONS,
        _ => &[],
    }
}
