use common::Result;
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

pub mod catalogue;
mod ida;
mod manager;
pub mod reference;

pub use manager::StaticManager;

pub type BackendFuture<'a> = Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;

#[derive(Clone, Default)]
pub struct RuntimeConfig {
    pub executable: Option<PathBuf>,
    pub timeout_ms: u32,
}

pub trait Session: Send + Sync {
    fn call<'a>(&'a self, operation: &'a str, arguments: Value) -> BackendFuture<'a>;
}

pub async fn create(tool: &str, config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    match tool {
        "ida" => ida::create(config).await,
        _ => Err(common::DebugError::NotSupported {
            message: format!("Unknown static tool '{tool}'"),
        }),
    }
}

pub fn ida_install_dir() -> Option<PathBuf> {
    ida::find_ida_install_dir()
}
