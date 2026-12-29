use common::{DebugError, Result};
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

pub mod binary;
pub mod binja;
pub mod binwalk;
pub mod capa;
pub mod capstone;
pub mod catalogue;
pub mod cli;
pub mod die;
pub mod disasm;
pub mod floss;
pub mod ghidra;
pub mod iced;
mod ida;
pub mod identity;
pub mod ilspy;
pub mod lief;
mod manager;
pub mod pefile;
pub mod reference;
pub mod yara;
pub mod yaxpeax;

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

pub(crate) fn validate_existing_file(path: &str, label: &str) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() || path.len() > 32_768 || path.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} must contain 1 to 32768 non-NUL bytes"),
        });
    }
    let resolved = PathBuf::from(path);
    if !resolved.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} not found or is not a file: {path}"),
        });
    }
    Ok(resolved)
}

pub async fn create(tool: &str, config: RuntimeConfig) -> Result<Arc<dyn Session>> {
    match tool {
        "ida" => ida::create(config).await,
        _ => Err(DebugError::NotSupported {
            message: format!("Unknown static tool '{tool}'"),
        }),
    }
}

pub fn ida_install_dir() -> Option<PathBuf> {
    ida::find_ida_install_dir()
}
