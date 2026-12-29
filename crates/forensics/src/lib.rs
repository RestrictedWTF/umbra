pub mod catalogue;
pub mod memprocfs;
pub mod volatility;

use common::Result;
use serde_json::Value;

pub async fn call_memprocfs(operation: &str, arguments: Value) -> Result<Value> {
    memprocfs::dispatch(operation, arguments).await
}

pub async fn call_volatility(operation: &str, arguments: Value) -> Result<Value> {
    volatility::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{memprocfs_entries, volatility_entries, Dispatcher};
    use std::collections::BTreeSet;

    #[test]
    fn forensics_catalogue_entries_are_unique_and_read_only() {
        let m_entries = memprocfs_entries();
        assert_eq!(m_entries.len(), 6);
        let mut seen = BTreeSet::new();
        for entry in m_entries {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }

        let v_entries = volatility_entries();
        assert_eq!(v_entries.len(), 3);
        seen.clear();
        for entry in v_entries {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }
    }
}
