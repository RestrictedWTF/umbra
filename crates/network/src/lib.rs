pub mod catalogue;
pub mod mitmproxy;
pub mod tshark;

pub use mitmproxy::NetworkManager;

use common::Result;
use serde_json::Value;

pub async fn call_tshark(operation: &str, arguments: Value) -> Result<Value> {
    tshark::dispatch(operation, arguments).await
}

pub async fn call_mitmproxy(
    manager: &NetworkManager,
    operation: &str,
    arguments: Value,
) -> Result<Value> {
    mitmproxy::dispatch(manager, operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{mitmproxy_entries, tshark_entries, Dispatcher};
    use std::collections::BTreeSet;

    #[test]
    fn network_catalogue_entries_are_unique_and_partitioned() {
        let t_entries = tshark_entries();
        assert_eq!(t_entries.len(), 7);
        let mut seen = BTreeSet::new();
        let mut t_read = 0;
        let mut t_call = 0;
        for entry in t_entries {
            assert!(seen.insert(entry.operation));
            assert!(entry.schema.is_object());
            match entry.dispatcher {
                Dispatcher::Read => {
                    assert!(!entry.mutates_state);
                    t_read += 1;
                }
                Dispatcher::Call => {
                    assert!(entry.mutates_state);
                    t_call += 1;
                }
            }
        }
        assert_eq!(t_read, 5);
        assert_eq!(t_call, 2);

        let m_entries = mitmproxy_entries();
        assert_eq!(m_entries.len(), 7);
        seen.clear();
        let mut m_read = 0;
        let mut m_call = 0;
        for entry in m_entries {
            assert!(seen.insert(entry.operation));
            assert!(entry.schema.is_object());
            match entry.dispatcher {
                Dispatcher::Read => {
                    assert!(!entry.mutates_state);
                    m_read += 1;
                }
                Dispatcher::Call => {
                    assert!(entry.mutates_state);
                    m_call += 1;
                }
            }
        }
        assert_eq!(m_read, 4);
        assert_eq!(m_call, 3);
    }
}
