pub mod bindiff;
pub mod binexport;
pub mod catalogue;
pub mod diaphora;

use common::Result;
use serde_json::Value;

pub async fn call_binexport(operation: &str, arguments: Value) -> Result<Value> {
    binexport::dispatch(operation, arguments).await
}

pub async fn call_bindiff(operation: &str, arguments: Value) -> Result<Value> {
    bindiff::dispatch(operation, arguments).await
}

pub async fn call_diaphora(operation: &str, arguments: Value) -> Result<Value> {
    diaphora::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{bindiff_entries, binexport_entries, diaphora_entries, Dispatcher};
    use std::collections::BTreeSet;

    #[test]
    fn comparison_catalogue_entries_are_unique_and_partitioned() {
        for (entries, read_ops) in [
            (binexport_entries(), ["inspect", "function_cfg"].as_slice()),
            (bindiff_entries(), ["inspect", "function_diff"].as_slice()),
            (diaphora_entries(), ["inspect"].as_slice()),
        ] {
            assert_eq!(entries.len(), 3);
            let mut seen = BTreeSet::new();
            for entry in entries {
                assert!(seen.insert(entry.operation));
                let is_read = read_ops.contains(&entry.operation);
                assert_eq!(
                    (entry.mutates_state, entry.dispatcher),
                    if is_read {
                        (false, Dispatcher::Read)
                    } else {
                        (true, Dispatcher::Call)
                    }
                );
                assert!(entry.schema.is_object());
            }
        }
    }
}
