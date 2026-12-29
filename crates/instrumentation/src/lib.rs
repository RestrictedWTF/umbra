pub mod catalogue;
pub mod dynamorio;
pub mod qbdi;

use common::Result;
use serde_json::Value;

pub async fn call_dynamorio(operation: &str, arguments: Value) -> Result<Value> {
    dynamorio::dispatch(operation, arguments).await
}

pub async fn call_qbdi(operation: &str, arguments: Value) -> Result<Value> {
    qbdi::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{dynamorio_entries, qbdi_entries, Dispatcher};
    use std::collections::BTreeSet;

    #[test]
    fn instrumentation_catalogue_entries_are_unique_and_partitioned() {
        let dr = dynamorio_entries();
        assert_eq!(dr.len(), 4);
        let mut names = BTreeSet::new();
        for entry in &dr {
            assert!(names.insert(entry.operation));
            let expected = if entry.operation == "parse_drcov" {
                (false, Dispatcher::Read)
            } else {
                (true, Dispatcher::Call)
            };
            assert_eq!((entry.mutates_state, entry.dispatcher), expected);
            assert!(entry.schema.is_object());
        }

        let qb = qbdi_entries();
        assert_eq!(qb.len(), 4);
        names.clear();
        for entry in &qb {
            assert!(names.insert(entry.operation));
            let expected = if entry.operation == "info" {
                (false, Dispatcher::Read)
            } else {
                (true, Dispatcher::Call)
            };
            assert_eq!((entry.mutates_state, entry.dispatcher), expected);
            assert!(entry.schema.is_object());
        }
    }
}
