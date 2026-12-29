pub mod afl_output;
pub mod aflpp;
pub mod cape;
pub mod catalogue;
pub mod winafl;

use common::Result;
use serde_json::Value;

pub async fn call_winafl(operation: &str, arguments: Value) -> Result<Value> {
    winafl::dispatch(operation, arguments).await
}

pub async fn call_aflpp(operation: &str, arguments: Value) -> Result<Value> {
    aflpp::dispatch(operation, arguments).await
}

pub async fn call_cape(operation: &str, arguments: Value) -> Result<Value> {
    cape::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{aflpp_entries, cape_entries, winafl_entries, Dispatcher};
    use std::collections::BTreeSet;

    #[test]
    fn fuzzing_catalogue_entries_are_unique_and_partitioned() {
        let mut seen = BTreeSet::new();
        let w_entries = winafl_entries();
        assert_eq!(w_entries.len(), 5);
        let mut w_read = 0;
        let mut w_call = 0;
        for entry in w_entries {
            assert!(seen.insert(entry.operation));
            assert!(entry.schema.is_object());
            match entry.dispatcher {
                Dispatcher::Read => {
                    assert!(!entry.mutates_state);
                    w_read += 1;
                }
                Dispatcher::Call => {
                    assert!(entry.mutates_state);
                    w_call += 1;
                }
            }
        }
        assert_eq!(w_read, 2);
        assert_eq!(w_call, 3);

        seen.clear();
        let a_entries = aflpp_entries();
        assert_eq!(a_entries.len(), 5);
        let mut a_read = 0;
        let mut a_call = 0;
        for entry in a_entries {
            assert!(seen.insert(entry.operation));
            assert!(entry.schema.is_object());
            match entry.dispatcher {
                Dispatcher::Read => {
                    assert!(!entry.mutates_state);
                    a_read += 1;
                }
                Dispatcher::Call => {
                    assert!(entry.mutates_state);
                    a_call += 1;
                }
            }
        }
        assert_eq!(a_read, 2);
        assert_eq!(a_call, 3);

        seen.clear();
        let c_entries = cape_entries();
        assert_eq!(c_entries.len(), 7);
        let mut c_read = 0;
        let mut c_call = 0;
        for entry in c_entries {
            assert!(seen.insert(entry.operation));
            assert!(entry.schema.is_object());
            match entry.dispatcher {
                Dispatcher::Read => {
                    assert!(!entry.mutates_state);
                    c_read += 1;
                }
                Dispatcher::Call => {
                    assert!(entry.mutates_state);
                    c_call += 1;
                }
            }
        }
        assert_eq!(c_read, 5);
        assert_eq!(c_call, 2);
    }
}
