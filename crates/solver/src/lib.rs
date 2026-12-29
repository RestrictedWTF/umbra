pub mod algebra;
pub mod catalogue;
pub mod gf2;
pub mod mba;
pub mod sat;
pub mod smt;
pub mod worker;

use common::Result;
use serde_json::Value;

pub async fn call_smt(operation: &str, arguments: Value) -> Result<Value> {
    smt::dispatch(operation, arguments).await
}

pub async fn call_sat(operation: &str, arguments: Value) -> Result<Value> {
    sat::dispatch(operation, arguments).await
}

pub async fn call_algebra(operation: &str, arguments: Value) -> Result<Value> {
    algebra::dispatch(operation, arguments).await
}

pub async fn call_mba(operation: &str, arguments: Value) -> Result<Value> {
    mba::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{algebra_entries, mba_entries, sat_entries, smt_entries, Dispatcher};
    use super::{call_algebra, call_mba, call_sat, call_smt};
    use common::DebugError;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn solver_catalogue_entries_are_unique_and_read_only() {
        let mut seen = BTreeSet::new();

        let smt = smt_entries();
        assert_eq!(smt.len(), 3);
        for entry in smt {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert!(!entry.session_required);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }

        seen.clear();
        let sat = sat_entries();
        assert_eq!(sat.len(), 4);
        for entry in sat {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert!(!entry.session_required);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }

        seen.clear();
        let alg = algebra_entries();
        assert_eq!(alg.len(), 6);
        for entry in alg {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert!(!entry.session_required);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }

        seen.clear();
        let mba = mba_entries();
        assert_eq!(mba.len(), 3);
        for entry in mba {
            assert!(seen.insert(entry.operation));
            assert!(!entry.mutates_state);
            assert!(!entry.session_required);
            assert_eq!(entry.dispatcher, Dispatcher::Read);
            assert!(entry.schema.is_object());
        }
    }

    #[tokio::test]
    async fn solver_offline_gf2_fast_paths_work_without_python() {
        let linear = call_algebra(
            "solve_linear",
            json!({
                "matrix": [[1, 1, 0], [0, 1, 1]],
                "rhs": [1, 0],
                "modulus": 2,
                "include_nullspace": true
            }),
        )
        .await
        .unwrap();
        assert_eq!(linear["backend"], "rust-gf2");
        assert_eq!(linear["consistent"], true);
        assert_eq!(linear["rank"], 2);
        assert_eq!(linear["nullity"], 1);
        assert_eq!(linear["nullspace_basis"], json!([["1", "1", "1"]]));

        let prng = call_algebra(
            "prng",
            json!({
                "kind": "lfsr_gf2",
                "outputs": [1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0],
                "predict_count": 4
            }),
        )
        .await
        .unwrap();
        assert_eq!(prng["backend"], "rust-gf2");
        assert_eq!(prng["linear_complexity"], 4);
        assert_eq!(prng["taps"], json!([3, 4]));
        assert_eq!(prng["predictions"], json!([1, 1, 1, 1]));
    }

    #[tokio::test]
    async fn solver_validation_rejects_bad_inputs_offline() {
        let err = call_smt(
            "solve",
            json!({ "smt2": "(check-sat)", "backend": "invalid_solver" }),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DebugError::InvalidParameter { .. }));

        let err = call_sat(
            "solve_cnf",
            json!({ "clauses": [[1, 0]], "solver": "cadical" }),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DebugError::InvalidParameter { .. }));

        let err = call_mba("simplify", json!({ "expression": "x + y", "bit_width": 0 }))
            .await
            .unwrap_err();
        assert!(matches!(err, DebugError::InvalidParameter { .. }));
    }
}
