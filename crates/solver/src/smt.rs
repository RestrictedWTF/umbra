use crate::catalogue::{SmtOptimizeArgs, SmtSolveArgs, SolverInfoArgs, MAX_MODELS, MAX_SMT2_BYTES};
use crate::worker::{run_python_worker, validate_non_empty_no_nul, validate_timeout_ms};
use common::{DebugError, Result};
use serde_json::{json, Value};

const SMT_WORKER_SCRIPT: &str = include_str!("smt_worker.py");

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: SolverInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            run_python_worker(
                args.python_path.as_deref(),
                SMT_WORKER_SCRIPT,
                json!({
                    "operation": "info",
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "solve" => {
            let args: SmtSolveArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let smt2 = validate_non_empty_no_nul(&args.smt2, "smt2")?;
            if smt2.len() > MAX_SMT2_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("smt2 exceeds maximum size of {MAX_SMT2_BYTES} bytes"),
                });
            }
            let backend = args.backend.trim().to_ascii_lowercase();
            if !matches!(backend.as_str(), "auto" | "bitwuzla" | "z3") {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Unsupported smt backend '{}'; expected auto, bitwuzla, or z3",
                        args.backend
                    ),
                });
            }
            if args.max_models == 0 || args.max_models > MAX_MODELS {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_models must be between 1 and {MAX_MODELS}"),
                });
            }
            run_python_worker(
                args.python_path.as_deref(),
                SMT_WORKER_SCRIPT,
                json!({
                    "operation": "solve",
                    "smt2": smt2,
                    "backend": backend,
                    "get_model": args.get_model,
                    "get_unsat_core": args.get_unsat_core,
                    "symbols": args.symbols,
                    "max_models": args.max_models,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "optimize" => {
            let args: SmtOptimizeArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let smt2 = validate_non_empty_no_nul(&args.smt2, "smt2")?;
            if smt2.len() > MAX_SMT2_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("smt2 exceeds maximum size of {MAX_SMT2_BYTES} bytes"),
                });
            }
            run_python_worker(
                args.python_path.as_deref(),
                SMT_WORKER_SCRIPT,
                json!({
                    "operation": "optimize",
                    "smt2": smt2,
                    "symbols": args.symbols,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown solver.smt operation '{other}'"),
        }),
    }
}
