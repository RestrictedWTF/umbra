use crate::catalogue::{
    MbaEquivalentArgs, MbaSimplifyArgs, SolverInfoArgs, MAX_MBA_EXPR_BYTES, MAX_MBA_VARS,
};
use crate::worker::{run_python_worker, validate_non_empty_no_nul, validate_timeout_ms};
use common::{DebugError, Result};
use serde_json::{json, Value};

const MBA_WORKER_SCRIPT: &str = include_str!("mba_worker.py");

fn validate_backend(raw: &str) -> Result<String> {
    let backend = raw.trim().to_ascii_lowercase();
    if !matches!(backend.as_str(), "auto" | "bitwuzla" | "z3") {
        return Err(DebugError::InvalidParameter {
            message: format!("Unsupported mba backend '{raw}'; expected auto, bitwuzla, or z3"),
        });
    }
    Ok(backend)
}

fn validate_bit_width(bit_width: u32) -> Result<u32> {
    if bit_width == 0 || bit_width > 256 {
        return Err(DebugError::InvalidParameter {
            message: "bit_width must be between 1 and 256".to_string(),
        });
    }
    Ok(bit_width)
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: SolverInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            run_python_worker(
                args.python_path.as_deref(),
                MBA_WORKER_SCRIPT,
                json!({
                    "operation": "info",
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "simplify" => {
            let args: MbaSimplifyArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let expr = validate_non_empty_no_nul(&args.expression, "expression")?;
            if expr.len() > MAX_MBA_EXPR_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("expression exceeds {MAX_MBA_EXPR_BYTES} bytes"),
                });
            }
            let bit_width = validate_bit_width(args.bit_width)?;
            let backend = validate_backend(&args.backend)?;
            if let Some(vars) = &args.variables {
                if vars.len() > MAX_MBA_VARS {
                    return Err(DebugError::InvalidParameter {
                        message: format!("variables length must not exceed {MAX_MBA_VARS}"),
                    });
                }
            }
            run_python_worker(
                args.python_path.as_deref(),
                MBA_WORKER_SCRIPT,
                json!({
                    "operation": "simplify",
                    "expression": expr,
                    "bit_width": bit_width,
                    "variables": args.variables,
                    "verify": args.verify,
                    "backend": backend,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "equivalent" => {
            let args: MbaEquivalentArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let expr_a = validate_non_empty_no_nul(&args.expr_a, "expr_a")?;
            let expr_b = validate_non_empty_no_nul(&args.expr_b, "expr_b")?;
            if expr_a.len() > MAX_MBA_EXPR_BYTES || expr_b.len() > MAX_MBA_EXPR_BYTES {
                return Err(DebugError::InvalidParameter {
                    message: format!("expressions must not exceed {MAX_MBA_EXPR_BYTES} bytes"),
                });
            }
            let bit_width = validate_bit_width(args.bit_width)?;
            let backend = validate_backend(&args.backend)?;
            run_python_worker(
                args.python_path.as_deref(),
                MBA_WORKER_SCRIPT,
                json!({
                    "operation": "equivalent",
                    "expr_a": expr_a,
                    "expr_b": expr_b,
                    "bit_width": bit_width,
                    "variables": args.variables,
                    "backend": backend,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown solver.mba operation '{other}'"),
        }),
    }
}
