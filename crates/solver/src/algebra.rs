use crate::catalogue::{
    AlgebraLatticeArgs, AlgebraNumberTheoryArgs, AlgebraPolyArgs, AlgebraPrngArgs,
    AlgebraSolveLinearArgs, SolverInfoArgs, MAX_LATTICE_DIM, MAX_MATRIX_DIM, MAX_NT_LIST,
    MAX_OUTPUTS_LEN, MAX_POLY_DEGREE, MAX_PREDICT_COUNT,
};
use crate::gf2::{berlekamp_massey_gf2, solve_linear_gf2};
use crate::worker::{run_python_worker, validate_timeout_ms, IntArg};
use common::{DebugError, Result};
use serde_json::{json, Value};

const ALGEBRA_WORKER_SCRIPT: &str = include_str!("algebra_worker.py");

fn convert_int_matrix(
    rows: &[Vec<IntArg>],
    max_dim: usize,
    label: &str,
) -> Result<(Vec<Vec<String>>, usize)> {
    if rows.is_empty() || rows.len() > max_dim {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} row count must be between 1 and {max_dim}"),
        });
    }
    let cols = rows[0].len();
    if cols == 0 || cols > max_dim {
        return Err(DebugError::InvalidParameter {
            message: format!("{label} column count must be between 1 and {max_dim}"),
        });
    }
    let mut out = Vec::with_capacity(rows.len());
    for (r_idx, row) in rows.iter().enumerate() {
        if row.len() != cols {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "{label} row {r_idx} has length {} (expected {cols})",
                    row.len()
                ),
            });
        }
        let mut norm_row = Vec::with_capacity(cols);
        for val in row {
            norm_row.push(val.to_canonical_string(label)?);
        }
        out.push(norm_row);
    }
    Ok((out, cols))
}

fn convert_int_vec(items: &[IntArg], label: &str) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(item.to_canonical_string(label)?);
    }
    Ok(out)
}

fn canonical_is_zero(s: &str) -> bool {
    s == "0" || s == "0x0" || s == "0X0"
}

fn canonical_is_negative(s: &str) -> bool {
    s.starts_with('-')
}

fn int_arg_to_gf2_bit(arg: &IntArg, label: &str) -> Result<u8> {
    let v = arg.to_i128(label)?;
    match v {
        0 => Ok(0),
        1 => Ok(1),
        _ => Ok(v.rem_euclid(2) as u8),
    }
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: SolverInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "info",
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "solve_linear" => {
            let args: AlgebraSolveLinearArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let (norm_matrix, num_vars) =
                convert_int_matrix(&args.matrix, MAX_MATRIX_DIM, "matrix")?;
            if args.rhs.len() != norm_matrix.len() {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "rhs length ({}) must match matrix row count ({})",
                        args.rhs.len(),
                        norm_matrix.len()
                    ),
                });
            }
            if args.max_basis > MAX_MATRIX_DIM {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_basis must not exceed {MAX_MATRIX_DIM}"),
                });
            }
            let norm_rhs = convert_int_vec(&args.rhs, "rhs")?;
            let modulus = args.modulus.to_canonical_string("modulus")?;
            if canonical_is_negative(&modulus) {
                return Err(DebugError::InvalidParameter {
                    message: "modulus must be >= 0 (use 0 for exact rational field Q)".to_string(),
                });
            }
            if modulus == "1" {
                return Err(DebugError::InvalidParameter {
                    message: "modulus must not be 1".to_string(),
                });
            }

            if modulus == "2" {
                let mut bit_mat = Vec::with_capacity(args.matrix.len());
                for row in &args.matrix {
                    let mut bit_row = Vec::with_capacity(num_vars);
                    for v in row {
                        bit_row.push(int_arg_to_gf2_bit(v, "matrix")?);
                    }
                    bit_mat.push(bit_row);
                }
                let mut bit_rhs = Vec::with_capacity(args.rhs.len());
                for v in &args.rhs {
                    bit_rhs.push(int_arg_to_gf2_bit(v, "rhs")?);
                }
                let res =
                    solve_linear_gf2(&bit_mat, &bit_rhs, args.include_nullspace, args.max_basis)?;
                return Ok(json!({
                    "backend": "rust-gf2",
                    "modulus": "2",
                    "consistent": res.consistent,
                    "rank": res.rank,
                    "num_vars": res.num_vars,
                    "num_equations": res.num_equations,
                    "nullity": res.nullity,
                    "solution": res.solution.map(|s| s.into_iter().map(|b| b.to_string()).collect::<Vec<_>>()),
                    "nullspace_basis": res.nullspace_basis.into_iter().map(|row| row.into_iter().map(|b| b.to_string()).collect::<Vec<_>>()).collect::<Vec<_>>(),
                }));
            }

            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "solve_linear",
                    "matrix": norm_matrix,
                    "rhs": norm_rhs,
                    "modulus": modulus,
                    "include_nullspace": args.include_nullspace,
                    "max_basis": args.max_basis,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "lattice" => {
            let args: AlgebraLatticeArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let op = args.operation.trim().to_ascii_lowercase();
            if !matches!(op.as_str(), "lll" | "hnf" | "snf" | "cvp_babai") {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Unsupported lattice operation '{}'; expected lll, hnf, snf, or cvp_babai",
                        args.operation
                    ),
                });
            }
            if !args.delta.is_finite() || args.delta <= 0.25 || args.delta > 1.0 {
                return Err(DebugError::InvalidParameter {
                    message: "delta must be finite in (0.25, 1.0]".to_string(),
                });
            }
            if !args.eta.is_finite() || args.eta <= 0.5 || args.eta >= 1.0 {
                return Err(DebugError::InvalidParameter {
                    message: "eta must be finite in (0.5, 1.0)".to_string(),
                });
            }
            let (norm_basis, cols) = convert_int_matrix(&args.basis, MAX_LATTICE_DIM, "basis")?;
            let target = match &args.target {
                Some(t) => {
                    if t.len() != cols {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "target length ({}) must match basis dimension ({cols})",
                                t.len()
                            ),
                        });
                    }
                    Some(convert_int_vec(t, "target")?)
                }
                None => None,
            };
            if op == "cvp_babai" && target.is_none() {
                return Err(DebugError::InvalidParameter {
                    message: "cvp_babai requires `target` vector".to_string(),
                });
            }

            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "lattice",
                    "lattice_op": op,
                    "basis": norm_basis,
                    "target": target,
                    "delta": args.delta,
                    "eta": args.eta,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "number_theory" => {
            let args: AlgebraNumberTheoryArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let op = args.operation.trim().to_ascii_lowercase();
            if !matches!(
                op.as_str(),
                "factor"
                    | "crt"
                    | "discrete_log"
                    | "mod_sqrt"
                    | "nth_root_mod"
                    | "mod_inv"
                    | "is_prime"
                    | "totient"
            ) {
                return Err(DebugError::InvalidParameter {
                    message: format!("Unsupported number_theory operation '{}'", args.operation),
                });
            }

            let n = args
                .n
                .as_ref()
                .map(|v| v.to_canonical_string("n"))
                .transpose()?;
            let a = args
                .a
                .as_ref()
                .map(|v| v.to_canonical_string("a"))
                .transpose()?;
            let k = args
                .k
                .as_ref()
                .map(|v| v.to_canonical_string("k"))
                .transpose()?;
            let base = args
                .base
                .as_ref()
                .map(|v| v.to_canonical_string("base"))
                .transpose()?;
            let target = args
                .target
                .as_ref()
                .map(|v| v.to_canonical_string("target"))
                .transpose()?;
            let modulus = args
                .modulus
                .as_ref()
                .map(|v| v.to_canonical_string("modulus"))
                .transpose()?;
            let order = args
                .order
                .as_ref()
                .map(|v| v.to_canonical_string("order"))
                .transpose()?;
            let remainders = args
                .remainders
                .as_deref()
                .map(|v| convert_int_vec(v, "remainders"))
                .transpose()?;
            let moduli = args
                .moduli
                .as_deref()
                .map(|v| convert_int_vec(v, "moduli"))
                .transpose()?;

            match op.as_str() {
                "factor" | "is_prime" | "totient" => {
                    if n.is_none() {
                        return Err(DebugError::InvalidParameter {
                            message: format!("{op} requires `n`"),
                        });
                    }
                }
                "crt" => {
                    let (Some(r), Some(m)) = (&remainders, &moduli) else {
                        return Err(DebugError::InvalidParameter {
                            message: "crt requires both `remainders` and `moduli`".to_string(),
                        });
                    };
                    if r.is_empty() || r.len() != m.len() || r.len() > MAX_NT_LIST {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "crt remainders and moduli must have equal non-zero length <= {MAX_NT_LIST}"
                            ),
                        });
                    }
                    for mod_val in m {
                        if canonical_is_zero(mod_val) || canonical_is_negative(mod_val) {
                            return Err(DebugError::InvalidParameter {
                                message: format!("crt moduli must be > 0 (got {mod_val})"),
                            });
                        }
                    }
                }
                "discrete_log" => {
                    if base.is_none() || target.is_none() || modulus.is_none() {
                        return Err(DebugError::InvalidParameter {
                            message: "discrete_log requires `base`, `target`, and `modulus`"
                                .to_string(),
                        });
                    }
                }
                "mod_sqrt" | "mod_inv" => {
                    if a.is_none() || modulus.is_none() {
                        return Err(DebugError::InvalidParameter {
                            message: format!("{op} requires `a` and `modulus`"),
                        });
                    }
                }
                "nth_root_mod" if a.is_none() || k.is_none() || modulus.is_none() => {
                    return Err(DebugError::InvalidParameter {
                        message: "nth_root_mod requires `a`, `k`, and `modulus`".to_string(),
                    });
                }
                _ => {}
            }

            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "number_theory",
                    "nt_op": op,
                    "n": n,
                    "a": a,
                    "k": k,
                    "base": base,
                    "target": target,
                    "modulus": modulus,
                    "order": order,
                    "remainders": remainders,
                    "moduli": moduli,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "poly" => {
            let args: AlgebraPolyArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let op = args.operation.trim().to_ascii_lowercase();
            if !matches!(
                op.as_str(),
                "roots_mod" | "factor_mod" | "gcd_mod" | "coppersmith_small_roots"
            ) {
                return Err(DebugError::InvalidParameter {
                    message: format!("Unsupported poly operation '{}'", args.operation),
                });
            }
            if args.coeffs.is_empty() || args.coeffs.len() > MAX_POLY_DEGREE + 1 {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "coeffs length must be between 1 and {}",
                        MAX_POLY_DEGREE + 1
                    ),
                });
            }
            let coeffs = convert_int_vec(&args.coeffs, "coeffs")?;
            let coeffs_b = args
                .coeffs_b
                .as_deref()
                .map(|c| {
                    if c.is_empty() || c.len() > MAX_POLY_DEGREE + 1 {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "coeffs_b length must be between 1 and {}",
                                MAX_POLY_DEGREE + 1
                            ),
                        });
                    }
                    convert_int_vec(c, "coeffs_b")
                })
                .transpose()?;
            if op == "gcd_mod" && coeffs_b.is_none() {
                return Err(DebugError::InvalidParameter {
                    message: "gcd_mod requires `coeffs_b`".to_string(),
                });
            }
            let modulus = args.modulus.to_canonical_string("modulus")?;
            if canonical_is_zero(&modulus) || canonical_is_negative(&modulus) || modulus == "1" {
                return Err(DebugError::InvalidParameter {
                    message: format!("poly modulus must be > 1 (got {modulus})"),
                });
            }
            let bound_x = args
                .bound_x
                .as_ref()
                .map(|v| v.to_canonical_string("bound_x"))
                .transpose()?;
            if let Some(beta) = args.beta {
                if !beta.is_finite() || beta <= 0.0 || beta > 1.0 {
                    return Err(DebugError::InvalidParameter {
                        message: "beta must be finite in (0.0, 1.0]".to_string(),
                    });
                }
            }
            if let Some(m) = args.m {
                if m == 0 || m > 20 {
                    return Err(DebugError::InvalidParameter {
                        message: "m must be between 1 and 20".to_string(),
                    });
                }
            }

            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "poly",
                    "poly_op": op,
                    "coeffs": coeffs,
                    "coeffs_b": coeffs_b,
                    "modulus": modulus,
                    "bound_x": bound_x,
                    "beta": args.beta,
                    "m": args.m,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "prng" => {
            let args: AlgebraPrngArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let kind = args.kind.trim().to_ascii_lowercase();
            if !matches!(
                kind.as_str(),
                "lcg" | "lfsr_gf2" | "mt19937" | "xorshift32" | "xorshift64"
            ) {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Unsupported PRNG kind '{}'; expected lcg, lfsr_gf2, mt19937, xorshift32, or xorshift64",
                        args.kind
                    ),
                });
            }
            if args.outputs.is_empty() || args.outputs.len() > MAX_OUTPUTS_LEN {
                return Err(DebugError::InvalidParameter {
                    message: format!("outputs length must be between 1 and {MAX_OUTPUTS_LEN}"),
                });
            }
            if args.predict_count > MAX_PREDICT_COUNT {
                return Err(DebugError::InvalidParameter {
                    message: format!("predict_count must not exceed {MAX_PREDICT_COUNT}"),
                });
            }

            if kind == "lfsr_gf2" {
                let mut bits = Vec::with_capacity(args.outputs.len());
                for val in &args.outputs {
                    let v = val.to_i128("outputs")?;
                    if v != 0 && v != 1 {
                        return Err(DebugError::InvalidParameter {
                            message: format!("lfsr_gf2 outputs must be 0 or 1 bits (got {v})"),
                        });
                    }
                    bits.push(v as u8);
                }
                let res = berlekamp_massey_gf2(&bits, args.predict_count)?;
                return Ok(json!({
                    "backend": "rust-gf2",
                    "kind": "lfsr_gf2",
                    "linear_complexity": res.linear_complexity,
                    "connection_poly_coeffs": res.connection_poly_coeffs,
                    "taps": res.taps,
                    "predictions": res.predictions,
                }));
            }

            let outputs = convert_int_vec(&args.outputs, "outputs")?;
            let modulus = args
                .modulus
                .as_ref()
                .map(|v| v.to_canonical_string("modulus"))
                .transpose()?;
            let multiplier = args
                .multiplier
                .as_ref()
                .map(|v| v.to_canonical_string("multiplier"))
                .transpose()?;
            let increment = args
                .increment
                .as_ref()
                .map(|v| v.to_canonical_string("increment"))
                .transpose()?;

            run_python_worker(
                args.python_path.as_deref(),
                ALGEBRA_WORKER_SCRIPT,
                json!({
                    "operation": "prng",
                    "kind": kind,
                    "outputs": outputs,
                    "modulus": modulus,
                    "multiplier": multiplier,
                    "increment": increment,
                    "predict_count": args.predict_count,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown solver.algebra operation '{other}'"),
        }),
    }
}
