use crate::catalogue::{
    CpConstraint, SatCpSatArgs, SatMaxSatArgs, SatSolveCnfArgs, SolverInfoArgs, MAX_CP_CONSTRAINTS,
    MAX_CP_VARS, MAX_DIMACS_BYTES, MAX_MODELS,
};
use crate::worker::{run_python_worker, validate_non_empty_no_nul, validate_timeout_ms};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::HashSet;

const SAT_WORKER_SCRIPT: &str = include_str!("sat_worker.py");

fn validate_clause_literals(clause: &[i32], label: &str) -> Result<()> {
    for &lit in clause {
        if lit == 0 {
            return Err(DebugError::InvalidParameter {
                message: format!("{label} must not contain 0 literals"),
            });
        }
    }
    Ok(())
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: SolverInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            run_python_worker(
                args.python_path.as_deref(),
                SAT_WORKER_SCRIPT,
                json!({
                    "operation": "info",
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "solve_cnf" => {
            let args: SatSolveCnfArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let solver = args.solver.trim().to_ascii_lowercase();
            if !matches!(
                solver.as_str(),
                "auto" | "cadical" | "cryptominisat" | "glucose" | "maplechrono" | "minisat"
            ) {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Unsupported SAT solver '{}'; expected auto, cadical, cryptominisat, glucose, maplechrono, or minisat",
                        args.solver
                    ),
                });
            }
            if args.max_models == 0 || args.max_models > MAX_MODELS {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_models must be between 1 and {MAX_MODELS}"),
                });
            }

            let dimacs = match args.dimacs.as_deref() {
                Some(raw) => {
                    let s = validate_non_empty_no_nul(raw, "dimacs")?;
                    if s.len() > MAX_DIMACS_BYTES {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "dimacs exceeds maximum size of {MAX_DIMACS_BYTES} bytes"
                            ),
                        });
                    }
                    Some(s)
                }
                None => None,
            };

            let has_clauses = args.clauses.as_ref().is_some_and(|c| !c.is_empty());
            let has_xor = args.xor_clauses.as_ref().is_some_and(|x| !x.is_empty());
            if dimacs.is_none() && !has_clauses && !has_xor {
                return Err(DebugError::InvalidParameter {
                    message: "solve_cnf requires at least one of dimacs, clauses, or xor_clauses"
                        .to_string(),
                });
            }
            if has_xor && solver != "auto" && solver != "cryptominisat" {
                return Err(DebugError::InvalidParameter {
                    message: "xor_clauses require solver='auto' or solver='cryptominisat'"
                        .to_string(),
                });
            }
            if let Some(clauses) = &args.clauses {
                for clause in clauses {
                    validate_clause_literals(clause, "clauses")?;
                }
            }
            if let Some(xors) = &args.xor_clauses {
                for xc in xors {
                    if xc.lits.is_empty() {
                        return Err(DebugError::InvalidParameter {
                            message: "xor_clauses entries must contain at least one variable index"
                                .to_string(),
                        });
                    }
                    for &v in &xc.lits {
                        if v <= 0 {
                            return Err(DebugError::InvalidParameter {
                                message: format!("xor_clauses variable indices must be positive integers (got {v})"),
                            });
                        }
                    }
                }
            }
            if let Some(assumptions) = &args.assumptions {
                validate_clause_literals(assumptions, "assumptions")?;
            }

            run_python_worker(
                args.python_path.as_deref(),
                SAT_WORKER_SCRIPT,
                json!({
                    "operation": "solve_cnf",
                    "dimacs": dimacs,
                    "clauses": args.clauses,
                    "xor_clauses": args.xor_clauses,
                    "solver": solver,
                    "assumptions": args.assumptions,
                    "max_models": args.max_models,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "maxsat" => {
            let args: SatMaxSatArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            let wcnf = match args.wcnf.as_deref() {
                Some(raw) => {
                    let s = validate_non_empty_no_nul(raw, "wcnf")?;
                    if s.len() > MAX_DIMACS_BYTES {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "wcnf exceeds maximum size of {MAX_DIMACS_BYTES} bytes"
                            ),
                        });
                    }
                    Some(s)
                }
                None => None,
            };
            let has_hard = args.hard_clauses.as_ref().is_some_and(|c| !c.is_empty());
            let has_soft = args.soft_clauses.as_ref().is_some_and(|c| !c.is_empty());
            if wcnf.is_none() && !has_hard && !has_soft {
                return Err(DebugError::InvalidParameter {
                    message: "maxsat requires wcnf or hard_clauses/soft_clauses".to_string(),
                });
            }
            if let Some(hard) = &args.hard_clauses {
                for clause in hard {
                    validate_clause_literals(clause, "hard_clauses")?;
                }
            }
            if let Some(soft) = &args.soft_clauses {
                for sc in soft {
                    if sc.weight == 0 {
                        return Err(DebugError::InvalidParameter {
                            message: "soft_clauses weight must be >= 1".to_string(),
                        });
                    }
                    validate_clause_literals(&sc.clause, "soft_clauses")?;
                }
            }
            run_python_worker(
                args.python_path.as_deref(),
                SAT_WORKER_SCRIPT,
                json!({
                    "operation": "maxsat",
                    "wcnf": wcnf,
                    "hard_clauses": args.hard_clauses,
                    "soft_clauses": args.soft_clauses,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        "cp_sat" => {
            let args: SatCpSatArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms)?;
            if args.variables.is_empty() || args.variables.len() > MAX_CP_VARS {
                return Err(DebugError::InvalidParameter {
                    message: format!("variables count must be between 1 and {MAX_CP_VARS}"),
                });
            }
            if args.constraints.len() > MAX_CP_CONSTRAINTS {
                return Err(DebugError::InvalidParameter {
                    message: format!("constraints count must not exceed {MAX_CP_CONSTRAINTS}"),
                });
            }
            if args.max_solutions == 0 || args.max_solutions > MAX_MODELS {
                return Err(DebugError::InvalidParameter {
                    message: format!("max_solutions must be between 1 and {MAX_MODELS}"),
                });
            }
            if args.num_workers == 0 || args.num_workers > 32 {
                return Err(DebugError::InvalidParameter {
                    message: "num_workers must be between 1 and 32".to_string(),
                });
            }
            if args.objective.is_some() && args.max_solutions > 1 {
                return Err(DebugError::InvalidParameter {
                    message: "max_solutions > 1 is only supported when objective is omitted"
                        .to_string(),
                });
            }

            let mut var_names = HashSet::with_capacity(args.variables.len());
            for v in &args.variables {
                let clean = validate_non_empty_no_nul(&v.name, "variable name")?;
                if clean != v.name {
                    return Err(DebugError::InvalidParameter {
                        message: format!(
                            "variable name '{}' must not have leading/trailing whitespace",
                            v.name
                        ),
                    });
                }
                if v.lb > v.ub {
                    return Err(DebugError::InvalidParameter {
                        message: format!("variable '{}' has lb ({}) > ub ({})", v.name, v.lb, v.ub),
                    });
                }
                if !var_names.insert(v.name.clone()) {
                    return Err(DebugError::InvalidParameter {
                        message: format!("duplicate variable name '{}'", v.name),
                    });
                }
            }

            let ensure_var = |name: &str| -> Result<()> {
                if !var_names.contains(name) {
                    return Err(DebugError::InvalidParameter {
                        message: format!("unknown CP-SAT variable '{name}'"),
                    });
                }
                Ok(())
            };

            for c in &args.constraints {
                match c {
                    CpConstraint::Linear { terms, op, .. } => {
                        if !matches!(op.as_str(), "==" | "!=" | "<=" | ">=" | "<" | ">") {
                            return Err(DebugError::InvalidParameter {
                                message: format!("unsupported linear op '{op}'"),
                            });
                        }
                        for t in terms {
                            ensure_var(&t.var)?;
                        }
                    }
                    CpConstraint::AllDifferent { vars } => {
                        for v in vars {
                            ensure_var(v)?;
                        }
                    }
                    CpConstraint::ModEq {
                        target,
                        expr,
                        modulus,
                    } => {
                        ensure_var(target)?;
                        ensure_var(expr)?;
                        if *modulus <= 0 {
                            return Err(DebugError::InvalidParameter {
                                message: format!("mod_eq modulus must be > 0 (got {modulus})"),
                            });
                        }
                    }
                    CpConstraint::ProdEq { target, vars } => {
                        ensure_var(target)?;
                        if vars.is_empty() {
                            return Err(DebugError::InvalidParameter {
                                message: "prod_eq vars must not be empty".to_string(),
                            });
                        }
                        for v in vars {
                            ensure_var(v)?;
                        }
                    }
                    CpConstraint::Element {
                        target,
                        index,
                        array,
                    } => {
                        ensure_var(target)?;
                        ensure_var(index)?;
                        if array.is_empty() {
                            return Err(DebugError::InvalidParameter {
                                message: "element array must not be empty".to_string(),
                            });
                        }
                    }
                    CpConstraint::AllowedAssignments { vars, tuples }
                    | CpConstraint::ForbiddenAssignments { vars, tuples } => {
                        if vars.is_empty() {
                            return Err(DebugError::InvalidParameter {
                                message: "table constraint vars must not be empty".to_string(),
                            });
                        }
                        for v in vars {
                            ensure_var(v)?;
                        }
                        for row in tuples {
                            if row.len() != vars.len() {
                                return Err(DebugError::InvalidParameter {
                                    message: format!(
                                        "table tuple length {} does not match vars length {}",
                                        row.len(),
                                        vars.len()
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            if let Some(obj) = &args.objective {
                let dir = obj.direction.trim().to_ascii_lowercase();
                if !matches!(dir.as_str(), "min" | "max" | "minimize" | "maximize") {
                    return Err(DebugError::InvalidParameter {
                        message: format!("unsupported objective direction '{}'", obj.direction),
                    });
                }
                for t in &obj.terms {
                    ensure_var(&t.var)?;
                }
            }

            run_python_worker(
                args.python_path.as_deref(),
                SAT_WORKER_SCRIPT,
                json!({
                    "operation": "cp_sat",
                    "variables": args.variables,
                    "constraints": args.constraints,
                    "objective": args.objective,
                    "max_solutions": args.max_solutions,
                    "num_workers": args.num_workers,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )
            .await
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown solver.sat operation '{other}'"),
        }),
    }
}
