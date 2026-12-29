import json
import sys
import threading


def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def handle_info():
    import ortools
    import pycryptosat
    from pysat import solvers as ps

    avail = []
    for key, pysat_name in (
        ("cadical", "cadical195"),
        ("glucose", "glucose42"),
        ("maplechrono", "maplechrono"),
        ("minisat", "minisat22"),
    ):
        try:
            s = ps.Solver(name=pysat_name)
            s.delete()
            avail.append(key)
        except Exception:
            pass
    return {
        "python": sys.executable,
        "pysat_solvers": avail,
        "cryptominisat_available": hasattr(pycryptosat, "Solver"),
        "maxsat_available": True,
        "ortools_version": ortools.__version__,
    }


def parse_dimacs_cnf(text):
    clauses = []
    current = []
    declared_vars = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("c"):
            continue
        if s.startswith("p "):
            parts = s.split()
            if len(parts) >= 3 and parts[1] == "cnf":
                declared_vars = max(declared_vars, int(parts[2]))
            continue
        for tok in s.split():
            if tok == "%":
                return clauses, declared_vars
            lit = int(tok)
            if lit == 0:
                clauses.append(current)
                current = []
            else:
                current.append(lit)
                declared_vars = max(declared_vars, abs(lit))
    if current:
        clauses.append(current)
    return clauses, declared_vars


def solve_with_cryptominisat(all_clauses, xor_clauses, assumptions, max_models):
    import pycryptosat

    s = pycryptosat.Solver()
    max_var = 0
    for c in all_clauses:
        for lit in c:
            max_var = max(max_var, abs(lit))
        s.add_clause(c)
    for xc in xor_clauses or []:
        lits = [int(v) for v in xc["lits"]]
        for v in lits:
            max_var = max(max_var, abs(v))
        s.add_xor_clause(lits, bool(xc.get("rhs", True)))

    models = []
    assump = [int(a) for a in (assumptions or [])]
    for a in assump:
        max_var = max(max_var, abs(a))

    status = "unsat"
    for _ in range(max_models):
        sat, sol = s.solve(assump)
        if not sat:
            if not models:
                status = "unsat"
            break
        status = "sat"
        lits = []
        for var in range(1, max_var + 1):
            val = sol[var] if var < len(sol) else False
            lits.append(var if val else -var)
        models.append(lits)
        if len(models) >= max_models or not lits:
            break
        s.add_clause([-lit for lit in lits])

    return {
        "backend": "cryptominisat",
        "status": status,
        "num_vars": max_var,
        "num_clauses": len(all_clauses),
        "num_xor_clauses": len(xor_clauses or []),
        "model": models[0] if models else None,
        "models": models,
    }


def solve_with_pysat(all_clauses, solver_key, assumptions, max_models, timeout_ms):
    from pysat import solvers as ps

    name_map = {
        "auto": "cadical195",
        "cadical": "cadical195",
        "glucose": "glucose42",
        "maplechrono": "maplechrono",
        "minisat": "minisat22",
    }
    pysat_name = name_map[solver_key]
    max_var = 0
    for c in all_clauses:
        for lit in c:
            max_var = max(max_var, abs(lit))
    assump = [int(a) for a in (assumptions or [])]
    for a in assump:
        max_var = max(max_var, abs(a))

    models = []
    status = "unknown"
    timed_out = False
    solver = ps.Solver(name=pysat_name, bootstrap_with=all_clauses)

    def on_timeout():
        nonlocal timed_out
        timed_out = True
        solver.interrupt()

    timer = threading.Timer(max(timeout_ms, 1) / 1000.0, on_timeout)
    timer.start()
    try:
        for _ in range(max_models):
            res = solver.solve_limited(assumptions=assump, expect_interrupt=True)
            if res is None:
                if not models:
                    status = "unknown"
                break
            if res is False:
                if not models:
                    status = "unsat"
                break
            status = "sat"
            model = solver.get_model()
            models.append(model)
            if len(models) >= max_models or not model:
                break
            solver.add_clause([-lit for lit in model])
    finally:
        timer.cancel()
        solver.delete()

    return {
        "backend": pysat_name,
        "status": status,
        "timed_out": timed_out,
        "num_vars": max_var,
        "num_clauses": len(all_clauses),
        "model": models[0] if models else None,
        "models": models,
    }


def handle_maxsat(req):
    from pysat import formula as pf
    from pysat.examples.rc2 import RC2

    if req.get("wcnf"):
        wcnf = pf.WCNF(from_string=req["wcnf"])
    else:
        wcnf = pf.WCNF()
        for hc in req.get("hard_clauses") or []:
            wcnf.append([int(x) for x in hc])
        for sc in req.get("soft_clauses") or []:
            wcnf.append([int(x) for x in sc["clause"]], weight=int(sc.get("weight", 1)))

    with RC2(wcnf) as rc2:
        model = rc2.compute()
        if model is None:
            return {
                "backend": "rc2",
                "status": "unsat",
                "cost": None,
                "model": None,
            }
        return {
            "backend": "rc2",
            "status": "optimal",
            "cost": rc2.cost,
            "model": model,
        }


def build_linear_expr(var_map, terms):
    expr = 0
    for t in terms:
        expr = expr + int(t.get("coeff", 1)) * var_map[t["var"]]
    return expr


def handle_cp_sat(req):
    from ortools.sat.python import cp_model

    model = cp_model.CpModel()
    var_map = {}
    var_order = []
    for v in req["variables"]:
        name = v["name"]
        var_map[name] = model.new_int_var(int(v["lb"]), int(v["ub"]), name)
        var_order.append(name)

    for c in req.get("constraints") or []:
        kind = c["kind"]
        if kind == "linear":
            expr = build_linear_expr(var_map, c["terms"])
            rhs = int(c["rhs"])
            op = c["op"]
            if op == "==":
                model.add(expr == rhs)
            elif op == "!=":
                model.add(expr != rhs)
            elif op == "<=":
                model.add(expr <= rhs)
            elif op == ">=":
                model.add(expr >= rhs)
            elif op == "<":
                model.add(expr < rhs)
            elif op == ">":
                model.add(expr > rhs)
        elif kind == "all_different":
            model.add_all_different([var_map[name] for name in c["vars"]])
        elif kind == "mod_eq":
            model.add_modulo_equality(var_map[c["target"]], var_map[c["expr"]], int(c["modulus"]))
        elif kind == "prod_eq":
            model.add_multiplication_equality(var_map[c["target"]], [var_map[name] for name in c["vars"]])
        elif kind == "element":
            model.add_element(var_map[c["index"]], [int(x) for x in c["array"]], var_map[c["target"]])
        elif kind == "allowed_assignments":
            model.add_allowed_assignments(
                [var_map[name] for name in c["vars"]],
                [[int(x) for x in row] for row in c["tuples"]],
            )
        elif kind == "forbidden_assignments":
            model.add_forbidden_assignments(
                [var_map[name] for name in c["vars"]],
                [[int(x) for x in row] for row in c["tuples"]],
            )

    objective = req.get("objective")
    if objective:
        obj_expr = build_linear_expr(var_map, objective["terms"])
        direction = objective["direction"].strip().lower()
        if direction in ("min", "minimize"):
            model.minimize(obj_expr)
        else:
            model.maximize(obj_expr)

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = max(int(req.get("timeout_ms", 15000)), 1) / 1000.0
    solver.parameters.num_search_workers = int(req.get("num_workers", 4))
    max_solutions = int(req.get("max_solutions", 1))

    if objective is None and max_solutions > 1:
        solutions = []

        class Collector(cp_model.CpSolverSolutionCallback):
            def on_solution_callback(self):
                solutions.append({name: self.value(var_map[name]) for name in var_order})
                if len(solutions) >= max_solutions:
                    self.stop_search()

        solver.parameters.enumerate_all_solutions = True
        status = solver.solve(model, Collector())
        return {
            "backend": "ortools-cp-sat",
            "status": solver.status_name(status),
            "solution": solutions[0] if solutions else None,
            "solutions": solutions,
            "objective_value": None,
            "wall_time_secs": solver.wall_time,
        }

    status = solver.solve(model)
    status_name = solver.status_name(status)
    has_sol = status in (cp_model.OPTIMAL, cp_model.FEASIBLE)
    sol = {name: solver.value(var_map[name]) for name in var_order} if has_sol else None
    obj_val = solver.objective_value if (has_sol and objective is not None) else None
    return {
        "backend": "ortools-cp-sat",
        "status": status_name,
        "solution": sol,
        "solutions": [sol] if sol is not None else [],
        "objective_value": obj_val,
        "wall_time_secs": solver.wall_time,
    }


def main():
    try:
        req = json.loads(sys.stdin.readline())
        op = req["operation"]
        if op == "info":
            emit({"ok": True, "result": handle_info()})
            return
        if op == "solve_cnf":
            all_clauses = []
            if req.get("dimacs"):
                parsed, _ = parse_dimacs_cnf(req["dimacs"])
                all_clauses.extend(parsed)
            if req.get("clauses"):
                all_clauses.extend([[int(x) for x in c] for c in req["clauses"]])
            xor_clauses = req.get("xor_clauses") or []
            solver_key = req.get("solver", "auto")
            max_models = int(req.get("max_models", 1))
            assumptions = req.get("assumptions")
            if solver_key == "cryptominisat" or xor_clauses:
                res = solve_with_cryptominisat(all_clauses, xor_clauses, assumptions, max_models)
            else:
                res = solve_with_pysat(
                    all_clauses,
                    solver_key,
                    assumptions,
                    max_models,
                    int(req.get("timeout_ms", 15000)),
                )
            emit({"ok": True, "result": res})
            return
        if op == "maxsat":
            emit({"ok": True, "result": handle_maxsat(req)})
            return
        if op == "cp_sat":
            emit({"ok": True, "result": handle_cp_sat(req)})
            return
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": f"Unknown sat op {op}"})
    except Exception as exc:
        emit({"ok": False, "code": "EXECUTION_FAILED", "message": str(exc)})


main()
