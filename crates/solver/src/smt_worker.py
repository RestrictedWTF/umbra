import json
import sys


def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def strip_smt2_commands(script, drop_heads):
    out = []
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == ";":
            j = script.find("\n", i)
            if j == -1:
                out.append(script[i:])
                break
            out.append(script[i : j + 1])
            i = j + 1
            continue
        if ch == "(":
            depth = 0
            j = i
            in_str = False
            in_pipe = False
            while j < n:
                c = script[j]
                if in_str:
                    if c == '"' and j + 1 < n and script[j + 1] == '"':
                        j += 2
                        continue
                    if c == '"':
                        in_str = False
                elif in_pipe:
                    if c == "|":
                        in_pipe = False
                else:
                    if c == ";":
                        nl = script.find("\n", j)
                        j = n if nl == -1 else nl + 1
                        continue
                    if c == '"':
                        in_str = True
                    elif c == "|":
                        in_pipe = True
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                j += 1
            form = script[i:j]
            inner = form[1:-1].lstrip()
            head = ""
            for c in inner:
                if c.isspace() or c in "()":
                    break
                head += c
            if head in drop_heads:
                i = j
                continue
            out.append(form)
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def choose_backend(smt2, requested, get_unsat_core):
    if requested != "auto":
        return requested
    if get_unsat_core:
        return "z3"
    lowered = smt2.lower()
    z3_markers = (
        "declare-const",
        "declare-datatypes",
        "declare-datatype",
        "define-funs-rec",
        "minimize",
        "maximize",
        "assert-soft",
        " str.",
        "(str.",
        "string",
        "regex",
        " re.",
        "(re.",
        "int)",
        " int ",
        "real)",
        " real ",
        "forall",
        "exists",
        "qf_lia",
        "qf_nia",
        "qf_lra",
        "qf_nra",
        "qf_auflia",
        "qf_s",
        "set-logic all",
    )
    for m in z3_markers:
        if m in lowered:
            return "z3"
    return "bitwuzla"


def format_bitwuzla_value(term):
    sort = term.sort()
    if sort.is_bool():
        b = term.value()
        return {"sort": "Bool", "value": bool(b)}
    if sort.is_bv():
        w = sort.bv_size()
        dec_str = term.value(10)
        hex_str = term.value(16)
        return {
            "sort": f"BitVec({w})",
            "bit_width": w,
            "decimal": dec_str,
            "hex": f"0x{hex_str}",
        }
    if sort.is_fp():
        return {
            "sort": f"FloatingPoint({sort.fp_exp_size()}, {sort.fp_sig_size()})",
            "value": term.str(),
        }
    return {"sort": str(sort), "value": term.str()}


def run_bitwuzla_solve(smt2, get_model, symbols_filter, max_models, timeout_ms):
    import bitwuzla

    tm = bitwuzla.TermManager()
    opts = bitwuzla.Options()
    opts.set(bitwuzla.Option.PRODUCE_MODELS, bool(get_model or max_models > 1))
    opts.set(bitwuzla.Option.TIME_LIMIT_PER, int(timeout_ms))
    parser = bitwuzla.Parser(tm, opts)
    cleaned = strip_smt2_commands(
        smt2,
        {"check-sat", "check-sat-assuming", "get-model", "get-value", "get-unsat-core", "exit"},
    )
    parser.parse(cleaned, parse_only=True, parse_file=False)
    bw = parser.bitwuzla()
    declared = [f for f in parser.get_declared_funs() if not f.sort().is_fun()]
    filter_set = set(symbols_filter) if symbols_filter else None

    models = []
    status = "unknown"
    for _ in range(max_models):
        res = bw.check_sat()
        if res == bitwuzla.Result.SAT:
            status = "sat"
            if not get_model and max_models == 1:
                break
            model_map = {}
            diffs = []
            for fun in declared:
                sym = fun.symbol()
                if sym is None:
                    continue
                val_term = bw.get_value(fun)
                if filter_set is None or sym in filter_set:
                    model_map[sym] = format_bitwuzla_value(val_term)
                if fun.sort().is_bv() or fun.sort().is_bool() or fun.sort().is_fp():
                    diffs.append(tm.mk_term(bitwuzla.Kind.DISTINCT, [fun, val_term]))
            if get_model:
                models.append(model_map)
            if len(models) >= max_models or not diffs:
                break
            block = diffs[0] if len(diffs) == 1 else tm.mk_term(bitwuzla.Kind.OR, diffs)
            bw.assert_formula(block)
        elif res == bitwuzla.Result.UNSAT:
            if not models:
                status = "unsat"
            break
        else:
            if not models:
                status = "unknown"
            break

    return {
        "backend": "bitwuzla",
        "status": status,
        "model": models[0] if models else None,
        "models": models,
        "unsat_core": None,
        "reason_unknown": None,
    }


def format_z3_value(z3_mod, val):
    import z3

    if z3.is_bv_value(val):
        w = val.size()
        iv = val.as_long()
        return {
            "sort": f"BitVec({w})",
            "bit_width": w,
            "decimal": str(iv),
            "hex": hex(iv),
        }
    if z3.is_bool(val):
        if z3.is_true(val):
            return {"sort": "Bool", "value": True}
        if z3.is_false(val):
            return {"sort": "Bool", "value": False}
        return {"sort": "Bool", "value": str(val)}
    if z3.is_int_value(val):
        return {"sort": "Int", "decimal": str(val.as_long())}
    if z3.is_rational_value(val):
        return {"sort": "Real", "value": str(val)}
    return {"sort": str(val.sort()), "value": str(val)}


def extract_z3_model(z3_mod, model, symbols_filter):
    out = {}
    filter_set = set(symbols_filter) if symbols_filter else None
    for decl in model.decls():
        name = decl.name()
        if filter_set is not None and name not in filter_set:
            continue
        if decl.arity() == 0:
            val = model.eval(decl(), model_completion=True)
            out[name] = format_z3_value(z3_mod, val)
        else:
            out[name] = {"sort": "FuncDecl", "value": str(model[decl])}
    return out


def run_z3_solve(smt2, get_model, get_unsat_core, symbols_filter, max_models, timeout_ms):
    import z3

    solver = z3.Solver()
    solver.set("timeout", int(timeout_ms))
    if get_unsat_core:
        solver.set("unsat_core", True)
    cleaned = strip_smt2_commands(
        smt2,
        {"check-sat", "check-sat-assuming", "get-model", "get-value", "get-unsat-core", "exit"},
    )
    if get_unsat_core and ":produce-unsat-cores" not in cleaned:
        cleaned = "(set-option :produce-unsat-cores true)\n" + cleaned
    solver.from_string(cleaned)

    models = []
    status = "unknown"
    reason_unknown = None
    unsat_core = None

    for _ in range(max_models):
        chk = solver.check()
        if chk == z3.sat:
            status = "sat"
            if not get_model and max_models == 1:
                break
            model = solver.model()
            if get_model:
                models.append(extract_z3_model(z3, model, symbols_filter))
            if len(models) >= max_models:
                break
            diffs = []
            for decl in model.decls():
                if decl.arity() == 0:
                    diffs.append(decl() != model[decl])
            if not diffs:
                break
            solver.add(z3.Or(diffs))
        elif chk == z3.unsat:
            if not models:
                status = "unsat"
                if get_unsat_core:
                    unsat_core = [str(c) for c in solver.unsat_core()]
            break
        else:
            if not models:
                status = "unknown"
                reason_unknown = solver.reason_unknown()
            break

    return {
        "backend": "z3",
        "status": status,
        "model": models[0] if models else None,
        "models": models,
        "unsat_core": unsat_core,
        "reason_unknown": reason_unknown,
    }


def run_z3_optimize(smt2, symbols_filter, timeout_ms):
    import z3

    opt = z3.Optimize()
    opt.set("timeout", int(timeout_ms))
    cleaned = strip_smt2_commands(
        smt2,
        {"check-sat", "check-sat-assuming", "get-model", "get-value", "get-objectives", "exit"},
    )
    opt.from_string(cleaned)
    chk = opt.check()
    if chk == z3.sat:
        model = opt.model()
        objectives = []
        for idx, obj in enumerate(opt.objectives()):
            evaluated = model.eval(obj, model_completion=True)
            objectives.append(
                {
                    "index": idx,
                    "expression": str(obj),
                    "value": format_z3_value(z3, evaluated),
                }
            )
        return {
            "backend": "z3",
            "status": "sat",
            "objectives": objectives,
            "model": extract_z3_model(z3, model, symbols_filter),
            "reason_unknown": None,
        }
    if chk == z3.unsat:
        return {
            "backend": "z3",
            "status": "unsat",
            "objectives": [],
            "model": None,
            "reason_unknown": None,
        }
    return {
        "backend": "z3",
        "status": "unknown",
        "objectives": [],
        "model": None,
        "reason_unknown": opt.reason_unknown(),
    }


def handle_info():
    import bitwuzla
    import z3

    return {
        "python": sys.executable,
        "bitwuzla_version": str(bitwuzla.version()),
        "z3_version": z3.get_version_string(),
        "default_bv_backend": "bitwuzla",
    }


def main():
    try:
        req = json.loads(sys.stdin.readline())
        op = req["operation"]
        if op == "info":
            emit({"ok": True, "result": handle_info()})
            return
        if op == "solve":
            smt2 = req["smt2"]
            requested = req["backend"]
            get_model = bool(req.get("get_model", True))
            get_unsat_core = bool(req.get("get_unsat_core", False))
            symbols = req.get("symbols")
            max_models = int(req.get("max_models", 1))
            timeout_ms = int(req.get("timeout_ms", 15000))
            chosen = choose_backend(smt2, requested, get_unsat_core)
            if chosen == "bitwuzla":
                try:
                    res = run_bitwuzla_solve(smt2, get_model, symbols, max_models, timeout_ms)
                except Exception as exc:
                    if requested == "auto":
                        res = run_z3_solve(
                            smt2, get_model, get_unsat_core, symbols, max_models, timeout_ms
                        )
                        res["fallback_from"] = f"bitwuzla ({exc})"
                    else:
                        emit({"ok": False, "code": "INVALID_PARAMETER", "message": f"Bitwuzla failed: {exc}"})
                        return
            else:
                res = run_z3_solve(
                    smt2, get_model, get_unsat_core, symbols, max_models, timeout_ms
                )
            emit({"ok": True, "result": res})
            return
        if op == "optimize":
            res = run_z3_optimize(
                req["smt2"],
                req.get("symbols"),
                int(req.get("timeout_ms", 15000)),
            )
            emit({"ok": True, "result": res})
            return
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": f"Unknown smt op {op}"})
    except Exception as exc:
        emit({"ok": False, "code": "EXECUTION_FAILED", "message": str(exc)})


main()
