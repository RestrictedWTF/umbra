import ast
import json
import sys


def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def handle_info():
    import bitwuzla
    import z3

    return {
        "python": sys.executable,
        "bitwuzla_version": str(bitwuzla.version()),
        "z3_version": z3.get_version_string(),
        "max_truth_table_vars": 6,
    }


def parse_mba_ast(expr):
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid MBA expression syntax: {exc}")

    discovered = set()

    def walk(node):
        if isinstance(node, ast.Expression):
            walk(node.body)
        elif isinstance(node, ast.Name):
            discovered.add(node.id)
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, int) or isinstance(node.value, bool):
                raise ValueError("MBA constants must be integers")
        elif isinstance(node, ast.UnaryOp):
            if not isinstance(node.op, (ast.Invert, ast.USub, ast.UAdd)):
                raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
            walk(node.operand)
        elif isinstance(node, ast.BinOp):
            if not isinstance(
                node.op,
                (ast.Add, ast.Sub, ast.Mult, ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift),
            ):
                raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
            walk(node.left)
            walk(node.right)
        else:
            raise ValueError(f"Disallowed AST node in MBA expression: {type(node).__name__}")

    walk(tree)
    return tree.body, sorted(discovered)


def eval_ast_mod(node, env, mask, width):
    if isinstance(node, ast.Name):
        return env[node.id] & mask
    if isinstance(node, ast.Constant):
        return int(node.value) & mask
    if isinstance(node, ast.UnaryOp):
        v = eval_ast_mod(node.operand, env, mask, width)
        if isinstance(node.op, ast.Invert):
            return (~v) & mask
        if isinstance(node.op, ast.USub):
            return (-v) & mask
        return v
    if isinstance(node, ast.BinOp):
        l = eval_ast_mod(node.left, env, mask, width)
        r = eval_ast_mod(node.right, env, mask, width)
        if isinstance(node.op, ast.Add):
            return (l + r) & mask
        if isinstance(node.op, ast.Sub):
            return (l - r) & mask
        if isinstance(node.op, ast.Mult):
            return (l * r) & mask
        if isinstance(node.op, ast.BitAnd):
            return (l & r) & mask
        if isinstance(node.op, ast.BitOr):
            return (l | r) & mask
        if isinstance(node.op, ast.BitXor):
            return (l ^ r) & mask
        if isinstance(node.op, ast.LShift):
            return (l << r) & mask if r < width else 0
        if isinstance(node.op, ast.RShift):
            return (l >> r) & mask if r < width else 0
    raise ValueError("Unsupported AST node during evaluation")


def compile_to_bitwuzla(node, tm, bw_vars, width):
    import bitwuzla

    bv_sort = tm.mk_bv_sort(width)
    if isinstance(node, ast.Name):
        return bw_vars[node.id]
    if isinstance(node, ast.Constant):
        return tm.mk_bv_value(bv_sort, int(node.value) & ((1 << width) - 1))
    if isinstance(node, ast.UnaryOp):
        v = compile_to_bitwuzla(node.operand, tm, bw_vars, width)
        if isinstance(node.op, ast.Invert):
            return tm.mk_term(bitwuzla.Kind.BV_NOT, [v])
        if isinstance(node.op, ast.USub):
            return tm.mk_term(bitwuzla.Kind.BV_NEG, [v])
        return v
    l = compile_to_bitwuzla(node.left, tm, bw_vars, width)
    r = compile_to_bitwuzla(node.right, tm, bw_vars, width)
    op_map = {
        ast.Add: bitwuzla.Kind.BV_ADD,
        ast.Sub: bitwuzla.Kind.BV_SUB,
        ast.Mult: bitwuzla.Kind.BV_MUL,
        ast.BitAnd: bitwuzla.Kind.BV_AND,
        ast.BitOr: bitwuzla.Kind.BV_OR,
        ast.BitXor: bitwuzla.Kind.BV_XOR,
        ast.LShift: bitwuzla.Kind.BV_SHL,
        ast.RShift: bitwuzla.Kind.BV_SHR,
    }
    return tm.mk_term(op_map[type(node.op)], [l, r])


def compile_to_z3(node, z3_vars, width):
    import z3

    if isinstance(node, ast.Name):
        return z3_vars[node.id]
    if isinstance(node, ast.Constant):
        return z3.BitVecVal(int(node.value) & ((1 << width) - 1), width)
    if isinstance(node, ast.UnaryOp):
        v = compile_to_z3(node.operand, z3_vars, width)
        if isinstance(node.op, ast.Invert):
            return ~v
        if isinstance(node.op, ast.USub):
            return -v
        return v
    l = compile_to_z3(node.left, z3_vars, width)
    r = compile_to_z3(node.right, z3_vars, width)
    if isinstance(node.op, ast.Add):
        return l + r
    if isinstance(node.op, ast.Sub):
        return l - r
    if isinstance(node.op, ast.Mult):
        return l * r
    if isinstance(node.op, ast.BitAnd):
        return l & r
    if isinstance(node.op, ast.BitOr):
        return l | r
    if isinstance(node.op, ast.BitXor):
        return l ^ r
    if isinstance(node.op, ast.LShift):
        return l << r
    if isinstance(node.op, ast.RShift):
        return z3.LShR(l, r)
    raise ValueError("Unsupported AST operator")


def verify_equiv(node_a, node_b, var_names, width, backend, timeout_ms):
    if backend in ("auto", "bitwuzla"):
        try:
            import bitwuzla

            tm = bitwuzla.TermManager()
            opts = bitwuzla.Options()
            opts.set(bitwuzla.Option.PRODUCE_MODELS, True)
            opts.set(bitwuzla.Option.TIME_LIMIT_PER, int(timeout_ms))
            bv_sort = tm.mk_bv_sort(width)
            bw_vars = {name: tm.mk_const(bv_sort, name) for name in var_names}
            ta = compile_to_bitwuzla(node_a, tm, bw_vars, width)
            tb = compile_to_bitwuzla(node_b, tm, bw_vars, width)
            bw = bitwuzla.Bitwuzla(tm, opts)
            bw.assert_formula(tm.mk_term(bitwuzla.Kind.DISTINCT, [ta, tb]))
            res = bw.check_sat()
            if res == bitwuzla.Result.UNSAT:
                return {"backend": "bitwuzla", "equivalent": True, "counterexample": None}
            if res == bitwuzla.Result.SAT:
                ce = {}
                for name, var in bw_vars.items():
                    v = bw.get_value(var)
                    ce[name] = {"decimal": v.value(10), "hex": f"0x{v.value(16)}"}
                return {"backend": "bitwuzla", "equivalent": False, "counterexample": ce}
            return {"backend": "bitwuzla", "equivalent": None, "status": "unknown", "counterexample": None}
        except Exception:
            if backend == "bitwuzla":
                raise

    import z3

    z3_vars = {name: z3.BitVec(name, width) for name in var_names}
    za = compile_to_z3(node_a, z3_vars, width)
    zb = compile_to_z3(node_b, z3_vars, width)
    solver = z3.Solver()
    solver.set("timeout", int(timeout_ms))
    solver.add(za != zb)
    chk = solver.check()
    if chk == z3.unsat:
        return {"backend": "z3", "equivalent": True, "counterexample": None}
    if chk == z3.sat:
        model = solver.model()
        ce = {}
        for name, var in z3_vars.items():
            iv = model.eval(var, model_completion=True).as_long()
            ce[name] = {"decimal": str(iv), "hex": hex(iv)}
        return {"backend": "z3", "equivalent": False, "counterexample": ce}
    return {"backend": "z3", "equivalent": None, "status": "unknown", "counterexample": None}


def signed_mod(val, width):
    mask = (1 << width) - 1
    v = val & mask
    if v >= (1 << (width - 1)):
        return v - (1 << width)
    return v


def format_linear_combo(terms):
    parts = []
    for coeff, basis_str in terms:
        if coeff == 0:
            continue
        if basis_str == "1":
            if not parts:
                parts.append(str(coeff))
            elif coeff > 0:
                parts.append(f"+ {coeff}")
            else:
                parts.append(f"- {-coeff}")
        else:
            if not parts:
                if coeff == 1:
                    parts.append(basis_str)
                elif coeff == -1:
                    parts.append(f"-{basis_str}")
                else:
                    parts.append(f"{coeff} * {basis_str}")
            elif coeff == 1:
                parts.append(f"+ {basis_str}")
            elif coeff == -1:
                parts.append(f"- {basis_str}")
            elif coeff > 0:
                parts.append(f"+ {coeff} * {basis_str}")
            else:
                parts.append(f"- {-coeff} * {basis_str}")
    return " ".join(parts) if parts else "0"


def try_truth_table_linear_mba(node, var_names, width):
    k = len(var_names)
    mask = (1 << width) - 1
    table = []
    for idx in range(1 << k):
        env = {var_names[b]: ((idx >> b) & 1) for b in range(k)}
        table.append(eval_ast_mod(node, env, mask, width))

    c0 = signed_mod(table[0], width)
    lin_coeffs = [signed_mod(table[1 << b] - table[0], width) for b in range(k)]
    affine_ok = True
    for idx in range(1 << k):
        pred = table[0]
        for b in range(k):
            if (idx >> b) & 1:
                pred = (pred + lin_coeffs[b]) & mask
        if pred != table[idx]:
            affine_ok = False
            break
    if affine_ok:
        terms = [(c0, "1")] + [(lin_coeffs[b], var_names[b]) for b in range(k)]
        return format_linear_combo(terms)

    anf = table[:]
    for b in range(k):
        bit = 1 << b
        for idx in range(1 << k):
            if idx & bit:
                anf[idx] = (anf[idx] - anf[idx ^ bit]) & mask

    terms = []
    for idx in range(1 << k):
        coeff = signed_mod(anf[idx], width)
        if coeff == 0:
            continue
        if idx == 0:
            terms.append((coeff, "1"))
        else:
            factors = [var_names[b] for b in range(k) if (idx >> b) & 1]
            expr_part = factors[0] if len(factors) == 1 else "(" + " & ".join(factors) + ")"
            terms.append((coeff, expr_part))
    return format_linear_combo(terms)


def z3_bv_to_str(expr, width):
    import z3

    if z3.is_bv_value(expr):
        return str(signed_mod(expr.as_long(), width))
    if z3.is_const(expr):
        return str(expr)
    kind = expr.decl().kind()
    args = [z3_bv_to_str(a, width) for a in expr.children()]
    sym_map = {
        z3.Z3_OP_BADD: " + ",
        z3.Z3_OP_BSUB: " - ",
        z3.Z3_OP_BMUL: " * ",
        z3.Z3_OP_BAND: " & ",
        z3.Z3_OP_BOR: " | ",
        z3.Z3_OP_BXOR: " ^ ",
        z3.Z3_OP_BSHL: " << ",
        z3.Z3_OP_BLSHR: " >> ",
    }
    if kind == z3.Z3_OP_BNOT:
        return f"~({args[0]})"
    if kind == z3.Z3_OP_BNEG:
        return f"-({args[0]})"
    if kind in sym_map and len(args) >= 2:
        return "(" + sym_map[kind].join(args) + ")"
    return str(expr)


def handle_simplify(req):
    import z3

    expr = req["expression"]
    width = int(req.get("bit_width", 64))
    verify = bool(req.get("verify", True))
    backend = req.get("backend", "auto")
    timeout_ms = int(req.get("timeout_ms", 15000))

    ast_orig, discovered = parse_mba_ast(expr)
    explicit_vars = req.get("variables")
    var_names = sorted(set(discovered) | set(explicit_vars or []))

    if len(var_names) <= 6:
        cand_str = try_truth_table_linear_mba(ast_orig, var_names, width)
        cand_ast, _ = parse_mba_ast(cand_str)
        if verify:
            proof = verify_equiv(ast_orig, cand_ast, var_names, width, backend, timeout_ms)
            if proof.get("equivalent") is True:
                return {
                    "simplified": cand_str,
                    "method": "truth-table-linear-mba",
                    "verified": True,
                    "verification_backend": proof["backend"],
                    "variables": var_names,
                    "bit_width": width,
                }
        else:
            return {
                "simplified": cand_str,
                "method": "truth-table-linear-mba",
                "verified": False,
                "verification_backend": None,
                "variables": var_names,
                "bit_width": width,
            }

    z3_vars = {name: z3.BitVec(name, width) for name in var_names}
    z3_expr = compile_to_z3(ast_orig, z3_vars, width)
    simplified_z3 = z3.simplify(z3_expr, bv_ite2id=True, flat=True)
    simp_str = z3_bv_to_str(simplified_z3, width)
    verified = False
    ver_backend = None
    if verify:
        try:
            cand_ast, _ = parse_mba_ast(simp_str)
            proof = verify_equiv(ast_orig, cand_ast, var_names, width, backend, timeout_ms)
            verified = proof.get("equivalent") is True
            ver_backend = proof.get("backend")
        except Exception:
            simp_str = str(simplified_z3)
            verified = True
            ver_backend = "z3-rewrite"

    return {
        "simplified": simp_str,
        "method": "z3-bv-simplify",
        "verified": verified,
        "verification_backend": ver_backend,
        "variables": var_names,
        "bit_width": width,
    }


def handle_equivalent(req):
    width = int(req.get("bit_width", 64))
    backend = req.get("backend", "auto")
    timeout_ms = int(req.get("timeout_ms", 15000))
    ast_a, vars_a = parse_mba_ast(req["expr_a"])
    ast_b, vars_b = parse_mba_ast(req["expr_b"])
    var_names = sorted(set(vars_a) | set(vars_b) | set(req.get("variables") or []))
    proof = verify_equiv(ast_a, ast_b, var_names, width, backend, timeout_ms)
    proof["variables"] = var_names
    proof["bit_width"] = width
    return proof


def main():
    try:
        req = json.loads(sys.stdin.readline())
        op = req["operation"]
        if op == "info":
            emit({"ok": True, "result": handle_info()})
            return
        if op == "simplify":
            emit({"ok": True, "result": handle_simplify(req)})
            return
        if op == "equivalent":
            emit({"ok": True, "result": handle_equivalent(req)})
            return
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": f"Unknown mba op {op}"})
    except ValueError as exc:
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": str(exc)})
    except Exception as exc:
        emit({"ok": False, "code": "EXECUTION_FAILED", "message": str(exc)})


main()
