from fractions import Fraction
import json
import math
import sys


def emit(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def to_int(v):
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if s.startswith(("-0x", "-0X")):
        return -int(s[3:], 16)
    if s.startswith(("0x", "0X")):
        return int(s[2:], 16)
    return int(s, 10)


def handle_info():
    import flint
    import gmpy2
    import sympy

    return {
        "python": sys.executable,
        "python_flint_version": flint.__version__,
        "sympy_version": sympy.__version__,
        "gmpy2_version": gmpy2.version(),
        "rust_gf2_fast_path": True,
    }


def ext_gcd(a, b):
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def snf_with_transforms(mat_rows):
    m = len(mat_rows)
    n = len(mat_rows[0])
    A = [[int(x) for x in row] for row in mat_rows]
    U = [[1 if i == j else 0 for j in range(m)] for i in range(m)]
    V = [[1 if i == j else 0 for j in range(n)] for i in range(n)]

    def swap_rows(i, j):
        if i != j:
            A[i], A[j] = A[j], A[i]
            U[i], U[j] = U[j], U[i]

    def swap_cols(i, j):
        if i != j:
            for r in range(m):
                A[r][i], A[r][j] = A[r][j], A[r][i]
            for r in range(n):
                V[r][i], V[r][j] = V[r][j], V[r][i]

    def negate_row(i):
        A[i] = [-x for x in A[i]]
        U[i] = [-x for x in U[i]]

    def row_add(dst, src, k):
        if k == 0:
            return
        for c in range(n):
            A[dst][c] += k * A[src][c]
        for c in range(m):
            U[dst][c] += k * U[src][c]

    def col_add(dst, src, k):
        if k == 0:
            return
        for r in range(m):
            A[r][dst] += k * A[r][src]
        for r in range(n):
            V[r][dst] += k * V[r][src]

    def row_mix(i, j, p, q, r, s):
        Ai = A[i][:]
        Aj = A[j][:]
        Ui = U[i][:]
        Uj = U[j][:]
        A[i] = [p * Ai[c] + q * Aj[c] for c in range(n)]
        A[j] = [r * Ai[c] + s * Aj[c] for c in range(n)]
        U[i] = [p * Ui[c] + q * Uj[c] for c in range(m)]
        U[j] = [r * Ui[c] + s * Uj[c] for c in range(m)]

    def col_mix(i, j, p, q, r, s):
        for row in range(m):
            ai, aj = A[row][i], A[row][j]
            A[row][i] = p * ai + q * aj
            A[row][j] = r * ai + s * aj
        for row in range(n):
            vi, vj = V[row][i], V[row][j]
            V[row][i] = p * vi + q * vj
            V[row][j] = r * vi + s * vj

    limit = min(m, n)
    for k in range(limit):
        while True:
            best = None
            for r in range(k, m):
                for c in range(k, n):
                    val = abs(A[r][c])
                    if val > 0 and (best is None or val < best[0]):
                        best = (val, r, c)
            if best is None:
                return U, A, V
            _, pr, pc = best
            swap_rows(k, pr)
            swap_cols(k, pc)
            if A[k][k] < 0:
                negate_row(k)

            changed = False
            for r in range(k + 1, m):
                if A[r][k] != 0:
                    changed = True
                    if A[r][k] % A[k][k] == 0:
                        q = -(A[r][k] // A[k][k])
                        row_add(r, k, q)
                    else:
                        g, s_c, t_c = ext_gcd(A[k][k], A[r][k])
                        alpha = -(A[r][k] // g)
                        beta = A[k][k] // g
                        row_mix(k, r, s_c, t_c, alpha, beta)
                        if A[k][k] < 0:
                            negate_row(k)

            for c in range(k + 1, n):
                if A[k][c] != 0:
                    changed = True
                    if A[k][c] % A[k][k] == 0:
                        q = -(A[k][c] // A[k][k])
                        col_add(c, k, q)
                    else:
                        g, s_c, t_c = ext_gcd(A[k][k], A[k][c])
                        alpha = -(A[k][c] // g)
                        beta = A[k][k] // g
                        col_mix(k, c, s_c, t_c, alpha, beta)
                        if A[k][k] < 0:
                            negate_row(k)

            if not changed:
                bad = None
                for r in range(k + 1, m):
                    for c in range(k + 1, n):
                        if A[r][c] % A[k][k] != 0:
                            bad = (r, c)
                            break
                    if bad is not None:
                        break
                if bad is None:
                    break
                row_add(k, bad[0], 1)

    return U, A, V


def solve_linear_rationals(A, b, include_nullspace, max_basis):
    import flint

    m = len(A)
    n = len(A[0])
    aug = flint.fmpz_mat(m, n + 1, [A[r][c] for r in range(m) for c in range(n + 1) for _ in (0,)] if False else [
        (A[r][c] if c < n else b[r]) for r in range(m) for c in range(n + 1)
    ])
    rref_mat, denom, _ = aug.rref()
    denom_i = int(denom)
    rows = [[Fraction(int(rref_mat[r, c]), denom_i) for c in range(n + 1)] for r in range(m)]

    pivots = []
    for row in rows:
        p = next((c for c in range(n) if row[c] != 0), None)
        if p is None:
            if row[n] != 0:
                return {
                    "backend": "flint-fmpz-rref",
                    "modulus": "0",
                    "consistent": False,
                    "rank": len(pivots),
                    "num_vars": n,
                    "num_equations": m,
                    "nullity": n - len(pivots),
                    "solution": None,
                    "nullspace_basis": [],
                }
        else:
            pivots.append((row, p))

    sol = [Fraction(0)] * n
    pivot_cols = {p for _, p in pivots}
    for row, p in pivots:
        sol[p] = row[n] / row[p]

    nullspace = []
    if include_nullspace and max_basis > 0:
        for fc in range(n):
            if fc in pivot_cols:
                continue
            if len(nullspace) >= max_basis:
                break
            vec = [Fraction(0)] * n
            vec[fc] = Fraction(1)
            for row, p in pivots:
                if row[fc] != 0:
                    vec[p] = -row[fc] / row[p]
            nullspace.append([str(v) for v in vec])

    return {
        "backend": "flint-fmpz-rref",
        "modulus": "0",
        "consistent": True,
        "rank": len(pivots),
        "num_vars": n,
        "num_equations": m,
        "nullity": n - len(pivots),
        "solution": [str(v) for v in sol],
        "nullspace_basis": nullspace,
    }


def solve_linear_prime(A, b, p, include_nullspace, max_basis):
    import flint

    m = len(A)
    n = len(A[0])
    if p < (1 << 63):
        aug = flint.nmod_mat(
            m,
            n + 1,
            [((A[r][c] % p) if c < n else (b[r] % p)) for r in range(m) for c in range(n + 1)],
            p,
        )
        rref_mat, _ = aug.rref()
        rows = [[int(rref_mat[r, c]) for c in range(n + 1)] for r in range(m)]
        backend = "flint-nmod_mat"
    else:
        rows = [[A[r][c] % p for c in range(n)] + [b[r] % p] for r in range(m)]
        pr = 0
        for col in range(n):
            if pr >= m:
                break
            piv = next((r for r in range(pr, m) if rows[r][col] != 0), None)
            if piv is None:
                continue
            rows[pr], rows[piv] = rows[piv], rows[pr]
            inv = pow(rows[pr][col], -1, p)
            rows[pr] = [(x * inv) % p for x in rows[pr]]
            for r in range(m):
                if r != pr and rows[r][col] != 0:
                    f = rows[r][col]
                    rows[r] = [(rows[r][c] - f * rows[pr][c]) % p for c in range(n + 1)]
            pr += 1
        backend = "exact-mod-p"

    pivots = []
    for row in rows:
        pcol = next((c for c in range(n) if row[c] != 0), None)
        if pcol is None:
            if row[n] != 0:
                return {
                    "backend": backend,
                    "modulus": str(p),
                    "consistent": False,
                    "rank": len(pivots),
                    "num_vars": n,
                    "num_equations": m,
                    "nullity": n - len(pivots),
                    "solution": None,
                    "nullspace_basis": [],
                }
        else:
            pivots.append((row, pcol))

    sol = [0] * n
    pivot_cols = {pcol for _, pcol in pivots}
    for row, pcol in pivots:
        sol[pcol] = row[n] % p

    nullspace = []
    if include_nullspace and max_basis > 0:
        for fc in range(n):
            if fc in pivot_cols:
                continue
            if len(nullspace) >= max_basis:
                break
            vec = [0] * n
            vec[fc] = 1
            for row, pcol in pivots:
                if row[fc] != 0:
                    vec[pcol] = (-row[fc]) % p
            nullspace.append([str(v) for v in vec])

    return {
        "backend": backend,
        "modulus": str(p),
        "consistent": True,
        "rank": len(pivots),
        "num_vars": n,
        "num_equations": m,
        "nullity": n - len(pivots),
        "solution": [str(v) for v in sol],
        "nullspace_basis": nullspace,
    }


def solve_linear_composite(A, b, mod_val, include_nullspace, max_basis):
    m = len(A)
    n = len(A[0])
    A_mod = [[x % mod_val for x in row] for row in A]
    b_mod = [x % mod_val for x in b]
    U, S, V = snf_with_transforms(A_mod)

    rhs_t = [sum(U[r][j] * b_mod[j] for j in range(m)) % mod_val for r in range(m)]
    diag = [S[i][i] for i in range(min(m, n))]
    y = [0] * n
    for i in range(m):
        ci = rhs_t[i] % mod_val
        si = diag[i] if i < len(diag) else 0
        if si == 0:
            if ci != 0:
                return {
                    "backend": "exact-snf-mod",
                    "modulus": str(mod_val),
                    "consistent": False,
                    "num_vars": n,
                    "num_equations": m,
                    "solution": None,
                    "nullspace_basis": [],
                }
        else:
            g = math.gcd(si, mod_val)
            if ci % g != 0:
                return {
                    "backend": "exact-snf-mod",
                    "modulus": str(mod_val),
                    "consistent": False,
                    "num_vars": n,
                    "num_equations": m,
                    "solution": None,
                    "nullspace_basis": [],
                }
            red_m = mod_val // g
            if red_m > 1:
                red_s = (si // g) % red_m
                red_c = (ci // g) % red_m
                y[i] = (red_c * pow(red_s, -1, red_m)) % red_m

    sol = [sum(V[r][j] * y[j] for j in range(n)) % mod_val for r in range(n)]
    nullspace = []
    if include_nullspace and max_basis > 0:
        for i in range(n):
            if len(nullspace) >= max_basis:
                break
            si = diag[i] if i < len(diag) else 0
            if si == 0:
                gen = [V[r][i] % mod_val for r in range(n)]
                if any(gen):
                    nullspace.append([str(v) for v in gen])
            else:
                g = math.gcd(si, mod_val)
                if g > 1:
                    scale = mod_val // g
                    gen = [(V[r][i] * scale) % mod_val for r in range(n)]
                    if any(gen):
                        nullspace.append([str(v) for v in gen])

    return {
        "backend": "exact-snf-mod",
        "modulus": str(mod_val),
        "consistent": True,
        "num_vars": n,
        "num_equations": m,
        "solution": [str(v) for v in sol],
        "nullspace_basis": nullspace,
    }


def handle_solve_linear(req):
    import sympy

    A = [[to_int(x) for x in row] for row in req["matrix"]]
    b = [to_int(x) for x in req["rhs"]]
    mod_val = to_int(req["modulus"])
    inc_null = bool(req.get("include_nullspace", True))
    max_basis = int(req.get("max_basis", 32))

    if mod_val == 0:
        return solve_linear_rationals(A, b, inc_null, max_basis)
    if sympy.isprime(mod_val):
        return solve_linear_prime(A, b, mod_val, inc_null, max_basis)
    return solve_linear_composite(A, b, mod_val, inc_null, max_basis)


def mat_to_str(mat):
    return [[str(int(x)) for x in row] for row in mat.tolist()]


def babai_cvp(basis_rows, target_vec, delta, eta):
    import flint

    mat = flint.fmpz_mat(basis_rows)
    reduced = mat.lll(delta=delta, eta=eta)
    B = [[int(x) for x in row] for row in reduced.tolist()]
    B_nonzero = [row for row in B if any(row)]
    k = len(B_nonzero)
    n = len(target_vec)
    if k == 0:
        return {
            "backend": "flint-lll-babai",
            "reduced_basis": B,
            "closest_vector": ["0"] * n,
            "residual": [str(x) for x in target_vec],
            "squared_norm": str(sum(x * x for x in target_vec)),
        }

    ortho = []
    norms = []
    for i in range(k):
        bi = [Fraction(x) for x in B_nonzero[i]]
        ui = bi[:]
        for j in range(i):
            mu = sum(bi[d] * ortho[j][d] for d in range(n)) / norms[j]
            for d in range(n):
                ui[d] -= mu * ortho[j][d]
        norm_sq = sum(x * x for x in ui)
        if norm_sq == 0:
            return {
                "backend": "flint-lll-babai",
                "error": "linearly dependent lattice rows after LLL",
            }
        ortho.append(ui)
        norms.append(norm_sq)

    w = [Fraction(x) for x in target_vec]
    coeffs = [0] * k
    for i in range(k - 1, -1, -1):
        proj = sum(w[d] * ortho[i][d] for d in range(n)) / norms[i]
        c = round(proj)
        coeffs[i] = int(c)
        for d in range(n):
            w[d] -= c * B_nonzero[i][d]

    closest = [sum(coeffs[i] * B_nonzero[i][d] for i in range(k)) for d in range(n)]
    residual = [target_vec[d] - closest[d] for d in range(n)]
    return {
        "backend": "flint-lll-babai",
        "reduced_basis": [[str(x) for x in row] for row in B],
        "coefficients": [str(c) for c in coeffs],
        "closest_vector": [str(x) for x in closest],
        "residual": [str(x) for x in residual],
        "squared_norm": str(sum(r * r for r in residual)),
    }


def handle_lattice(req):
    import flint

    op = req["lattice_op"]
    basis = [[to_int(x) for x in row] for row in req["basis"]]
    delta = float(req.get("delta", 0.99))
    eta = float(req.get("eta", 0.51))
    mat = flint.fmpz_mat(basis)

    if op == "lll":
        reduced, transform = mat.lll(transform=True, delta=delta, eta=eta)
        return {
            "backend": "flint-fmpz_mat",
            "operation": "lll",
            "basis": mat_to_str(reduced),
            "transform": mat_to_str(transform),
        }
    if op == "hnf":
        hermite, transform = mat.hnf(transform=True)
        return {
            "backend": "flint-fmpz_mat",
            "operation": "hnf",
            "basis": mat_to_str(hermite),
            "transform": mat_to_str(transform),
        }
    if op == "snf":
        smith = mat.snf()
        rows = smith.tolist()
        diag = [str(int(rows[i][i])) for i in range(min(len(rows), len(rows[0])))]
        return {
            "backend": "flint-fmpz_mat",
            "operation": "snf",
            "matrix": mat_to_str(smith),
            "invariant_factors": diag,
        }
    target = [to_int(x) for x in req["target"]]
    return babai_cvp(basis, target, delta, eta)


def generalized_crt(remainders, moduli):
    x = int(remainders[0]) % int(moduli[0])
    m = int(moduli[0])
    for r_raw, m_raw in zip(remainders[1:], moduli[1:]):
        r2 = int(r_raw) % int(m_raw)
        m2 = int(m_raw)
        g, s, _ = ext_gcd(m, m2)
        if (r2 - x) % g != 0:
            return None, None
        lcm = (m // g) * m2
        step = ((r2 - x) // g) * s
        x = (x + m * step) % lcm
        m = lcm
    return x, m


def handle_number_theory(req):
    import flint
    import gmpy2
    import sympy

    op = req["nt_op"]
    if op == "factor":
        n = to_int(req["n"])
        if n == 0:
            return {"operation": "factor", "n": "0", "sign": 0, "factors": []}
        sign = -1 if n < 0 else 1
        facs = flint.fmpz(abs(n)).factor()
        return {
            "operation": "factor",
            "n": str(n),
            "sign": int(sign),
            "factors": [{"prime": str(int(p)), "exponent": int(e)} for p, e in facs],
        }
    if op == "is_prime":
        n = to_int(req["n"])
        return {
            "operation": "is_prime",
            "n": str(n),
            "is_prime": bool(sympy.isprime(n)),
            "probabilistic_gmpy2": int(gmpy2.is_prime(n)),
        }
    if op == "totient":
        n = to_int(req["n"])
        if n <= 0:
            raise ValueError("totient requires n > 0")
        if n == 1:
            phi = 1
        else:
            facs = flint.fmpz(n).factor()
            phi = 1
            for p_f, e in facs:
                p = int(p_f)
                phi *= (p - 1) * (p ** (int(e) - 1))
        return {"operation": "totient", "n": str(n), "totient": str(phi)}
    if op == "crt":
        rems = [to_int(x) for x in req["remainders"]]
        mods = [to_int(x) for x in req["moduli"]]
        x, lcm = generalized_crt(rems, mods)
        return {
            "operation": "crt",
            "consistent": x is not None,
            "solution": str(x) if x is not None else None,
            "modulus": str(lcm) if lcm is not None else None,
        }
    if op == "mod_inv":
        a = to_int(req["a"])
        m = to_int(req["modulus"])
        if m <= 1:
            raise ValueError("mod_inv requires modulus > 1")
        g = math.gcd(a, m)
        if g != 1:
            return {"operation": "mod_inv", "invertible": False, "gcd": str(g), "inverse": None}
        inv = pow(a, -1, m)
        return {"operation": "mod_inv", "invertible": True, "gcd": "1", "inverse": str(inv)}
    if op == "discrete_log":
        p = to_int(req["modulus"])
        base = to_int(req["base"])
        target = to_int(req["target"])
        order = to_int(req["order"]) if req.get("order") is not None else None
        exp = sympy.discrete_log(p, target, base, order=order)
        return {"operation": "discrete_log", "exponent": str(int(exp))}
    if op in ("mod_sqrt", "nth_root_mod"):
        a = to_int(req["a"])
        m = to_int(req["modulus"])
        k = 2 if op == "mod_sqrt" else to_int(req["k"])
        roots = sympy.nthroot_mod(a, k, m, all_roots=True) or []
        return {
            "operation": op,
            "roots": [str(int(r)) for r in roots],
        }
    raise ValueError(f"Unknown number_theory op {op}")


def eval_poly(coeffs, x, mod):
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % mod
    return acc


def deriv_poly(coeffs):
    return [i * coeffs[i] for i in range(1, len(coeffs))]


def roots_mod_prime(coeffs, p):
    import flint
    import sympy

    if p < (1 << 63):
        poly = flint.nmod_poly([c % p for c in coeffs], p)
        if poly.is_zero():
            return []
        return sorted(int(r) for r, _ in poly.roots())
    x = sympy.Symbol("x")
    expr = sum((c % p) * (x ** i) for i, c in enumerate(coeffs))
    if expr == 0:
        return []
    poly = sympy.Poly(expr, x, modulus=p)
    return sorted(int(r) % p for r in poly.ground_roots().keys())


def roots_mod_prime_power(coeffs, p, e):
    cur = roots_mod_prime(coeffs, p)
    if e == 1 or not cur:
        return cur
    dcoeffs = deriv_poly(coeffs)
    mod = p
    for _ in range(2, e + 1):
        next_mod = mod * p
        next_roots = set()
        for r in cur:
            fr = eval_poly(coeffs, r, next_mod)
            fdr = eval_poly(dcoeffs, r, p)
            if fdr != 0:
                t = (-(fr // mod) * pow(fdr, -1, p)) % p
                next_roots.add(r + t * mod)
            elif fr == 0:
                for t in range(p):
                    next_roots.add(r + t * mod)
        cur = sorted(next_roots)
        mod = next_mod
        if not cur:
            break
    return cur


def roots_mod_composite(coeffs, m):
    import flint

    facs = flint.fmpz(m).factor()
    per_prime = []
    mods = []
    for p_f, e in facs:
        p = int(p_f)
        rs = roots_mod_prime_power(coeffs, p, int(e))
        if not rs:
            return []
        per_prime.append(rs)
        mods.append(p ** int(e))

    cur_roots = per_prime[0]
    cur_mod = mods[0]
    for rs, pm in zip(per_prime[1:], mods[1:]):
        nxt = []
        for a in cur_roots:
            for b in rs:
                comb, lcm = generalized_crt([a, b], [cur_mod, pm])
                if comb is not None:
                    nxt.append(comb)
        cur_roots = sorted(set(nxt))
        cur_mod = cur_mod * pm
        if len(cur_roots) > 4096:
            cur_roots = cur_roots[:4096]
    return cur_roots


def coppersmith_small_roots(coeffs, N, bound_x, beta, m_param):
    import flint

    while len(coeffs) > 1 and coeffs[-1] % N == 0:
        coeffs.pop()
    d = len(coeffs) - 1
    if d <= 0:
        return []
    lc = coeffs[-1] % N
    if math.gcd(lc, N) != 1:
        raise ValueError("Coppersmith requires leading coefficient coprime to modulus")
    inv_lc = pow(lc, -1, N)
    monic = [(c * inv_lc) % N for c in coeffs]

    beta = 1.0 if beta is None else float(beta)
    if bound_x is None:
        exp_val = (beta * beta) / d - 1e-6
        X = max(2, int(N ** max(exp_val, 0.01)))
    else:
        X = int(bound_x)

    if m_param is not None:
        m = int(m_param)
    else:
        log_n = math.log(max(N, 2))
        log_x = math.log(max(X, 2))
        ratio = log_x / log_n if log_n > 0 else 0.0
        target_ratio = (beta * beta) / d
        if ratio > 0 and ratio < target_ratio:
            needed = math.ceil((beta * beta) / max(target_ratio - ratio, 1e-6) / d)
            m = max(5, min(int(needed), max(5, 48 // d)))
        else:
            m = max(5, math.ceil(max(beta * beta / d, 1.0 / d)) + 3)

    t = max(1, int(math.floor(d * m * ((1.0 / beta) - 1.0))))
    dim = d * m + t
    shifts = []
    for i in range(m):
        base_pow = [1]
        for _ in range(i):
            nxt = [0] * (len(base_pow) + len(monic) - 1)
            for a_i, a_v in enumerate(base_pow):
                for b_i, b_v in enumerate(monic):
                    nxt[a_i + b_i] += a_v * b_v
            base_pow = nxt
        for j in range(d):
            full = [0] * (j + len(base_pow))
            for idx, val in enumerate(base_pow):
                full[j + idx] = val * (N ** (m - i))
            shifts.append(full)

    base_m = [1]
    for _ in range(m):
        nxt = [0] * (len(base_m) + len(monic) - 1)
        for a_i, a_v in enumerate(base_m):
            for b_i, b_v in enumerate(monic):
                nxt[a_i + b_i] += a_v * b_v
        base_m = nxt
    for i in range(t):
        full = [0] * (i + len(base_m))
        for idx, val in enumerate(base_m):
            full[i + idx] = val
        shifts.append(full)

    rows = []
    for s in shifts:
        row = [0] * dim
        for idx, val in enumerate(s):
            if idx < dim:
                row[idx] = val * (X ** idx)
        rows.append(row)

    reduced = flint.fmpz_mat(rows).lll().tolist()
    roots_found = set()
    threshold = int(N ** beta)
    for row in reduced:
        int_coeffs = []
        valid = True
        for idx, val in enumerate(row):
            scale = X ** idx
            if val % scale != 0:
                valid = False
                break
            int_coeffs.append(val // scale)
        if not valid or not any(int_coeffs):
            continue
        while len(int_coeffs) > 1 and int_coeffs[-1] == 0:
            int_coeffs.pop()
        if len(int_coeffs) <= 1:
            continue
        fz_poly = flint.fmpz_poly(int_coeffs)
        for root_cand, _ in fz_poly.roots():
            r = int(root_cand)
            if abs(r) <= X:
                val_mod = eval_poly(monic, r, N)
                if val_mod == 0 or math.gcd(val_mod, N) >= threshold:
                    roots_found.add(r)
    return sorted(roots_found)


def handle_poly(req):
    import flint
    import sympy

    op = req["poly_op"]
    coeffs = [to_int(x) for x in req["coeffs"]]
    m = to_int(req["modulus"])

    if op == "roots_mod":
        roots = roots_mod_composite(coeffs, m)
        return {
            "operation": "roots_mod",
            "modulus": str(m),
            "roots": [str(r) for r in roots],
        }
    if op == "factor_mod":
        if not sympy.isprime(m):
            raise ValueError("factor_mod requires prime modulus")
        if m < (1 << 63):
            poly = flint.nmod_poly([c % m for c in coeffs], m)
            lead, facs = poly.factor()
            return {
                "operation": "factor_mod",
                "leading_coeff": str(int(lead)),
                "factors": [
                    {"coeffs": [str(int(c)) for c in f.coeffs()], "multiplicity": int(mult)}
                    for f, mult in facs
                ],
            }
        x = sympy.Symbol("x")
        expr = sum((c % m) * (x ** i) for i, c in enumerate(coeffs))
        lead, facs = sympy.factor_list(expr, x, modulus=m)
        return {
            "operation": "factor_mod",
            "leading_coeff": str(int(lead)),
            "factors": [
                {
                    "coeffs": [str(int(c) % m) for c in reversed(sympy.Poly(f, x, modulus=m).all_coeffs())],
                    "multiplicity": int(mult),
                }
                for f, mult in facs
            ],
        }
    if op == "gcd_mod":
        if not sympy.isprime(m):
            raise ValueError("gcd_mod requires prime modulus")
        coeffs_b = [to_int(x) for x in req["coeffs_b"]]
        if m < (1 << 63):
            pa = flint.nmod_poly([c % m for c in coeffs], m)
            pb = flint.nmod_poly([c % m for c in coeffs_b], m)
            g = pa.gcd(pb)
            return {"operation": "gcd_mod", "coeffs": [str(int(c)) for c in g.coeffs()]}
        x = sympy.Symbol("x")
        pa = sympy.Poly(sum((c % m) * (x ** i) for i, c in enumerate(coeffs)), x, modulus=m)
        pb = sympy.Poly(sum((c % m) * (x ** i) for i, c in enumerate(coeffs_b)), x, modulus=m)
        g = sympy.gcd(pa, pb)
        return {
            "operation": "gcd_mod",
            "coeffs": [str(int(c) % m) for c in reversed(g.all_coeffs())],
        }
    if op == "coppersmith_small_roots":
        bound_x = to_int(req["bound_x"]) if req.get("bound_x") is not None else None
        roots = coppersmith_small_roots(coeffs, m, bound_x, req.get("beta"), req.get("m"))
        return {
            "operation": "coppersmith_small_roots",
            "modulus": str(m),
            "roots": [str(r) for r in roots],
        }
    raise ValueError(f"Unknown poly op {op}")


def recover_lcg(outputs, mod_opt, mul_opt, inc_opt, predict_count):
    import flint

    outs = [to_int(x) for x in outputs]
    m = to_int(mod_opt) if mod_opt is not None else None
    a = to_int(mul_opt) if mul_opt is not None else None
    c = to_int(inc_opt) if inc_opt is not None else None

    def solve_for_m(m_cand):
        if m_cand <= 1:
            return None
        if a is not None and c is not None:
            ok = all(((a * outs[i] + c) % m_cand) == (outs[i + 1] % m_cand) for i in range(len(outs) - 1))
            return (m_cand, a, c) if ok else None
        if a is not None:
            c_calc = (outs[1] - a * outs[0]) % m_cand
            ok = all(((a * outs[i] + c_calc) % m_cand) == (outs[i + 1] % m_cand) for i in range(len(outs) - 1))
            return (m_cand, a, c_calc) if ok else None
        if len(outs) < 3:
            return None
        for i in range(len(outs) - 2):
            d1 = (outs[i + 1] - outs[i]) % m_cand
            d2 = (outs[i + 2] - outs[i + 1]) % m_cand
            gg = math.gcd(d1, m_cand)
            if gg == 1:
                a_calc = (d2 * pow(d1, -1, m_cand)) % m_cand
                c_calc = (outs[1] - a_calc * outs[0]) % m_cand
                if all(((a_calc * outs[k] + c_calc) % m_cand) == (outs[k + 1] % m_cand) for k in range(len(outs) - 1)):
                    return (m_cand, a_calc, c_calc)
            elif gg <= 4096 and d2 % gg == 0:
                red_m = m_cand // gg
                a_base = ((d2 // gg) * pow(d1 // gg, -1, red_m)) % red_m if red_m > 1 else 0
                for step in range(gg):
                    a_calc = a_base + step * red_m
                    c_calc = (outs[1] - a_calc * outs[0]) % m_cand
                    if all(((a_calc * outs[k] + c_calc) % m_cand) == (outs[k + 1] % m_cand) for k in range(len(outs) - 1)):
                        return (m_cand, a_calc, c_calc)
        return None

    if m is None:
        if len(outs) < 5:
            raise ValueError("Recovering unknown LCG modulus requires at least 5 consecutive outputs")
        diffs = [outs[i + 1] - outs[i] for i in range(len(outs) - 1)]
        zeroes = [
            diffs[i + 1] * diffs[j] - diffs[j + 1] * diffs[i]
            for i in range(len(diffs) - 1)
            for j in range(i + 1, len(diffs) - 1)
        ]
        g = 0
        for z in zeroes:
            g = math.gcd(g, abs(z))
        max_out = max(outs)
        if g <= max_out or g <= 1:
            raise ValueError("Failed to recover consistent LCG modulus from supplied outputs")

        recovered = solve_for_m(g)
        if recovered is None:
            d_gcds = sorted({math.gcd((outs[i + 1] - outs[i]) % g, g) for i in range(len(outs) - 2)})
            candidates = []
            for gg in d_gcds:
                if gg > 1:
                    candidates.append(g // gg)
                    for pf, _ in flint.fmpz(gg).factor():
                        p = int(pf)
                        if (g // p) > max_out:
                            candidates.append(g // p)
            for m_cand in sorted(set(candidates), reverse=True):
                if m_cand > max_out:
                    recovered = solve_for_m(m_cand)
                    if recovered is not None:
                        break
        if recovered is None:
            raise ValueError("Could not recover consistent LCG parameters modulo candidate modulus")
        m, a, c = recovered
    else:
        if a is None:
            recovered = solve_for_m(m)
            if recovered is None:
                raise ValueError("Could not invert consecutive state difference modulo m to recover multiplier")
            _, a, c = recovered
        elif c is None:
            if len(outs) < 2:
                raise ValueError("Recovering LCG increment requires at least 2 outputs")
            c = (outs[1] - a * outs[0]) % m

    verified = all(((a * outs[i] + c) % m) == (outs[i + 1] % m) for i in range(len(outs) - 1))
    cur = outs[-1] % m
    preds = []
    for _ in range(predict_count):
        cur = (a * cur + c) % m
        preds.append(str(cur))

    return {
        "backend": "python-lcg",
        "kind": "lcg",
        "modulus": str(m),
        "multiplier": str(a),
        "increment": str(c),
        "verified": verified,
        "predictions": preds,
    }


def untemper_mt19937(y):
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    tmp = y
    for _ in range(4):
        tmp = y ^ ((tmp << 7) & 0x9D2C5680)
    y = tmp
    y ^= y >> 11
    y ^= y >> 22
    return y & 0xFFFFFFFF


def temper_mt19937(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y & 0xFFFFFFFF


def recover_mt19937(outputs, predict_count):
    outs = [to_int(x) & 0xFFFFFFFF for x in outputs]
    if len(outs) < 624:
        raise ValueError(f"mt19937 requires at least 624 consecutive 32-bit outputs (got {len(outs)})")
    state = [untemper_mt19937(v) for v in outs[:624]]

    def step_twist(mt):
        for i in range(624):
            y = (mt[i] & 0x80000000) + (mt[(i + 1) % 624] & 0x7FFFFFFF)
            nxt = mt[(i + 397) % 624] ^ (y >> 1)
            if y & 1:
                nxt ^= 0x9908B0DF
            mt[i] = nxt & 0xFFFFFFFF

    idx = 624
    verified = True
    for expected in outs[624:]:
        if idx >= 624:
            step_twist(state)
            idx = 0
        if temper_mt19937(state[idx]) != expected:
            verified = False
            break
        idx += 1

    preds = []
    for _ in range(predict_count):
        if idx >= 624:
            step_twist(state)
            idx = 0
        preds.append(str(temper_mt19937(state[idx])))
        idx += 1

    return {
        "backend": "python-mt19937",
        "kind": "mt19937",
        "verified_tail": verified,
        "predictions": preds,
    }


def xorshift32_step(x):
    x &= 0xFFFFFFFF
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF


def xorshift64_step(x):
    x &= 0xFFFFFFFFFFFFFFFF
    x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 7
    x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
    return x & 0xFFFFFFFFFFFFFFFF


def recover_xorshift(kind, outputs, predict_count):
    outs = [to_int(x) for x in outputs]
    step_fn = xorshift32_step if kind == "xorshift32" else xorshift64_step
    mask = 0xFFFFFFFF if kind == "xorshift32" else 0xFFFFFFFFFFFFFFFF
    cur = outs[0] & mask
    verified = all((step_fn(outs[i] & mask) == (outs[i + 1] & mask)) for i in range(len(outs) - 1))
    cur = outs[-1] & mask
    preds = []
    for _ in range(predict_count):
        cur = step_fn(cur)
        preds.append(str(cur))
    return {
        "backend": f"python-{kind}",
        "kind": kind,
        "verified": verified,
        "predictions": preds,
    }


def handle_prng(req):
    kind = req["kind"]
    predict_count = int(req.get("predict_count", 5))
    if kind == "lcg":
        return recover_lcg(
            req["outputs"],
            req.get("modulus"),
            req.get("multiplier"),
            req.get("increment"),
            predict_count,
        )
    if kind == "mt19937":
        return recover_mt19937(req["outputs"], predict_count)
    if kind in ("xorshift32", "xorshift64"):
        return recover_xorshift(kind, req["outputs"], predict_count)
    raise ValueError(f"Unknown prng kind {kind}")


def main():
    try:
        req = json.loads(sys.stdin.readline())
        op = req["operation"]
        if op == "info":
            emit({"ok": True, "result": handle_info()})
            return
        if op == "solve_linear":
            emit({"ok": True, "result": handle_solve_linear(req)})
            return
        if op == "lattice":
            emit({"ok": True, "result": handle_lattice(req)})
            return
        if op == "number_theory":
            emit({"ok": True, "result": handle_number_theory(req)})
            return
        if op == "poly":
            emit({"ok": True, "result": handle_poly(req)})
            return
        if op == "prng":
            emit({"ok": True, "result": handle_prng(req)})
            return
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": f"Unknown algebra op {op}"})
    except ValueError as exc:
        emit({"ok": False, "code": "INVALID_PARAMETER", "message": str(exc)})
    except Exception as exc:
        emit({"ok": False, "code": "EXECUTION_FAILED", "message": str(exc)})


main()
