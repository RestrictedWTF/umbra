import json
import os
import sqlite3
import sys


def respond_ok(result):
    sys.stdout.write(json.dumps({"ok": True, "result": result}) + "\n")
    sys.stdout.flush()


def respond_err(code, message):
    sys.stdout.write(json.dumps({"ok": False, "code": code, "message": str(message)}) + "\n")
    sys.stdout.flush()


def table_cols(con, name):
    return {row[1] for row in con.execute(f"PRAGMA table_info({name})").fetchall()}


def hex_addr(val):
    if val is None:
        return None
    iv = int(val)
    if iv < 0:
        iv &= (1 << 64) - 1
    return hex(iv)


def handle_inspect(req):
    db_path = req["bindiff_path"]
    min_sim = req.get("min_similarity")
    max_sim = req.get("max_similarity")
    only_changed = bool(req.get("only_changed", False))
    name_filter = (req.get("name_filter") or "").strip().lower()
    include_unmatched = bool(req.get("include_unmatched", True))
    offset = int(req["offset"])
    limit = int(req["limit"])

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        meta = {}
        if table_cols(con, "metadata"):
            row = con.execute("SELECT * FROM metadata LIMIT 1").fetchone()
            if row is not None:
                meta = {k: row[k] for k in row.keys()}

        files = []
        if table_cols(con, "file"):
            for r in con.execute("SELECT * FROM file ORDER BY id ASC").fetchall():
                files.append({k: r[k] for k in r.keys()})

        alg_names = {}
        if table_cols(con, "functionalalgorithm"):
            for r in con.execute("SELECT id, name FROM functionalalgorithm").fetchall():
                alg_names[int(r["id"])] = r["name"]

        f_cols = table_cols(con, "function")
        rows = con.execute("SELECT * FROM function ORDER BY similarity ASC, id ASC").fetchall()
        matched = []
        unmatched_count = 0
        identical_count = 0
        changed_count = 0

        for r in rows:
            a1 = r["address1"]
            a2 = r["address2"]
            sim = float(r["similarity"]) if r["similarity"] is not None else 0.0
            conf = float(r["confidence"]) if r["confidence"] is not None else 0.0
            n1 = r["name1"] if "name1" in f_cols and r["name1"] else (hex_addr(a1) or "")
            n2 = r["name2"] if "name2" in f_cols and r["name2"] else (hex_addr(a2) or "")
            is_unmatched = (a1 is None or a2 is None or int(a1) == 0 or int(a2) == 0)
            if is_unmatched:
                unmatched_count += 1
                if not include_unmatched:
                    continue
            elif sim >= 0.999999:
                identical_count += 1
                if only_changed:
                    continue
            else:
                changed_count += 1

            if min_sim is not None and sim < float(min_sim):
                continue
            if max_sim is not None and sim > float(max_sim):
                continue
            if name_filter and name_filter not in n1.lower() and name_filter not in n2.lower():
                continue

            alg_id = int(r["algorithm"]) if "algorithm" in f_cols and r["algorithm"] is not None else 0
            matched.append({
                "id": int(r["id"]),
                "address1": hex_addr(a1),
                "name1": n1,
                "address2": hex_addr(a2),
                "name2": n2,
                "similarity": round(sim, 6),
                "confidence": round(conf, 6),
                "algorithm_id": alg_id,
                "algorithm": alg_names.get(alg_id, str(alg_id)),
                "basicblocks": int(r["basicblocks"]) if "basicblocks" in f_cols and r["basicblocks"] is not None else None,
                "edges": int(r["edges"]) if "edges" in f_cols and r["edges"] is not None else None,
                "instructions": int(r["instructions"]) if "instructions" in f_cols and r["instructions"] is not None else None,
            })

        page = matched[offset:offset + limit]
        respond_ok({
            "bindiff_path": os.path.abspath(db_path),
            "version": meta.get("version"),
            "similarity": meta.get("similarity"),
            "confidence": meta.get("confidence"),
            "files": files,
            "total_rows": len(rows),
            "identical_functions": identical_count,
            "changed_functions": changed_count,
            "unmatched_functions": unmatched_count,
            "filtered_total": len(matched),
            "functions": page,
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(matched),
            "next_offset": offset + limit if offset + limit < len(matched) else None,
        })
    finally:
        con.close()


def handle_function_diff(req):
    db_path = req["bindiff_path"]
    p1 = req.get("primary_address")
    p2 = req.get("secondary_address")
    max_blocks = int(req["max_blocks"])

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        conds = []
        params = []
        if p1 is not None:
            conds.append("address1 = ?")
            params.append(int(p1))
        if p2 is not None:
            conds.append("address2 = ?")
            params.append(int(p2))
        where = " AND ".join(conds)
        fn_row = con.execute(f"SELECT * FROM function WHERE {where} LIMIT 1", params).fetchone()
        if fn_row is None:
            raise LookupError("requested function pair not found in BinDiff database")

        fn_id = int(fn_row["id"])
        bb_rows = con.execute(
            "SELECT * FROM basicblock WHERE functionid = ? ORDER BY address1 ASC LIMIT ?",
            (fn_id, max_blocks),
        ).fetchall()
        has_ins = bool(table_cols(con, "instruction"))
        blocks = []
        for bb in bb_rows:
            bb_id = int(bb["id"])
            ins_pairs = []
            if has_ins:
                for ir in con.execute(
                    "SELECT address1, address2 FROM instruction WHERE basicblockid = ? ORDER BY address1 ASC LIMIT 200",
                    (bb_id,),
                ).fetchall():
                    ins_pairs.append({
                        "address1": hex_addr(ir["address1"]),
                        "address2": hex_addr(ir["address2"]),
                    })
            blocks.append({
                "id": bb_id,
                "address1": hex_addr(bb["address1"]),
                "address2": hex_addr(bb["address2"]),
                "algorithm": int(bb["algorithm"]) if bb["algorithm"] is not None else None,
                "instructions_paired": len(ins_pairs),
                "instructions": ins_pairs,
            })

        respond_ok({
            "bindiff_path": os.path.abspath(db_path),
            "function_id": fn_id,
            "address1": hex_addr(fn_row["address1"]),
            "name1": fn_row["name1"],
            "address2": hex_addr(fn_row["address2"]),
            "name2": fn_row["name2"],
            "similarity": fn_row["similarity"],
            "confidence": fn_row["confidence"],
            "basic_blocks": blocks,
            "total_basic_blocks": len(blocks),
        })
    finally:
        con.close()


def main():
    raw = sys.stdin.readline()
    if not raw:
        respond_err("BACKEND_ERROR", "empty request")
        return
    try:
        req = json.loads(raw)
        op = req.get("op")
        if op == "inspect":
            handle_inspect(req)
        elif op == "function_diff":
            handle_function_diff(req)
        else:
            respond_err("INVALID_ARGUMENT", f"unknown bindiff operation '{op}'")
    except (ValueError, LookupError) as exc:
        respond_err("INVALID_ARGUMENT", str(exc))
    except Exception as exc:
        respond_err("BACKEND_ERROR", f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
