use common::{DebugError, Result};
use nativeaot::catalogue::NativeAotApplyToIdaArgs;
use nativeaot::NativeAotManager;
use serde_json::{json, Value};
use static_backends::StaticManager;

const MAX_IDA_TYPES: usize = 500;
const MAX_IDA_METHODS: usize = 2_000;
const MAX_IDA_STRINGS: usize = 2_000;
const MAX_RECORDED_ERRORS: usize = 50;

fn parse_u64_addr(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let raw = val.as_str()?.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

fn py_escape(raw: &str) -> String {
    serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub async fn apply_to_ida(
    nativeaot_manager: &NativeAotManager,
    static_manager: &StaticManager,
    arguments: Value,
) -> Result<Value> {
    let args: NativeAotApplyToIdaArgs = serde_json::from_value(arguments)?;
    let mode = args.mode.trim().to_ascii_lowercase();
    if mode != "typed" && mode != "batch_python" {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Unsupported apply_to_ida mode '{}'; expected 'typed' or 'batch_python'",
                args.mode
            ),
        });
    }
    let max_types = args.max_types.clamp(1, MAX_IDA_TYPES);
    let max_methods = args.max_methods.clamp(1, MAX_IDA_METHODS);
    let max_strings = args.max_strings.clamp(1, MAX_IDA_STRINGS);
    let session = nativeaot_manager.get_session(&args.session_id)?;
    let ida_sid = args.ida_session_id.trim();
    if ida_sid.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "ida_session_id must be non-empty".to_string(),
        });
    }

    let ida_info = static_manager
        .call("ida", "database_info", Some(ida_sid), json!({}))
        .await?;
    let ida_sha = ida_info
        .get("input_sha256")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"))
        .map(|s| s.to_ascii_lowercase());

    let identity_status = match ida_sha {
        Some(ref got) => {
            let expected = session.binary.sha256.to_ascii_lowercase();
            if got != &expected {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "Refusing apply_to_ida: IDA database input_sha256 ({got}) does not match NativeAOT binary sha256 ({expected})"
                    ),
                });
            }
            "verified_sha256"
        }
        None => {
            if !args.allow_unverified {
                return Err(DebugError::InvalidParameter {
                    message: "IDA database_info did not report input_sha256; pass allow_unverified=true to override".to_string(),
                });
            }
            "unverified_override"
        }
    };

    let ida_image_base = ida_info
        .get("image_base")
        .and_then(parse_u64_addr)
        .unwrap_or(session.binary.image_base);

    let (types, methods, strings, cells, hydrated_chunk) = session.collect_ida_scope(
        args.type_query.as_deref(),
        args.method_query.as_deref(),
        args.apply_hydrated_bytes,
        max_types,
        max_methods,
        max_strings,
    );

    if mode == "batch_python" {
        let mut py = String::from(
            "import idc, ida_bytes\nstats = {'hydrated_bytes': 0, 'types_declared': 0, 'methods_renamed': 0, 'signatures_applied': 0, 'strings_labeled': 0, 'cells_labeled': 0, 'comments_set': 0}\n",
        );
        if let Some(ref chunk) = hydrated_chunk {
            let ea = ida_image_base.wrapping_add(chunk.rva);
            let mut off = 0usize;
            while off < chunk.bytes.len() {
                let end = (off + 4096).min(chunk.bytes.len());
                let part = &chunk.bytes[off..end];
                py.push_str(&format!(
                    "ida_bytes.put_bytes(0x{:x}, bytes.fromhex('{}'))\n",
                    ea.wrapping_add(off as u64),
                    hex_encode(part)
                ));
                off = end;
            }
            py.push_str(&format!(
                "stats['hydrated_bytes'] = {}\n",
                chunk.bytes.len()
            ));
        }
        if args.apply_types {
            for t in &types {
                py.push_str(&format!(
                    "if idc.parse_decls({}, 0) == 0:\n    stats['types_declared'] += 1\n",
                    py_escape(&t.c_decl)
                ));
            }
        }
        if args.apply_names || args.apply_signatures || args.apply_comments {
            for m in &methods {
                let ea = ida_image_base.wrapping_add(m.rva);
                if args.apply_names {
                    py.push_str(&format!(
                        "if idc.set_name(0x{ea:x}, {}, idc.SN_NOWARN):\n    stats['methods_renamed'] += 1\n",
                        py_escape(&m.c_name)
                    ));
                }
                if args.apply_signatures {
                    py.push_str(&format!(
                        "if idc.SetType(0x{ea:x}, {}):\n    stats['signatures_applied'] += 1\n",
                        py_escape(&m.prototype)
                    ));
                }
                if args.apply_comments {
                    py.push_str(&format!(
                        "if idc.set_func_cmt(0x{ea:x}, {}, 0):\n    stats['comments_set'] += 1\n",
                        py_escape(&m.comment)
                    ));
                }
            }
        }
        if args.apply_strings {
            for s in &strings {
                let ea = ida_image_base.wrapping_add(s.rva);
                py.push_str(&format!(
                    "if idc.set_name(0x{ea:x}, {}, idc.SN_NOWARN):\n    stats['strings_labeled'] += 1\n",
                    py_escape(&s.c_name)
                ));
                if args.apply_comments {
                    py.push_str(&format!(
                        "idc.set_cmt(0x{ea:x}, {}, 0)\n",
                        py_escape(&s.value)
                    ));
                }
            }
        }
        if args.apply_dispatch_cells {
            for c in &cells {
                let ea = ida_image_base.wrapping_add(c.rva);
                py.push_str(&format!(
                    "if idc.set_name(0x{ea:x}, {}, idc.SN_NOWARN):\n    stats['cells_labeled'] += 1\n",
                    py_escape(&c.c_name)
                ));
                if args.apply_comments {
                    py.push_str(&format!(
                        "idc.set_cmt(0x{ea:x}, {}, 0)\n",
                        py_escape(&c.comment)
                    ));
                }
            }
        }
        py.push_str("result = stats\n");
        let exec_res = static_manager
            .call(
                "ida",
                "execute_python",
                Some(ida_sid),
                json!({ "code": py, "timeout_ms": 60_000 }),
            )
            .await?;
        return Ok(json!({
            "mode": "batch_python",
            "identity_status": identity_status,
            "ida_image_base": format!("0x{ida_image_base:x}"),
            "types_selected": types.len(),
            "methods_selected": methods.len(),
            "strings_selected": strings.len(),
            "cells_selected": cells.len(),
            "hydrated_bytes_selected": hydrated_chunk.as_ref().map_or(0, |c| c.bytes.len()),
            "execute_python_result": exec_res,
        }));
    }

    let mut types_declared = 0usize;
    let mut methods_renamed = 0usize;
    let mut signatures_applied = 0usize;
    let mut strings_labeled = 0usize;
    let mut cells_labeled = 0usize;
    let mut comments_set = 0usize;
    let mut errors = Vec::new();
    let mut push_err = |item: String, err: DebugError| {
        if errors.len() < MAX_RECORDED_ERRORS {
            errors.push(json!({ "item": item, "error": err.to_string() }));
        }
    };

    if args.apply_types {
        for t in &types {
            match static_manager
                .call(
                    "ida",
                    "declare_type",
                    Some(ida_sid),
                    json!({ "decl": t.c_decl, "replace": args.replace_types }),
                )
                .await
            {
                Ok(_) => types_declared += 1,
                Err(e) => push_err(format!("type:{}", t.name), e),
            }
        }
    }

    for m in &methods {
        let ea = ida_image_base.wrapping_add(m.rva);
        let addr_str = format!("0x{ea:x}");
        if args.apply_names {
            match static_manager
                .call(
                    "ida",
                    "rename",
                    Some(ida_sid),
                    json!({ "address": addr_str, "new_name": m.c_name }),
                )
                .await
            {
                Ok(_) => methods_renamed += 1,
                Err(e) => push_err(format!("rename:{addr_str}"), e),
            }
        }
        if args.apply_signatures {
            match static_manager
                .call(
                    "ida",
                    "set_type",
                    Some(ida_sid),
                    json!({ "address": addr_str, "decl": m.prototype }),
                )
                .await
            {
                Ok(_) => signatures_applied += 1,
                Err(e) => push_err(format!("set_type:{addr_str}"), e),
            }
        }
        if args.apply_comments {
            match static_manager
                .call(
                    "ida",
                    "set_comment",
                    Some(ida_sid),
                    json!({
                        "address": addr_str,
                        "comment": m.comment,
                        "repeatable": false,
                        "function_comment": true,
                    }),
                )
                .await
            {
                Ok(_) => comments_set += 1,
                Err(e) => push_err(format!("set_comment:{addr_str}"), e),
            }
        }
    }

    if args.apply_strings {
        for s in &strings {
            let ea = ida_image_base.wrapping_add(s.rva);
            let addr_str = format!("0x{ea:x}");
            match static_manager
                .call(
                    "ida",
                    "rename",
                    Some(ida_sid),
                    json!({ "address": addr_str, "new_name": s.c_name }),
                )
                .await
            {
                Ok(_) => strings_labeled += 1,
                Err(e) => push_err(format!("string:{addr_str}"), e),
            }
            if args.apply_comments {
                let _ = static_manager
                    .call(
                        "ida",
                        "set_comment",
                        Some(ida_sid),
                        json!({
                            "address": addr_str,
                            "comment": s.value,
                            "repeatable": false,
                            "function_comment": false,
                        }),
                    )
                    .await;
            }
        }
    }

    if args.apply_dispatch_cells {
        for c in &cells {
            let ea = ida_image_base.wrapping_add(c.rva);
            let addr_str = format!("0x{ea:x}");
            match static_manager
                .call(
                    "ida",
                    "rename",
                    Some(ida_sid),
                    json!({ "address": addr_str, "new_name": c.c_name }),
                )
                .await
            {
                Ok(_) => cells_labeled += 1,
                Err(e) => push_err(format!("cell:{addr_str}"), e),
            }
            if args.apply_comments {
                let _ = static_manager
                    .call(
                        "ida",
                        "set_comment",
                        Some(ida_sid),
                        json!({
                            "address": addr_str,
                            "comment": c.comment,
                            "repeatable": false,
                            "function_comment": false,
                        }),
                    )
                    .await;
            }
        }
    }

    Ok(json!({
        "mode": "typed",
        "identity_status": identity_status,
        "ida_image_base": format!("0x{ida_image_base:x}"),
        "types_selected": types.len(),
        "methods_selected": methods.len(),
        "strings_selected": strings.len(),
        "cells_selected": cells.len(),
        "hydrated_bytes_note": args.apply_hydrated_bytes.then_some("use mode=batch_python to write hydrated bytes"),
        "types_declared": types_declared,
        "methods_renamed": methods_renamed,
        "signatures_applied": signatures_applied,
        "strings_labeled": strings_labeled,
        "cells_labeled": cells_labeled,
        "comments_set": comments_set,
        "error_count": errors.len(),
        "errors": errors,
    }))
}
