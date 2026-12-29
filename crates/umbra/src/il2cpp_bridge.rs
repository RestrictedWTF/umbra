use common::{DebugError, Result};
use serde_json::{json, Value};
use static_backends::StaticManager;
use unity::catalogue::Il2CppApplyToIdaArgs;
use unity::il2cpp_engine::ExportScope;
use unity::Il2CppManager;

const MAX_IDA_TYPES: usize = 500;
const MAX_IDA_METHODS: usize = 2_000;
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

pub async fn apply_to_ida(
    il2cpp_manager: &Il2CppManager,
    static_manager: &StaticManager,
    arguments: Value,
) -> Result<Value> {
    let args: Il2CppApplyToIdaArgs = serde_json::from_value(arguments)?;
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
    let session = il2cpp_manager.get_session(&args.session_id)?;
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
                        "Refusing apply_to_ida: IDA database input_sha256 ({got}) does not match IL2CPP binary sha256 ({expected})"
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

    let (types, methods) = session.collect_scope(ExportScope {
        assembly: args.assembly.as_deref(),
        namespace: args.namespace.as_deref(),
        types: args.types.as_deref(),
        method_query: args.method_query.as_deref(),
        method_indices: args.method_indices.as_deref(),
        max_types,
        max_methods,
    });

    if mode == "batch_python" {
        let mut py = String::from("import idc\nstats = {'types_declared': 0, 'methods_renamed': 0, 'signatures_applied': 0, 'comments_set': 0}\n");
        if args.apply_types {
            for t in &types {
                py.push_str(&format!(
                    "if idc.parse_decls({}, 0) == 0:\n    stats['types_declared'] += 1\n",
                    py_escape(&t.c_struct)
                ));
            }
        }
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
                    py_escape(&m.c_signature)
                ));
            }
            if args.apply_comments {
                py.push_str(&format!(
                    "if idc.set_func_cmt(0x{ea:x}, {}, 0):\n    stats['comments_set'] += 1\n",
                    py_escape(&m.comment)
                ));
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
            "execute_python_result": exec_res,
        }));
    }

    let mut types_declared = 0usize;
    let mut methods_renamed = 0usize;
    let mut signatures_applied = 0usize;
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
                    json!({ "decl": t.c_struct, "replace": args.replace_types }),
                )
                .await
            {
                Ok(_) => types_declared += 1,
                Err(e) => push_err(format!("type:{}", t.full_name), e),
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
                    json!({ "address": addr_str, "decl": m.c_signature }),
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

    Ok(json!({
        "mode": "typed",
        "identity_status": identity_status,
        "ida_image_base": format!("0x{ida_image_base:x}"),
        "types_selected": types.len(),
        "methods_selected": methods.len(),
        "types_declared": types_declared,
        "methods_renamed": methods_renamed,
        "signatures_applied": signatures_applied,
        "comments_set": comments_set,
        "error_count": errors.len(),
        "errors": errors,
    }))
}
