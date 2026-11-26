use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

struct CuratedEntry {
    symbol: &'static str,
    module: &'static str,
    signature: &'static str,
    summary: &'static str,
    example: &'static str,
    keywords: &'static str,
}

const CURATED: &[CuratedEntry] = &[
    CuratedEntry {
        symbol: "ida_hexrays.decompile",
        module: "ida_hexrays",
        signature: "decompile(ea: int, hf: hexrays_failure_t | None = None, flags: int = 0) -> cfuncptr_t",
        summary: "Decompile the function containing ea using Hex-Rays and return pseudocode.",
        example: "cfunc = ida_hexrays.decompile(ea); print(str(cfunc))",
        keywords: "decompile pseudocode hexrays cfunc",
    },
    CuratedEntry {
        symbol: "ida_domain.Database.open",
        module: "ida_domain",
        signature: "Database.open(path: str | Path, args: list[str] | None = None) -> Database",
        summary: "Open a database through Hex-Rays ida-domain high-level Python SDK when installed.",
        example: "db.functions.get_all()",
        keywords: "ida_domain open database functions strings xrefs",
    },
    CuratedEntry {
        symbol: "idautils.Strings",
        module: "idautils",
        signature: "Strings(default_setup: bool = False) -> iterable[StringItem]",
        summary: "Enumerate recognized strings (.ea, .length, .strtype, str(s)) across the IDB.",
        example: "[(hex(s.ea), str(s)) for s in idautils.Strings() if 'license' in str(s).lower()]",
        keywords: "strings list find search strlist",
    },
    CuratedEntry {
        symbol: "idautils.XrefsTo",
        module: "idautils",
        signature: "XrefsTo(ea: int, flags: int = 0) -> iterable[xrefblk_t]",
        summary: "Iterate incoming code and data cross-references targeting ea.",
        example: "[(hex(x.frm), x.type, x.iscode) for x in idautils.XrefsTo(ea)]",
        keywords: "xref xrefs_to incoming reference callers",
    },
    CuratedEntry {
        symbol: "idautils.XrefsFrom",
        module: "idautils",
        signature: "XrefsFrom(ea: int, flags: int = 0) -> iterable[xrefblk_t]",
        summary: "Iterate outgoing code and data cross-references leaving ea.",
        example: "[(hex(x.to), x.type, x.iscode) for x in idautils.XrefsFrom(ea)]",
        keywords: "xref xrefs_from outgoing reference callees",
    },
    CuratedEntry {
        symbol: "ida_funcs.get_func",
        module: "ida_funcs",
        signature: "get_func(ea: int) -> func_t | None",
        summary: "Resolve the function object containing ea (start_ea, end_ea) or None.",
        example: "f = ida_funcs.get_func(ea); (hex(f.start_ea), ida_funcs.get_func_name(f.start_ea)) if f else None",
        keywords: "function_at containing function address",
    },
    CuratedEntry {
        symbol: "idautils.Functions",
        module: "idautils",
        signature: "Functions(start: int | None = None, end: int | None = None) -> iterable[int]",
        summary: "Iterate function start addresses inside an optional address range.",
        example: "[(hex(ea), ida_funcs.get_func_name(ea)) for ea in idautils.Functions()]",
        keywords: "functions list enumerate",
    },
    CuratedEntry {
        symbol: "ida_name.set_name",
        module: "ida_name",
        signature: "set_name(ea: int, name: str, flags: int = SN_CHECK) -> bool",
        summary: "Rename a function or global label at ea.",
        example: "ida_name.set_name(ea, 'parse_packet', ida_name.SN_CHECK)",
        keywords: "rename symbol function global label name",
    },
    CuratedEntry {
        symbol: "ida_bytes.set_cmt",
        module: "ida_bytes",
        signature: "set_cmt(ea: int, comm: str, rptble: bool) -> bool",
        summary: "Set or clear a regular or repeatable comment at address ea.",
        example: "ida_bytes.set_cmt(ea, 'checks license header', False)",
        keywords: "comment set_cmt annotate",
    },
    CuratedEntry {
        symbol: "ida_funcs.set_func_cmt",
        module: "ida_funcs",
        signature: "set_func_cmt(pfn: func_t, cmt: str, repeatable: bool) -> bool",
        summary: "Set or clear a function-level header comment.",
        example: "ida_funcs.set_func_cmt(ida_funcs.get_func(ea), 'parses config', False)",
        keywords: "function comment set_func_cmt annotate",
    },
    CuratedEntry {
        symbol: "ida_bytes.get_bytes",
        module: "ida_bytes",
        signature: "get_bytes(ea: int, size: int, gmb_flags: int = 0) -> bytes | None",
        summary: "Read raw bytes from the database at ea.",
        example: "ida_bytes.get_bytes(ea, 32).hex()",
        keywords: "bytes memory read get_bytes",
    },
    CuratedEntry {
        symbol: "ida_bytes.find_bytes",
        module: "ida_bytes",
        signature: "find_bytes(bs: bytes, range_start: int, range_size: int = 0, mask: bytes | None = None, flags: int = BIN_SEARCH_FORWARD) -> int",
        summary: "Search a binary byte sequence with optional mask in an address range.",
        example: "hex(ida_bytes.find_bytes(b'\\x48\\x8b', start_ea, range_end=end_ea))",
        keywords: "find_bytes pattern scan signature search",
    },
    CuratedEntry {
        symbol: "ida_lines.generate_disasm_line",
        module: "ida_lines",
        signature: "generate_disasm_line(ea: int, flags: int = 0) -> str | None",
        summary: "Render a formatted disassembly line without color tags via ida_lines.tag_remove.",
        example: "ida_lines.tag_remove(ida_lines.generate_disasm_line(ea))",
        keywords: "disasm disassemble instruction line",
    },
    CuratedEntry {
        symbol: "ida_typeinf.idc_parse_decl",
        module: "ida_typeinf",
        signature: "idc_parse_decl(til: til_t | None, decl: str, flags: int) -> tuple | None",
        summary: "Parse a C declaration into a tinfo_t / TIL entry and apply via apply_tinfo.",
        example: "ida_typeinf.apply_cdecl(None, ea, 'int __fastcall foo(void *ctx);')",
        keywords: "type struct cdecl til tinfo rename lvar",
    },
    CuratedEntry {
        symbol: "ida_hexrays.rename_lvar",
        module: "ida_hexrays",
        signature: "rename_lvar(func_ea: int, oldname: str, newname: str) -> bool",
        summary: "Rename a local variable in Hex-Rays decompiler output for func_ea.",
        example: "ida_hexrays.rename_lvar(func_ea, 'v3', 'packet_len')",
        keywords: "rename_lvar local variable lvar decompiler",
    },
    CuratedEntry {
        symbol: "ida_segment.get_segm_by_name",
        module: "ida_segment",
        signature: "get_segm_by_name(name: str) -> segment_t | None",
        summary: "Inspect segment metadata (start_ea, end_ea, perm, bitness) by segment name.",
        example: "[(ida_segment.get_segm_name(s), hex(s.start_ea), hex(s.end_ea)) for s in idautils.Segments()]",
        keywords: "segment section memory map permissions",
    },
    CuratedEntry {
        symbol: "ida_nalt.get_import_module_qty",
        module: "ida_nalt",
        signature: "enum_import_names(mod_index: int, callback) -> int",
        summary: "Enumerate imported module names and imported symbol EAs/names.",
        example: "ida_nalt.get_import_module_name(0)",
        keywords: "imports module iat symbols",
    },
    CuratedEntry {
        symbol: "idautils.Entries",
        module: "idautils",
        signature: "Entries() -> iterable[tuple[int, int, int, str]]",
        summary: "Iterate entry points and exports as (index, ordinal, ea, name).",
        example: "[(ord_, hex(ea), name) for _, ord_, ea, name in idautils.Entries()]",
        keywords: "exports entrypoints ordinal",
    },
    CuratedEntry {
        symbol: "ida_loader.save_database",
        module: "ida_loader",
        signature: "save_database(outfile: str, flags: int = 0, root: snapshot_t | None = None) -> int",
        summary: "Persist the active IDA database (.i64/.idb) to disk.",
        example: "ida_loader.save_database(ida_loader.get_path(ida_loader.PATH_TYPE_IDB), 0)",
        keywords: "save_database save idb checkpoint",
    },
    CuratedEntry {
        symbol: "ida_auto.auto_wait",
        module: "ida_auto",
        signature: "auto_wait() -> bool",
        summary: "Block until IDA auto-analysis queues settle.",
        example: "ida_auto.auto_wait()",
        keywords: "analyze auto_wait analysis status",
    },
];

#[derive(Clone)]
struct ReferenceRecord {
    symbol: String,
    module: String,
    signature: String,
    summary: String,
    example: Option<String>,
    source: &'static str,
    search_blob: String,
}

fn clean_doc_line(line: &str) -> String {
    line.trim()
        .trim_start_matches('"')
        .trim_end_matches('"')
        .trim()
        .to_string()
}

fn scan_python_module(path: &Path, module: &str, out: &mut BTreeMap<String, ReferenceRecord>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0usize;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if let Some(rest) = trimmed.strip_prefix("def ") {
            if !rest.starts_with('_') {
                if let Some(paren) = rest.find('(') {
                    let name = rest[..paren].trim();
                    if !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        let sig = trimmed
                            .strip_prefix("def ")
                            .unwrap_or(trimmed)
                            .trim_end_matches(':')
                            .to_string();
                        let mut summary = String::new();
                        if index + 1 < lines.len() {
                            let next = lines[index + 1].trim();
                            if next.starts_with("\"\"\"") || next.starts_with("'''") {
                                summary = clean_doc_line(
                                    next.trim_start_matches("\"\"\"")
                                        .trim_start_matches("'''")
                                        .trim_end_matches("\"\"\"")
                                        .trim_end_matches("'''"),
                                );
                            }
                        }
                        if summary.is_empty() {
                            summary = format!("IDAPython function {module}.{name}");
                        }
                        let full = format!("{module}.{name}");
                        let blob = format!("{full} {module} {sig} {summary}").to_lowercase();
                        out.entry(full.clone()).or_insert_with(|| ReferenceRecord {
                            symbol: full,
                            module: module.to_string(),
                            signature: sig,
                            summary,
                            example: None,
                            source: "local-idapython-stubs",
                            search_blob: blob,
                        });
                    }
                }
            }
        }
        index += 1;
    }
}

fn build_index(ida_dir: Option<&Path>) -> Vec<ReferenceRecord> {
    let mut map = BTreeMap::new();
    for entry in CURATED {
        map.insert(
            entry.symbol.to_string(),
            ReferenceRecord {
                symbol: entry.symbol.to_string(),
                module: entry.module.to_string(),
                signature: entry.signature.to_string(),
                summary: entry.summary.to_string(),
                example: Some(entry.example.to_string()),
                source: "builtin-ida-reference",
                search_blob: format!(
                    "{} {} {} {} {}",
                    entry.symbol, entry.module, entry.signature, entry.summary, entry.keywords
                )
                .to_lowercase(),
            },
        );
    }
    if let Some(root) = ida_dir {
        let py_dir = root.join("python");
        if py_dir.is_dir() {
            for module in [
                "ida_auto",
                "ida_bytes",
                "ida_entry",
                "ida_funcs",
                "ida_gdl",
                "ida_hexrays",
                "ida_ida",
                "ida_kernwin",
                "ida_lines",
                "ida_loader",
                "ida_nalt",
                "ida_name",
                "ida_segment",
                "ida_typeinf",
                "ida_xref",
                "idautils",
                "idc",
            ] {
                let candidate = py_dir.join(format!("{module}.py"));
                if candidate.is_file() {
                    scan_python_module(&candidate, module, &mut map);
                }
            }
        }
    }
    map.into_values().collect()
}

pub fn lookup(query: &str, offset: usize, limit: usize, ida_dir: Option<&Path>) -> Result<Value> {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: "query must contain 1 to 512 non-NUL bytes".into(),
        });
    }
    if limit == 0 || limit > 100 {
        return Err(DebugError::InvalidParameter {
            message: "limit must be between 1 and 100".into(),
        });
    }
    let terms: Vec<String> = trimmed
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || c == '.' || c == '_')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    if terms.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "query must include at least one search token".into(),
        });
    }
    let records = build_index(ida_dir);
    let mut scored: Vec<(usize, &ReferenceRecord)> = records
        .iter()
        .filter_map(|record| {
            let mut score = 0usize;
            for term in &terms {
                if record.symbol.to_lowercase().contains(term) {
                    score += 4;
                } else if record.search_blob.contains(term) {
                    score += 1;
                }
            }
            if score > 0 {
                if record.source == "builtin-ida-reference" {
                    score += 2;
                }
                Some((score, record))
            } else {
                None
            }
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.symbol.cmp(&b.1.symbol)));
    let total = scored.len();
    let entries: Vec<Value> = scored
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, record)| {
            json!({
                "symbol": record.symbol,
                "module": record.module,
                "signature": record.signature,
                "summary": record.summary,
                "example": record.example,
                "source": record.source,
            })
        })
        .collect();
    let end = offset.saturating_add(entries.len());
    Ok(json!({
        "query": trimmed,
        "total": total,
        "offset": offset,
        "results": entries,
        "truncated": end < total,
        "next_offset": if end < total { Some(end) } else { None },
        "ida_python_stubs_indexed": ida_dir.is_some_and(|dir| dir.join("python").is_dir()),
    }))
}
