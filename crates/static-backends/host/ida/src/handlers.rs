use idalib::decompiler::HexRaysErrorCode;
use idalib::func::Function;
use idalib::xref::XRefQuery;
use idalib::{Address, IDBOpenOptions, IDB};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use crate::registry_isolation::IsolatedWindowsRegistry;

pub struct HostState {
    pub idb: Option<IDB>,
    pub input_path: Option<PathBuf>,
    pub idb_path: Option<PathBuf>,
    pub input_sha256: Option<String>,
    pub python_enabled: bool,
    pub runtime_initialized: bool,
    #[cfg(windows)]
    pub isolated_registry: Option<IsolatedWindowsRegistry>,
}

impl HostState {
    pub fn new() -> Self {
        Self {
            idb: None,
            input_path: None,
            idb_path: None,
            input_sha256: None,
            python_enabled: true,
            runtime_initialized: false,
            #[cfg(windows)]
            isolated_registry: None,
        }
    }
}

pub struct HostError {
    pub code: &'static str,
    pub message: String,
}

impl HostError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_parameter",
            message: message.into(),
        }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self {
            code: "not_supported",
            message: message.into(),
        }
    }

    pub fn target(message: impl Into<String>) -> Self {
        Self {
            code: "target",
            message: message.into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ProvenanceMeta {
    input_path: String,
    input_sha256: String,
}

fn hex_ea(ea: Address) -> String {
    format!("0x{ea:x}")
}

fn parse_ea(value: &Value, key: &str) -> Result<Address, HostError> {
    if let Some(num) = value.get(key).and_then(Value::as_u64) {
        return Ok(num);
    }
    let raw = value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| HostError::invalid(format!("Missing or invalid address '{key}'")))?;
    let body = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u64::from_str_radix(body, 16)
        .or_else(|_| raw.parse::<u64>())
        .map_err(|_| HostError::invalid(format!("Invalid address '{raw}' for '{key}'")))
}

fn optional_ea(value: &Value, key: &str) -> Result<Option<Address>, HostError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => Ok(Some(parse_ea(value, key)?)),
    }
}

fn opt_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn req_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, HostError> {
    opt_str(value, key).ok_or_else(|| HostError::invalid(format!("Missing '{key}'")))
}

fn req_db(state: &HostState) -> Result<&IDB, HostError> {
    state
        .idb
        .as_ref()
        .ok_or_else(|| HostError::target("No IDA database is currently open"))
}

fn req_db_mut(state: &mut HostState) -> Result<&mut IDB, HostError> {
    state
        .idb
        .as_mut()
        .ok_or_else(|| HostError::target("No IDA database is currently open"))
}

fn sha256_file(path: &Path) -> Result<String, HostError> {
    let mut file = File::open(path)
        .map_err(|e| HostError::target(format!("Cannot open '{}': {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| HostError::target(format!("Cannot read '{}': {e}", path.display())))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn is_ida_db_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "i64" | "idb" | "id0"))
}

fn provenance_path(idb_path: &Path) -> PathBuf {
    let mut os = idb_path.as_os_str().to_os_string();
    os.push(".umbra-ida-meta.json");
    PathBuf::from(os)
}

fn ensure_runtime_initialized(state: &mut HostState) -> Result<(), HostError> {
    if state.runtime_initialized {
        return Ok(());
    }
    #[cfg(windows)]
    if state.isolated_registry.is_none() {
        let isolated = IsolatedWindowsRegistry::prepare().map_err(HostError::target)?;
        state.isolated_registry = Some(isolated);
    }
    let _ = idalib::registry::set_bool("AutoUseLumina", false);
    state.runtime_initialized = true;
    Ok(())
}

fn resolve_function_target<'a>(db: &'a IDB, args: &Value) -> Result<Function<'a>, HostError> {
    if let Some(addr) = optional_ea(args, "address")? {
        return db
            .function_at(addr)
            .ok_or_else(|| HostError::target(format!("No function contains address {}", hex_ea(addr))));
    }
    let name = req_str(args, "name")?;
    for (_, func) in db.functions() {
        if func.name().as_deref() == Some(name) {
            return Ok(func);
        }
    }
    Err(HostError::target(format!("Function '{name}' not found")))
}

fn resolve_address_target(db: &IDB, args: &Value, name_key: &str) -> Result<Address, HostError> {
    if let Some(addr) = optional_ea(args, "address")? {
        return Ok(addr);
    }
    let name = req_str(args, name_key)?;
    for item in db.names().iter() {
        if item.name() == name {
            return Ok(item.address());
        }
    }
    for (_, func) in db.functions() {
        if func.name().as_deref() == Some(name) {
            return Ok(func.start_address());
        }
    }
    Err(HostError::target(format!("Symbol '{name}' not found")))
}

fn parse_byte_pattern(pattern: &str) -> Result<Vec<Option<u8>>, HostError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(HostError::invalid("Search pattern cannot be empty"));
    }
    let tokens: Vec<String> = if trimmed.contains(char::is_whitespace) {
        trimmed.split_whitespace().map(str::to_string).collect()
    } else {
        if trimmed.len() % 2 != 0 {
            return Err(HostError::invalid("Hex byte pattern length must be even"));
        }
        trimmed
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).to_string())
            .collect()
    };
    let mut parsed = Vec::with_capacity(tokens.len());
    for token in tokens {
        if token == "?" || token == "??" {
            parsed.push(None);
        } else {
            let clean = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(&token);
            let byte = u8::from_str_radix(clean, 16)
                .map_err(|_| HostError::invalid(format!("Invalid pattern byte '{token}'")))?;
            parsed.push(Some(byte));
        }
    }
    Ok(parsed)
}

fn bitness_of(db: &IDB) -> u32 {
    let meta = db.meta();
    if meta.is_64bit() {
        64
    } else if meta.is_32bit_exactly() {
        32
    } else {
        16
    }
}

fn build_db_info(state: &HostState, db: &IDB) -> Value {
    let meta = db.meta();
    let mut min_ea: Option<Address> = None;
    let mut max_ea: Option<Address> = None;
    for (_, seg) in db.segments() {
        min_ea = Some(min_ea.map_or(seg.start_address(), |m| m.min(seg.start_address())));
        max_ea = Some(max_ea.map_or(seg.end_address(), |m| m.max(seg.end_address())));
    }
    let proc_name = db.processor().long_name();
    let proc_lower = proc_name.to_lowercase();
    let arch = if proc_lower.contains("80x86") || proc_lower.contains("x86") || proc_lower.contains("metapc") || proc_lower.contains("amd64") {
        if meta.is_64bit() {
            "x64"
        } else {
            "x86"
        }
    } else if proc_lower.contains("arm") {
        if meta.is_64bit() {
            "arm64"
        } else {
            "arm"
        }
    } else if proc_lower.contains("mips") {
        "mips"
    } else if proc_lower.contains("ppc") || proc_lower.contains("powerpc") {
        "ppc"
    } else {
        "other"
    };
    json!({
        "path": state.input_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| db.path().display().to_string()),
        "idb_path": db.database_path().display().to_string(),
        "input_sha256": state.input_sha256,
        "file_type": format!("{:?}", meta.filetype()),
        "processor": proc_name,
        "arch": arch,
        "bitness": bitness_of(db),
        "image_base": hex_ea(db.image_base()),
        "min_ea": min_ea.map(hex_ea),
        "max_ea": max_ea.map(hex_ea),
        "function_count": db.function_count(),
        "segment_count": db.segment_count(),
        "string_count": db.strings().len(),
        "auto_enabled": meta.is_auto_enabled(),
        "analysis_complete": meta.auto_is_ok(),
        "decompiler_available": db.decompiler_available(),
        "python_enabled": state.python_enabled && std::env::var("UMBRA_IDA_DISABLE_PYTHON").ok().as_deref() != Some("1"),
    })
}

pub fn dispatch(
    state: &mut HostState,
    operation: &str,
    args: &Value,
) -> Result<(Value, bool), HostError> {
    match operation {
        "open_database" => {
            if state.idb.is_some() {
                return Err(HostError::invalid(
                    "Database is already open in this IDA worker",
                ));
            }
            ensure_runtime_initialized(state)?;
            let path = PathBuf::from(req_str(args, "path")?);
            if !path.is_file() {
                return Err(HostError::target(format!(
                    "Input file does not exist: '{}'",
                    path.display()
                )));
            }
            let auto_analyse = args
                .get("auto_analyse")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let rebuild = args
                .get("rebuild")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let disable_python = args
                .get("disable_python")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let is_db = is_ida_db_ext(&path);
            let input_sha = if is_db {
                None
            } else {
                Some(sha256_file(&path)?)
            };
            let target_idb = match opt_str(args, "idb_out") {
                Some(explicit) => {
                    if is_db {
                        return Err(HostError::invalid(
                            "idb_out applies only when opening a raw binary input",
                        ));
                    }
                    PathBuf::from(explicit)
                }
                None => {
                    if is_db {
                        path.clone()
                    } else {
                        let mut p = path.as_os_str().to_os_string();
                        p.push(".i64");
                        PathBuf::from(p)
                    }
                }
            };
            if is_db && rebuild {
                return Err(HostError::invalid(
                    "rebuild applies only when opening a raw binary input",
                ));
            }
            let mut open_source = path.clone();
            if !is_db {
                let meta_file = provenance_path(&target_idb);
                if target_idb.exists() {
                    let stored: Option<ProvenanceMeta> = fs::read_to_string(&meta_file)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok());
                    let matches_hash = stored
                        .as_ref()
                        .zip(input_sha.as_ref())
                        .is_some_and(|(m, h)| m.input_sha256 == *h);
                    if !matches_hash {
                        return Err(HostError::invalid(format!(
                            "Existing database '{}' lacks matching input SHA-256 provenance; choose another idb_out or remove it",
                            target_idb.display()
                        )));
                    }
                    if rebuild {
                        let _ = fs::remove_file(&target_idb);
                    } else {
                        open_source = target_idb.clone();
                    }
                }
            }
            let mut db = if is_db || open_source == target_idb {
                IDB::open_with(&open_source, auto_analyse, false)
                    .map_err(|e| HostError::target(format!("Failed to open IDA database: {e}")))?
            } else {
                let mut opts = IDBOpenOptions::new();
                opts.idb(&target_idb).auto_analyse(auto_analyse).save(false);
                opts.open(&path)
                    .map_err(|e| HostError::target(format!("Failed to analyze input with IDA: {e}")))?
            };
            if auto_analyse {
                db.auto_wait();
            }
            db.save_on_close(false);
            if !is_db {
                if let Some(ref hash) = input_sha {
                    let meta = ProvenanceMeta {
                        input_path: path.display().to_string(),
                        input_sha256: hash.clone(),
                    };
                    if let Ok(encoded) = serde_json::to_string_pretty(&meta) {
                        let _ = fs::write(provenance_path(&target_idb), encoded);
                    }
                }
            }
            state.input_path = Some(path);
            state.idb_path = Some(db.database_path());
            state.input_sha256 = input_sha;
            state.python_enabled = !disable_python;
            let info = build_db_info(state, &db);
            state.idb = Some(db);
            Ok((info, false))
        }
        "save_database" => {
            let explicit = opt_str(args, "path").map(PathBuf::from);
            let db = req_db_mut(state)?;
            let saved_path = db
                .save_database()
                .map_err(|e| HostError::target(format!("save_database failed: {e}")))?;
            if let Some(dest) = explicit {
                if dest != saved_path {
                    fs::copy(&saved_path, &dest).map_err(|e| {
                        HostError::target(format!("Copying saved IDB to '{}' failed: {e}", dest.display()))
                    })?;
                    return Ok((
                        json!({
                            "saved": true,
                            "idb_path": saved_path.display().to_string(),
                            "copied_to": dest.display().to_string(),
                        }),
                        false,
                    ));
                }
            }
            Ok((
                json!({
                    "saved": true,
                    "idb_path": saved_path.display().to_string(),
                }),
                false,
            ))
        }
        "close_database" => {
            let save = args.get("save").and_then(Value::as_bool).unwrap_or(false);
            if let Some(mut db) = state.idb.take() {
                if save {
                    db.save_database()
                        .map_err(|e| HostError::target(format!("save on close failed: {e}")))?;
                }
                db.save_on_close(save);
                drop(db);
            }
            Ok((json!({"closed": true, "saved": save}), true))
        }
        "shutdown" => {
            if let Some(mut db) = state.idb.take() {
                db.save_on_close(false);
                drop(db);
            }
            Ok((json!({"closed": true, "saved": false}), true))
        }
        "execute_python" => {
            if !state.python_enabled
                || std::env::var("UMBRA_IDA_DISABLE_PYTHON").ok().as_deref() == Some("1")
            {
                return Err(HostError::unsupported(
                    "Python execution is disabled for this IDA session",
                ));
            }
            let code = req_str(args, "code")?;
            let db = req_db(state)?;
            let output = db
                .run_python(code)
                .map_err(|e| HostError::target(format!("execute_python failed: {e}")))?;
            let parsed_result = output
                .result_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            let mut payload = json!({
                "success": output.success,
                "stdout": output.stdout,
                "stderr": output.stderr,
                "result": parsed_result,
                "result_raw": output.result_json,
                "result_is_repr": output.result_is_repr,
            });
            if let Some(error) = output.error {
                payload["error"] = Value::String(error);
            }
            Ok((payload, false))
        }
        "analyze" => {
            let db = req_db_mut(state)?;
            let completed = db.auto_wait();
            Ok((
                json!({"completed": completed, "analysis_complete": db.meta().auto_is_ok()}),
                false,
            ))
        }
        "analysis_status" => {
            let db = req_db(state)?;
            let meta = db.meta();
            Ok((
                json!({
                    "auto_enabled": meta.is_auto_enabled(),
                    "auto_is_ok": meta.auto_is_ok(),
                    "auto_state": meta.auto_state(),
                    "decompiler_available": db.decompiler_available(),
                }),
                false,
            ))
        }
        "database_info" => {
            let db = req_db(state)?;
            Ok((build_db_info(state, db), false))
        }
        "segments" => {
            let db = req_db(state)?;
            let segments: Vec<Value> = db
                .segments()
                .map(|(id, seg)| {
                    let perms = seg.permissions();
                    let kind = seg.r#type();
                    json!({
                        "id": id,
                        "name": seg.name().unwrap_or_default(),
                        "start": hex_ea(seg.start_address()),
                        "end": hex_ea(seg.end_address()),
                        "size": seg.len(),
                        "bitness": seg.bitness(),
                        "readable": perms.is_readable(),
                        "writable": perms.is_writable(),
                        "executable": perms.is_executable(),
                        "is_code": kind.is_code(),
                        "is_data": kind.is_data(),
                        "is_extern": kind.is_extern(),
                        "is_import": kind.is_import(),
                    })
                })
                .collect();
            Ok((json!({"total": segments.len(), "segments": segments}), false))
        }
        "imports" => {
            let db = req_db(state)?;
            let filter_lower = opt_str(args, "filter").map(str::to_lowercase);
            let module_lower = opt_str(args, "module").map(str::to_lowercase);
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut total = 0usize;
            let mut imports = Vec::new();
            for item in db.names().iter() {
                let Some(seg) = db.segment_at(item.address()) else {
                    continue;
                };
                if !(seg.r#type().is_extern() || seg.r#type().is_import()) {
                    continue;
                }
                let seg_name = seg.name().unwrap_or_default();
                let name = item.name();
                if let Some(ref m) = module_lower {
                    if !seg_name.to_lowercase().contains(m) {
                        continue;
                    }
                }
                if let Some(ref f) = filter_lower {
                    if !name.to_lowercase().contains(f) {
                        continue;
                    }
                }
                total += 1;
                if total <= offset || imports.len() >= limit {
                    continue;
                }
                imports.push(json!({
                    "address": hex_ea(item.address()),
                    "name": name,
                    "segment": seg_name,
                }));
            }
            let end = offset.saturating_add(imports.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "imports": imports,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "exports" => {
            let db = req_db(state)?;
            let filter_lower = opt_str(args, "filter").map(str::to_lowercase);
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let names = db.names();
            let mut by_addr: BTreeMap<Address, String> = BTreeMap::new();
            for ea in db.entries() {
                let name = names
                    .get_closest_by_address(ea)
                    .filter(|n| n.address() == ea)
                    .map(|n| n.name().to_string())
                    .or_else(|| db.function_at(ea).and_then(|f| f.name()))
                    .unwrap_or_else(|| format!("entry_{ea:x}"));
                by_addr.insert(ea, name);
            }
            for item in names.iter() {
                if item.is_public() {
                    by_addr
                        .entry(item.address())
                        .or_insert_with(|| item.name().to_string());
                }
            }
            let filtered: Vec<_> = by_addr
                .into_iter()
                .filter(|(_, name)| {
                    filter_lower
                        .as_ref()
                        .is_none_or(|f| name.to_lowercase().contains(f))
                })
                .collect();
            let total = filtered.len();
            let exports: Vec<Value> = filtered
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|(ea, name)| json!({"address": hex_ea(ea), "name": name}))
                .collect();
            let end = offset.saturating_add(exports.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "exports": exports,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "strings" => {
            let db = req_db(state)?;
            let query_lower = opt_str(args, "query").map(str::to_lowercase);
            let min_len = args.get("min_len").and_then(Value::as_u64).unwrap_or(0) as usize;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut total = 0usize;
            let mut strings = Vec::new();
            for (addr, content) in db.strings().iter() {
                if content.len() < min_len {
                    continue;
                }
                if let Some(ref q) = query_lower {
                    if !content.to_lowercase().contains(q) {
                        continue;
                    }
                }
                total += 1;
                if total <= offset || strings.len() >= limit {
                    continue;
                }
                strings.push(json!({
                    "address": hex_ea(addr),
                    "length": content.len(),
                    "value": content,
                }));
            }
            let end = offset.saturating_add(strings.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "strings": strings,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "list_functions" => {
            let db = req_db(state)?;
            let filter_lower = opt_str(args, "filter").map(str::to_lowercase);
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut total = 0usize;
            let mut functions = Vec::new();
            for (_, func) in db.functions() {
                let addr = func.start_address();
                let name = func.name().unwrap_or_else(|| format!("sub_{addr:x}"));
                if let Some(ref f) = filter_lower {
                    if !name.to_lowercase().contains(f) {
                        continue;
                    }
                }
                total += 1;
                if total <= offset || functions.len() >= limit {
                    continue;
                }
                functions.push(json!({
                    "address": hex_ea(addr),
                    "end": hex_ea(func.end_address()),
                    "size": func.len(),
                    "name": name,
                }));
            }
            let end = offset.saturating_add(functions.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "functions": functions,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "resolve_function" => {
            let db = req_db(state)?;
            let target = req_str(args, "name")?;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(64) as usize;
            let target_lower = target.to_lowercase();
            let mut exact = Vec::new();
            let mut partial = Vec::new();
            for (_, func) in db.functions() {
                let Some(name) = func.name() else {
                    continue;
                };
                let entry = json!({
                    "address": hex_ea(func.start_address()),
                    "end": hex_ea(func.end_address()),
                    "size": func.len(),
                    "name": name,
                });
                if name == target {
                    exact.push(entry);
                } else if name.to_lowercase().contains(&target_lower) {
                    partial.push(entry);
                }
            }
            let mut matches = exact;
            matches.extend(partial);
            let truncated = matches.len() > limit;
            matches.truncate(limit);
            Ok((
                json!({"query": target, "matches": matches, "truncated": truncated}),
                false,
            ))
        }
        "function_at" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let Some(func) = db.function_at(addr) else {
                return Ok((json!({"found": false, "address": hex_ea(addr)}), false));
            };
            Ok((
                json!({
                    "found": true,
                    "address": hex_ea(addr),
                    "start": hex_ea(func.start_address()),
                    "end": hex_ea(func.end_address()),
                    "size": func.len(),
                    "name": func.name().unwrap_or_else(|| format!("sub_{:x}", func.start_address())),
                    "comment": func.get_cmt(),
                    "repeatable_comment": func.get_cmt_with(true),
                }),
                false,
            ))
        }
        "list_names" => {
            let db = req_db(state)?;
            let filter_lower = opt_str(args, "filter").map(str::to_lowercase);
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut total = 0usize;
            let mut names = Vec::new();
            for item in db.names().iter() {
                let name = item.name();
                if let Some(ref f) = filter_lower {
                    if !name.to_lowercase().contains(f) {
                        continue;
                    }
                }
                total += 1;
                if total <= offset || names.len() >= limit {
                    continue;
                }
                names.push(json!({
                    "address": hex_ea(item.address()),
                    "name": name,
                    "is_public": item.is_public(),
                    "is_weak": item.is_weak(),
                }));
            }
            let end = offset.saturating_add(names.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "names": names,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "resolve_name" => {
            let db = req_db(state)?;
            let target = req_str(args, "name")?;
            let ea = resolve_address_target(db, args, "name")?;
            let segment = db.segment_at(ea).and_then(|s| s.name());
            Ok((
                json!({
                    "name": target,
                    "address": hex_ea(ea),
                    "segment": segment,
                }),
                false,
            ))
        }
        "addr_info" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let seg = db.segment_at(addr);
            let func = db.function_at(addr);
            let closest = db.names().get_closest_by_address(addr);
            let exact_name = closest
                .as_ref()
                .filter(|n| n.address() == addr)
                .map(|n| n.name().to_string());
            let nearest = closest.as_ref().map(|n| {
                json!({
                    "name": n.name(),
                    "address": hex_ea(n.address()),
                    "offset": addr.saturating_sub(n.address()),
                })
            });
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "segment": seg.as_ref().and_then(|s| s.name()),
                    "name": exact_name,
                    "nearest_symbol": nearest,
                    "function": func.as_ref().map(|f| json!({
                        "start": hex_ea(f.start_address()),
                        "end": hex_ea(f.end_address()),
                        "name": f.name(),
                    })),
                    "disasm_line": db.disasm_line(addr),
                    "comment": db.get_cmt(addr),
                    "repeatable_comment": db.get_cmt_with(addr, true),
                }),
                false,
            ))
        }
        "disasm" => {
            let db = req_db(state)?;
            let start = parse_ea(args, "address")?;
            let count = args.get("count").and_then(Value::as_u64).unwrap_or(32) as usize;
            let end_address = optional_ea(args, "end_address")?;
            let mut instructions = Vec::new();
            let mut current = start;
            let mut truncated = false;
            loop {
                if let Some(end) = end_address {
                    if current >= end {
                        break;
                    }
                }
                if instructions.len() >= count {
                    truncated = true;
                    break;
                }
                let Some(text) = db.disasm_line(current) else {
                    break;
                };
                let size = db.insn_at(current).map(|i| i.len()).unwrap_or(0);
                instructions.push(json!({
                    "address": hex_ea(current),
                    "size": size,
                    "text": text,
                }));
                let next = if size > 0 {
                    current.checked_add(size as u64)
                } else {
                    match end_address {
                        Some(limit) => db.next_head_with(current, limit),
                        None => db.next_head(current),
                    }
                };
                let Some(next_addr) = next.filter(|n| *n > current) else {
                    break;
                };
                current = next_addr;
            }
            Ok((
                json!({
                    "start": hex_ea(start),
                    "instructions": instructions,
                    "truncated": truncated,
                }),
                false,
            ))
        }
        "decompile" => {
            let db = req_db(state)?;
            if !db.decompiler_available() {
                return Err(HostError::unsupported(
                    "Hex-Rays decompiler is unavailable for this target processor or license",
                ));
            }
            let func = resolve_function_target(db, args)?;
            let max_lines = args.get("max_lines").and_then(Value::as_u64).unwrap_or(250) as usize;
            let cfunc = db.decompile(&func).map_err(|e| match &e {
                idalib::IDAError::HexRays(hr) if hr.code() == HexRaysErrorCode::License => {
                    HostError::unsupported(format!("Hex-Rays license unavailable: {e}"))
                }
                _ => HostError::target(format!("Decompilation failed: {e}")),
            })?;
            let full = cfunc.pseudocode();
            let all_lines: Vec<&str> = full.lines().collect();
            let total_lines = all_lines.len();
            let truncated = total_lines > max_lines;
            let pseudocode = all_lines
                .into_iter()
                .take(max_lines)
                .collect::<Vec<_>>()
                .join("\n");
            Ok((
                json!({
                    "address": hex_ea(func.start_address()),
                    "name": func.name().unwrap_or_else(|| format!("sub_{:x}", func.start_address())),
                    "total_lines": total_lines,
                    "truncated": truncated,
                    "pseudocode": pseudocode,
                }),
                false,
            ))
        }
        "stack_frame" => {
            let db = req_db(state)?;
            let func = resolve_function_target(db, args)?;
            let ea = func.start_address();
            let Some(info) = db.frame_info(ea) else {
                return Ok((
                    json!({
                        "address": hex_ea(ea),
                        "name": func.name(),
                        "has_frame": false,
                        "members": [],
                    }),
                    false,
                ));
            };
            let mut members = Vec::new();
            for index in 0..info.member_count.min(512) {
                if let Some(member) = db.frame_member(ea, index) {
                    members.push(json!({
                        "name": member.name,
                        "type": member.type_name,
                        "offset_bits": member.offset_bits,
                        "size_bits": member.size_bits,
                        "is_bitfield": member.is_bitfield,
                        "part": member.part,
                    }));
                }
            }
            Ok((
                json!({
                    "address": hex_ea(ea),
                    "name": func.name(),
                    "has_frame": true,
                    "frame_size": info.frame_size,
                    "argsize": info.argsize,
                    "frsize": info.frsize,
                    "frregs": info.frregs,
                    "member_count": info.member_count,
                    "truncated": info.member_count > 512,
                    "members": members,
                }),
                false,
            ))
        }
        "basic_blocks" => {
            let db = req_db(state)?;
            let func = resolve_function_target(db, args)?;
            let cfg = func
                .cfg()
                .map_err(|e| HostError::target(format!("Failed to build CFG: {e}")))?;
            let mut blocks = Vec::new();
            for (id, block) in cfg.blocks().enumerate() {
                if blocks.len() >= 2048 {
                    break;
                }
                let succs: Vec<usize> = block.succs().collect();
                let preds: Vec<usize> = block.preds().collect();
                blocks.push(json!({
                    "id": id,
                    "start": hex_ea(block.start_address()),
                    "end": hex_ea(block.end_address()),
                    "size": block.len(),
                    "is_ret": block.is_ret(),
                    "is_noret": block.is_noret(),
                    "successors": succs,
                    "predecessors": preds,
                }));
            }
            Ok((
                json!({
                    "address": hex_ea(func.start_address()),
                    "name": func.name(),
                    "total_blocks": cfg.blocks_count(),
                    "truncated": cfg.blocks_count() > blocks.len(),
                    "blocks": blocks,
                }),
                false,
            ))
        }
        "xrefs_to" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut current = db.first_xref_to(addr, XRefQuery::ALL);
            let mut skipped = 0usize;
            let mut xrefs = Vec::new();
            let mut truncated = false;
            while let Some(xref) = current {
                if skipped < offset {
                    skipped += 1;
                    current = xref.next_to();
                    continue;
                }
                if xrefs.len() >= limit {
                    truncated = true;
                    break;
                }
                let from_func = db.function_at(xref.from()).map(|f| {
                    json!({
                        "start": hex_ea(f.start_address()),
                        "name": f.name(),
                    })
                });
                xrefs.push(json!({
                    "from": hex_ea(xref.from()),
                    "to": hex_ea(xref.to()),
                    "type": format!("{:?}", xref.type_()),
                    "is_code": xref.is_code(),
                    "from_function": from_func,
                }));
                current = xref.next_to();
            }
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "offset": offset,
                    "xrefs": xrefs,
                    "truncated": truncated,
                    "next_offset": if truncated { Some(offset + xrefs.len()) } else { None },
                }),
                false,
            ))
        }
        "xrefs_from" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut current = db.first_xref_from(addr, XRefQuery::ALL);
            let mut skipped = 0usize;
            let mut xrefs = Vec::new();
            let mut truncated = false;
            while let Some(xref) = current {
                if skipped < offset {
                    skipped += 1;
                    current = xref.next_from();
                    continue;
                }
                if xrefs.len() >= limit {
                    truncated = true;
                    break;
                }
                let to_func = db.function_at(xref.to()).map(|f| {
                    json!({
                        "start": hex_ea(f.start_address()),
                        "name": f.name(),
                    })
                });
                xrefs.push(json!({
                    "from": hex_ea(xref.from()),
                    "to": hex_ea(xref.to()),
                    "type": format!("{:?}", xref.type_()),
                    "is_code": xref.is_code(),
                    "to_function": to_func,
                }));
                current = xref.next_from();
            }
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "offset": offset,
                    "xrefs": xrefs,
                    "truncated": truncated,
                    "next_offset": if truncated { Some(offset + xrefs.len()) } else { None },
                }),
                false,
            ))
        }
        "callers" => {
            let db = req_db(state)?;
            let func = resolve_function_target(db, args)?;
            let target_start = func.start_address();
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut current = db.first_xref_to(target_start, XRefQuery::ALL);
            let mut seen = HashSet::new();
            let mut callers = Vec::new();
            let mut truncated = false;
            while let Some(xref) = current {
                if xref.is_code() {
                    if let Some(caller_func) = db.function_at(xref.from()) {
                        let caller_start = caller_func.start_address();
                        if caller_start != target_start && seen.insert(caller_start) {
                            if callers.len() >= limit {
                                truncated = true;
                                break;
                            }
                            callers.push(json!({
                                "address": hex_ea(caller_start),
                                "name": caller_func.name().unwrap_or_else(|| format!("sub_{caller_start:x}")),
                                "call_site": hex_ea(xref.from()),
                            }));
                        }
                    }
                }
                current = xref.next_to();
            }
            Ok((
                json!({
                    "function": {
                        "address": hex_ea(target_start),
                        "name": func.name().unwrap_or_else(|| format!("sub_{target_start:x}")),
                    },
                    "callers": callers,
                    "truncated": truncated,
                }),
                false,
            ))
        }
        "callees" => {
            let db = req_db(state)?;
            let func = resolve_function_target(db, args)?;
            let self_start = func.start_address();
            let end_ea = func.end_address();
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut current_ea = Some(self_start);
            let mut seen = HashSet::new();
            let mut callees = Vec::new();
            let mut truncated = false;
            while let Some(ea) = current_ea {
                if ea >= end_ea || truncated {
                    break;
                }
                let mut xref = db.first_xref_from(ea, XRefQuery::ALL);
                while let Some(item) = xref {
                    let to = item.to();
                    if item.is_code() && to != ea {
                        let target_func = db.function_at(to);
                        let outside = target_func
                            .as_ref()
                            .map(|f| f.start_address() != self_start)
                            .unwrap_or_else(|| {
                                db.segment_at(to)
                                    .is_some_and(|s| s.r#type().is_extern() || s.r#type().is_import())
                            });
                        if outside {
                            let canonical = target_func
                                .as_ref()
                                .map(|f| f.start_address())
                                .unwrap_or(to);
                            if seen.insert(canonical) {
                                if callees.len() >= limit {
                                    truncated = true;
                                    break;
                                }
                                let target_name = target_func
                                    .as_ref()
                                    .and_then(|f| f.name())
                                    .or_else(|| {
                                        db.names()
                                            .get_closest_by_address(canonical)
                                            .filter(|n| n.address() == canonical)
                                            .map(|n| n.name().to_string())
                                    })
                                    .unwrap_or_else(|| format!("sub_{canonical:x}"));
                                callees.push(json!({
                                    "address": hex_ea(canonical),
                                    "name": target_name,
                                    "call_site": hex_ea(ea),
                                }));
                            }
                        }
                    }
                    xref = item.next_from();
                }
                let next = db.insn_at(ea).and_then(|i| {
                    let len = i.len() as u64;
                    if len > 0 {
                        ea.checked_add(len)
                    } else {
                        None
                    }
                }).or_else(|| db.next_head_with(ea, end_ea));
                current_ea = next.filter(|n| *n > ea);
            }
            Ok((
                json!({
                    "function": {
                        "address": hex_ea(self_start),
                        "name": func.name().unwrap_or_else(|| format!("sub_{self_start:x}")),
                    },
                    "callees": callees,
                    "truncated": truncated,
                }),
                false,
            ))
        }
        "get_bytes" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let size = args.get("size").and_then(Value::as_u64).unwrap_or(0) as usize;
            let bytes = db.get_bytes(addr, size);
            let mut hex = String::with_capacity(bytes.len() * 2);
            for byte in &bytes {
                use std::fmt::Write;
                let _ = write!(hex, "{byte:02x}");
            }
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "requested": size,
                    "length": bytes.len(),
                    "truncated": bytes.len() < size,
                    "hex": hex,
                    "bytes": bytes,
                }),
                false,
            ))
        }
        "find_bytes" => {
            let db = req_db(state)?;
            let pattern = parse_byte_pattern(req_str(args, "pattern")?)?;
            let start_ea = optional_ea(args, "start_address")?;
            let end_ea = optional_ea(args, "end_address")?;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(64) as usize;
            let mut matches = Vec::new();
            let mut truncated = false;
            const CHUNK: usize = 65536;
            let overlap = pattern.len().saturating_sub(1);
            for (_, seg) in db.segments() {
                let mut cur = start_ea.map_or(seg.start_address(), |s| s.max(seg.start_address()));
                let seg_end = end_ea.map_or(seg.end_address(), |e| e.min(seg.end_address()));
                while cur < seg_end && !truncated {
                    let read_len = ((seg_end - cur) as usize).min(CHUNK);
                    if read_len < pattern.len() {
                        break;
                    }
                    let bytes = db.get_bytes(cur, read_len);
                    if bytes.len() < pattern.len() {
                        break;
                    }
                    for offset in 0..=bytes.len() - pattern.len() {
                        let slice = &bytes[offset..offset + pattern.len()];
                        if pattern
                            .iter()
                            .enumerate()
                            .all(|(i, expected)| expected.is_none_or(|b| slice[i] == b))
                        {
                            if matches.len() >= limit {
                                truncated = true;
                                break;
                            }
                            matches.push(hex_ea(cur + offset as u64));
                        }
                    }
                    if cur + read_len as u64 >= seg_end {
                        break;
                    }
                    let advance = read_len.saturating_sub(overlap).max(1) as u64;
                    cur = cur.saturating_add(advance);
                }
            }
            Ok((json!({"matches": matches, "truncated": truncated}), false))
        }
        "search_text" => {
            let db = req_db(state)?;
            let query = req_str(args, "query")?;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(64) as usize;
            let mut cur = optional_ea(args, "start_address")?.or(Some(0)).unwrap_or(0);
            let mut matches = Vec::new();
            let mut truncated = false;
            while let Some(found) = db.find_text(cur, query) {
                if matches.len() >= limit {
                    truncated = true;
                    break;
                }
                matches.push(json!({
                    "address": hex_ea(found),
                    "disasm_line": db.disasm_line(found),
                }));
                let next = db
                    .find_defined(found)
                    .filter(|n| *n > found)
                    .or_else(|| found.checked_add(1));
                let Some(next_addr) = next else {
                    break;
                };
                cur = next_addr;
            }
            Ok((json!({"query": query, "matches": matches, "truncated": truncated}), false))
        }
        "local_types" => {
            let db = req_db(state)?;
            let filter_lower = opt_str(args, "filter").map(str::to_lowercase);
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let ordinal_limit = db.udt_ordinal_limit();
            let mut total = 0usize;
            let mut types = Vec::new();
            for ordinal in 1..=ordinal_limit {
                let Some(info) = db.local_type_info(ordinal) else {
                    continue;
                };
                if let Some(ref f) = filter_lower {
                    if !info.name.to_lowercase().contains(f)
                        && !info.decl.to_lowercase().contains(f)
                    {
                        continue;
                    }
                }
                total += 1;
                if total <= offset || types.len() >= limit {
                    continue;
                }
                types.push(json!({
                    "ordinal": info.ordinal,
                    "name": info.name,
                    "kind": info.kind,
                    "decl": info.decl,
                }));
            }
            let end = offset.saturating_add(types.len());
            Ok((
                json!({
                    "total": total,
                    "offset": offset,
                    "types": types,
                    "truncated": end < total,
                    "next_offset": if end < total { Some(end) } else { None },
                }),
                false,
            ))
        }
        "struct_info" => {
            let db = req_db(state)?;
            let ordinal = if let Some(ord) = args.get("ordinal").and_then(Value::as_u64) {
                ord as u32
            } else {
                let name = req_str(args, "name")?;
                let limit = db.udt_ordinal_limit();
                let mut found = None;
                for ord in 1..=limit {
                    if let Some(info) = db.udt_info(ord) {
                        if info.name == name {
                            found = Some(ord);
                            break;
                        }
                    }
                }
                found.ok_or_else(|| HostError::target(format!("Struct '{name}' not found")))?
            };
            let info = db
                .udt_info(ordinal)
                .ok_or_else(|| HostError::target(format!("Struct ordinal {ordinal} not found")))?;
            let mut members = Vec::new();
            for index in 0..info.member_count.min(1024) {
                if let Some(member) = db.udt_member(ordinal, index) {
                    members.push(json!({
                        "name": member.name,
                        "type": member.type_name,
                        "offset_bits": member.offset_bits,
                        "size_bits": member.size_bits,
                        "is_bitfield": member.is_bitfield,
                    }));
                }
            }
            Ok((
                json!({
                    "ordinal": info.ordinal,
                    "name": info.name,
                    "size": info.size,
                    "is_union": info.is_union,
                    "member_count": info.member_count,
                    "truncated": info.member_count > 1024,
                    "members": members,
                }),
                false,
            ))
        }
        "get_comment" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let func_cmt = db.get_func_cmt(addr);
            let func_repeatable_cmt = db.get_func_cmt_with(addr, true);
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "comment": db.get_cmt(addr),
                    "repeatable_comment": db.get_cmt_with(addr, true),
                    "function_comment": func_cmt,
                    "function_repeatable_comment": func_repeatable_cmt,
                }),
                false,
            ))
        }
        "rename" => {
            let db = req_db(state)?;
            let addr = resolve_address_target(db, args, "current_name")?;
            let old_name = db
                .function_at(addr)
                .filter(|f| f.start_address() == addr)
                .and_then(|f| f.name())
                .or_else(|| {
                    db.names()
                        .get_closest_by_address(addr)
                        .filter(|n| n.address() == addr)
                        .map(|n| n.name().to_string())
                });
            let new_name = req_str(args, "new_name")?;
            db.set_name(addr, new_name)
                .map_err(|e| HostError::target(format!("rename failed: {e}")))?;
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "previous_name": old_name,
                    "name": new_name,
                }),
                false,
            ))
        }
        "set_comment" => {
            let db = req_db(state)?;
            let addr = parse_ea(args, "address")?;
            let comment = req_str(args, "comment")?;
            let repeatable = args
                .get("repeatable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let function_comment = args
                .get("function_comment")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if function_comment {
                if comment.is_empty() {
                    db.remove_func_cmt_with(addr, repeatable)
                        .map_err(|e| HostError::target(format!("remove_func_cmt failed: {e}")))?;
                } else {
                    db.set_func_cmt_with(addr, comment, repeatable)
                        .map_err(|e| HostError::target(format!("set_func_cmt failed: {e}")))?;
                }
            } else if comment.is_empty() {
                db.remove_cmt_with(addr, repeatable)
                    .map_err(|e| HostError::target(format!("remove_cmt failed: {e}")))?;
            } else {
                db.set_cmt_with(addr, comment, repeatable)
                    .map_err(|e| HostError::target(format!("set_cmt failed: {e}")))?;
            }
            Ok((
                json!({
                    "address": hex_ea(addr),
                    "comment": comment,
                    "repeatable": repeatable,
                    "function_comment": function_comment,
                }),
                false,
            ))
        }
        "set_type" => {
            let db = req_db(state)?;
            let addr = resolve_address_target(db, args, "name")?;
            let decl = req_str(args, "decl")?;
            let applied = db.apply_decl_type(addr, decl, true, false, false);
            if !applied {
                return Err(HostError::target(format!(
                    "Failed to apply C type declaration at {}",
                    hex_ea(addr)
                )));
            }
            Ok((json!({"address": hex_ea(addr), "decl": decl, "applied": true}), false))
        }
        "declare_type" => {
            let db = req_db(state)?;
            let decl = req_str(args, "decl")?;
            let replace = args
                .get("replace")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let result = db.declare_type(decl, true, replace);
            if result.code != 0 {
                return Err(HostError::target(format!(
                    "declare_type failed with code {} for '{}'",
                    result.code, decl
                )));
            }
            Ok((
                json!({
                    "name": result.name,
                    "kind": result.kind,
                    "decl": result.decl,
                }),
                false,
            ))
        }
        other => Err(HostError::unsupported(format!(
            "Unsupported IDA host operation '{other}'"
        ))),
    }
}
