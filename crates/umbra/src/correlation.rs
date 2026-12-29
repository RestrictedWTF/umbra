use crate::session::SessionManager;
use common::{DebugError, Result};
use models::Address;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use static_backends::identity::{
    compare_file_to_file, compare_file_to_ida, compare_file_to_live_elf, compare_file_to_live_pe,
    compare_file_to_pdb, correlate_rva, extract_file_identity, file_offset_to_rva,
    parse_gnu_build_id_from_note_bytes, parse_live_elf_header, parse_live_pe_debug_directory,
    parse_live_pe_header, parse_rsds_codeview, ComparisonResult, FileIdentity, IdentityCheck,
    LiveCodeView, LiveModuleHints, Verdict,
};
use static_backends::StaticManager;
use std::path::Path;

const MAX_HEADER_PROBE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LiveBackend {
    Dbgeng,
    X64dbg,
    Lldb,
    Gdb,
    Frida,
}

impl LiveBackend {
    fn as_str(self) -> &'static str {
        match self {
            Self::Dbgeng => "dbgeng",
            Self::X64dbg => "x64dbg",
            Self::Lldb => "lldb",
            Self::Gdb => "gdb",
            Self::Frida => "frida",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CorrelateAddressBasis {
    FileOffset,
    Rva,
    ImageVa,
    LiveVa,
    IdaEa,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyIdentityArgs {
    pub path: String,
    #[serde(default)]
    pub compare_path: Option<String>,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub ida_session_id: Option<String>,
    #[serde(default)]
    pub live_backend: Option<LiveBackend>,
    #[serde(default)]
    pub live_session_id: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub module_base: Option<Address>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorrelateAddressArgs {
    pub path: String,
    pub address: Address,
    pub from: CorrelateAddressBasis,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub ida_session_id: Option<String>,
    #[serde(default)]
    pub live_backend: Option<LiveBackend>,
    #[serde(default)]
    pub live_session_id: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub module_base: Option<Address>,
    #[serde(default)]
    pub allow_unverified: bool,
}

fn non_empty_opt(val: &Option<String>, label: &str) -> Result<Option<String>> {
    match val {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err(DebugError::InvalidParameter {
                    message: format!("{label} must not be empty when provided"),
                })
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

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

fn path_basename(raw: &str) -> String {
    raw.rsplit(['\\', '/']).next().unwrap_or(raw).to_string()
}

fn path_stem(raw: &str) -> String {
    let base = path_basename(raw);
    Path::new(&base)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&base)
        .to_string()
}

fn normalize_path_key(raw: &str) -> String {
    let replaced = raw.trim().replace('/', "\\");
    replaced.to_ascii_lowercase()
}

fn basename_from_opt(path: &Option<String>, fallback: Option<&str>) -> Option<String> {
    if let Some(p) = path.as_deref() {
        let base = path_basename(p);
        if !base.is_empty() {
            return Some(base);
        }
    }
    fallback.map(str::to_string)
}

fn parse_byte_array(val: Option<&Value>) -> Option<Vec<u8>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let byte = item.as_u64()?;
        out.push(u8::try_from(byte).ok()?);
    }
    Some(out)
}

async fn list_live_modules(
    session_manager: &SessionManager,
    frida_manager: &frida::FridaManager,
    backend: LiveBackend,
    session_id: &str,
) -> Result<Vec<LiveModuleHints>> {
    match backend {
        LiveBackend::Dbgeng => {
            let listed = session_manager.list_modules(session_id).await?;
            Ok(listed
                .modules
                .into_iter()
                .map(|m| LiveModuleHints {
                    name: if m.name.is_empty() {
                        basename_from_opt(&Some(m.image_name.clone()), None)
                    } else {
                        Some(m.name)
                    },
                    path: if m.image_name.is_empty() {
                        None
                    } else {
                        Some(m.image_name)
                    },
                    base_address: m.base_address,
                    size: m.size,
                    timestamp: m.timestamp,
                    checksum: m.checksum,
                })
                .collect())
        }
        LiveBackend::X64dbg => {
            let val = session_manager
                .backends
                .call("x64dbg", "list_modules", Some(session_id), json!({}))
                .await?;
            let items = val
                .get("modules")
                .and_then(Value::as_array)
                .ok_or_else(|| DebugError::Target {
                    message: "x64dbg list_modules omitted modules array".into(),
                })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(base) = item.get("base").and_then(parse_u64_addr) else {
                    continue;
                };
                let path = item.get("path").and_then(Value::as_str).map(str::to_string);
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| basename_from_opt(&path, None));
                out.push(LiveModuleHints {
                    name,
                    path,
                    base_address: base,
                    size: item.get("size").and_then(parse_u64_addr),
                    timestamp: None,
                    checksum: None,
                });
            }
            Ok(out)
        }
        LiveBackend::Frida => {
            let val = frida_manager
                .call("modules", Some(session_id), json!({"limit": 500}))
                .await?;
            let items = val
                .get("modules")
                .and_then(Value::as_array)
                .ok_or_else(|| DebugError::Target {
                    message: "Frida modules omitted modules array".into(),
                })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(base) = item.get("base").and_then(parse_u64_addr) else {
                    continue;
                };
                let path = item.get("path").and_then(Value::as_str).map(str::to_string);
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| basename_from_opt(&path, None));
                out.push(LiveModuleHints {
                    name,
                    path,
                    base_address: base,
                    size: item.get("size").and_then(parse_u64_addr),
                    timestamp: None,
                    checksum: None,
                });
            }
            Ok(out)
        }
        LiveBackend::Lldb => {
            let val = session_manager
                .backends
                .call("lldb", "list_modules", Some(session_id), json!({}))
                .await?;
            let items = val
                .get("modules")
                .and_then(Value::as_array)
                .ok_or_else(|| DebugError::Target {
                    message: "LLDB list_modules omitted modules array".into(),
                })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let path = item.get("path").and_then(Value::as_str).map(str::to_string);
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| basename_from_opt(&path, None));
                let (base, size) =
                    if let Some(range) = item.get("addressRange").and_then(Value::as_str) {
                        let mut parts = range.split('-');
                        let start = parts.next().and_then(|s| parse_u64_addr(&json!(s)));
                        let end = parts.next().and_then(|s| parse_u64_addr(&json!(s)));
                        let sz = match (start, end) {
                            (Some(s), Some(e)) if e > s => Some(e - s),
                            _ => None,
                        };
                        (start, sz)
                    } else {
                        (
                            item.get("base")
                                .or_else(|| item.get("baseAddress"))
                                .and_then(parse_u64_addr),
                            item.get("size").and_then(parse_u64_addr),
                        )
                    };
                if let Some(base_address) = base {
                    out.push(LiveModuleHints {
                        name,
                        path,
                        base_address,
                        size,
                        timestamp: None,
                        checksum: None,
                    });
                }
            }
            Ok(out)
        }
        LiveBackend::Gdb => {
            let val = session_manager
                .backends
                .call("gdb", "list_modules", Some(session_id), json!({}))
                .await?;
            let items = val
                .get("shared_libraries")
                .and_then(Value::as_array)
                .ok_or_else(|| DebugError::Target {
                    message: "GDB list_modules omitted shared_libraries array".into(),
                })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let path = item
                    .get("target-name")
                    .or_else(|| item.get("host-name"))
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let name = basename_from_opt(&path, None);
                let (base, size) = if let Some(first_range) = item
                    .get("ranges")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                {
                    let from = first_range.get("from").and_then(parse_u64_addr);
                    let to = first_range.get("to").and_then(parse_u64_addr);
                    let sz = match (from, to) {
                        (Some(f), Some(t)) if t > f => Some(t - f),
                        _ => None,
                    };
                    (from, sz)
                } else {
                    let from = item.get("from").and_then(parse_u64_addr);
                    let to = item.get("to").and_then(parse_u64_addr);
                    let sz = match (from, to) {
                        (Some(f), Some(t)) if t > f => Some(t - f),
                        _ => None,
                    };
                    (from, sz)
                };
                if let Some(base_address) = base {
                    out.push(LiveModuleHints {
                        name,
                        path,
                        base_address,
                        size,
                        timestamp: None,
                        checksum: None,
                    });
                }
            }
            Ok(out)
        }
    }
}

async fn read_live_memory(
    session_manager: &SessionManager,
    frida_manager: &frida::FridaManager,
    backend: LiveBackend,
    session_id: &str,
    address: u64,
    size: usize,
) -> Result<Vec<u8>> {
    match backend {
        LiveBackend::Dbgeng => {
            let clamped = u32::try_from(size.min(MAX_HEADER_PROBE_BYTES)).unwrap_or(4096);
            let region = session_manager
                .read_memory(session_id, address, clamped)
                .await?;
            Ok(region.data)
        }
        LiveBackend::X64dbg => {
            let val = session_manager
                .backends
                .call(
                    "x64dbg",
                    "read_memory",
                    Some(session_id),
                    json!({"address": format!("0x{address:x}"), "size": size}),
                )
                .await?;
            parse_byte_array(val.get("data")).ok_or_else(|| DebugError::Target {
                message: "x64dbg read_memory did not return byte array data".into(),
            })
        }
        LiveBackend::Frida => {
            let val = frida_manager
                .call(
                    "read_bytes",
                    Some(session_id),
                    json!({"address": format!("0x{address:x}"), "size": size}),
                )
                .await?;
            parse_byte_array(val.get("data")).ok_or_else(|| DebugError::Target {
                message: "Frida read_bytes did not return byte array data".into(),
            })
        }
        LiveBackend::Lldb => {
            let val = session_manager
                .backends
                .call(
                    "lldb",
                    "read_memory",
                    Some(session_id),
                    json!({"address": format!("0x{address:x}"), "size": size}),
                )
                .await?;
            parse_byte_array(val.get("data")).ok_or_else(|| DebugError::Target {
                message: "LLDB read_memory did not return byte array data".into(),
            })
        }
        LiveBackend::Gdb => {
            let val = session_manager
                .backends
                .call(
                    "gdb",
                    "read_memory",
                    Some(session_id),
                    json!({"address": format!("0x{address:x}"), "size": size}),
                )
                .await?;
            let segments = val
                .get("segments")
                .and_then(Value::as_array)
                .ok_or_else(|| DebugError::Target {
                    message: "GDB read_memory omitted segments".into(),
                })?;
            let mut best = Vec::new();
            let mut cursor = address;
            for seg in segments {
                let Some(seg_addr) = seg.get("address").and_then(parse_u64_addr) else {
                    continue;
                };
                if seg_addr != cursor {
                    if best.is_empty() && seg_addr == address {
                    } else {
                        break;
                    }
                }
                if let Some(bytes) = parse_byte_array(seg.get("data")) {
                    cursor = seg_addr.saturating_add(bytes.len() as u64);
                    best.extend(bytes);
                }
            }
            Ok(best)
        }
    }
}

pub(crate) fn select_live_module(
    modules: &[LiveModuleHints],
    primary_path: &str,
    module_filter: Option<&str>,
    module_base: Option<u64>,
) -> Result<LiveModuleHints> {
    if let Some(base) = module_base {
        if let Some(found) = modules.iter().find(|m| m.base_address == base) {
            return Ok(found.clone());
        }
        return Ok(LiveModuleHints {
            name: module_filter.map(str::to_string),
            path: None,
            base_address: base,
            size: None,
            timestamp: None,
            checksum: None,
        });
    }

    let query = module_filter.unwrap_or(primary_path);
    let query_norm = normalize_path_key(query);
    let query_base = path_basename(query).to_ascii_lowercase();
    let query_stem = path_stem(query).to_ascii_lowercase();

    let exact_path: Vec<&LiveModuleHints> = modules
        .iter()
        .filter(|m| {
            m.path
                .as_deref()
                .is_some_and(|p| normalize_path_key(p) == query_norm)
        })
        .collect();
    if exact_path.len() == 1 {
        return Ok(exact_path[0].clone());
    }
    if exact_path.len() > 1 {
        let candidates: Vec<Value> = exact_path
            .iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "path": m.path,
                    "base": format!("0x{:x}", m.base_address)
                })
            })
            .collect();
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Multiple loaded modules match '{}'; supply module_base explicitly: {}",
                query,
                json!(candidates)
            ),
        });
    }

    let name_matches: Vec<&LiveModuleHints> = modules
        .iter()
        .filter(|m| {
            let mod_name = m.name.as_deref().map(str::to_ascii_lowercase);
            let mod_base = m
                .path
                .as_deref()
                .map(|p| path_basename(p).to_ascii_lowercase());
            let mod_stem = m.path.as_deref().map(|p| path_stem(p).to_ascii_lowercase());
            let name_stem = m.name.as_deref().map(|n| path_stem(n).to_ascii_lowercase());
            mod_name.as_deref() == Some(query_base.as_str())
                || mod_base.as_deref() == Some(query_base.as_str())
                || mod_stem.as_deref() == Some(query_stem.as_str())
                || name_stem.as_deref() == Some(query_stem.as_str())
        })
        .collect();

    if name_matches.len() == 1 {
        return Ok(name_matches[0].clone());
    }
    if name_matches.len() > 1 {
        let candidates: Vec<Value> = name_matches
            .iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "path": m.path,
                    "base": format!("0x{:x}", m.base_address)
                })
            })
            .collect();
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Ambiguous live module match for '{}'; supply full module path or module_base: {}",
                query,
                json!(candidates)
            ),
        });
    }

    let sample: Vec<Value> = modules
        .iter()
        .take(12)
        .map(|m| {
            json!({
                "name": m.name,
                "path": m.path,
                "base": format!("0x{:x}", m.base_address)
            })
        })
        .collect();
    Err(DebugError::InvalidParameter {
        message: format!(
            "No loaded module matched '{}'; pass module or module_base explicitly. Sample loaded modules: {}",
            query,
            json!(sample)
        ),
    })
}

async fn read_live_header_bytes(
    session_manager: &SessionManager,
    frida_manager: &frida::FridaManager,
    backend: LiveBackend,
    session_id: &str,
    base: u64,
) -> Option<Vec<u8>> {
    if let Ok(bytes) = read_live_memory(
        session_manager,
        frida_manager,
        backend,
        session_id,
        base,
        MAX_HEADER_PROBE_BYTES,
    )
    .await
    {
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    read_live_memory(
        session_manager,
        frida_manager,
        backend,
        session_id,
        base,
        1024,
    )
    .await
    .ok()
    .filter(|b| !b.is_empty())
}

fn slice_within_base(buf: &[u8], base: u64, target: u64, len: usize) -> Option<&[u8]> {
    let rel = usize::try_from(target.checked_sub(base)?).ok()?;
    let end = rel.checked_add(len)?;
    buf.get(rel..end)
}

async fn verify_live_target(
    session_manager: &SessionManager,
    frida_manager: &frida::FridaManager,
    primary: &FileIdentity,
    backend: LiveBackend,
    session_id: &str,
    module_filter: Option<&str>,
    module_base: Option<u64>,
) -> Result<(LiveModuleHints, ComparisonResult)> {
    let modules = if backend == LiveBackend::Gdb && module_base.is_some() {
        list_live_modules(session_manager, frida_manager, backend, session_id)
            .await
            .unwrap_or_default()
    } else {
        list_live_modules(session_manager, frida_manager, backend, session_id).await?
    };
    let hints = select_live_module(&modules, &primary.path, module_filter, module_base)?;
    let hdr_bytes = read_live_header_bytes(
        session_manager,
        frida_manager,
        backend,
        session_id,
        hints.base_address,
    )
    .await;

    let mut result = if primary.pe.is_some() {
        let parsed_hdr = hdr_bytes.as_deref().and_then(parse_live_pe_header);
        let mut live_cv: Option<LiveCodeView> = None;
        if let (Some(ref pe_hdr), Some(ref base_buf)) = (&parsed_hdr, &hdr_bytes) {
            if let (Some(dd_rva), Some(dd_size)) = (pe_hdr.debug_dir_rva, pe_hdr.debug_dir_size) {
                let capped_dir_size = usize::try_from(dd_size)
                    .unwrap_or(MAX_HEADER_PROBE_BYTES)
                    .min(MAX_HEADER_PROBE_BYTES);
                if capped_dir_size >= 28 {
                    let dd_addr = hints.base_address.saturating_add(u64::from(dd_rva));
                    let dir_owned;
                    let dir_slice = if let Some(s) =
                        slice_within_base(base_buf, hints.base_address, dd_addr, capped_dir_size)
                    {
                        Some(s)
                    } else if let Ok(bytes) = read_live_memory(
                        session_manager,
                        frida_manager,
                        backend,
                        session_id,
                        dd_addr,
                        capped_dir_size,
                    )
                    .await
                    {
                        dir_owned = bytes;
                        Some(dir_owned.as_slice())
                    } else {
                        None
                    };
                    if let Some(dir_bytes) = dir_slice {
                        for (_, cv_rva, cv_size) in parse_live_pe_debug_directory(dir_bytes) {
                            let capped_cv = usize::try_from(cv_size)
                                .unwrap_or(MAX_HEADER_PROBE_BYTES)
                                .min(MAX_HEADER_PROBE_BYTES);
                            let cv_addr = hints.base_address.saturating_add(u64::from(cv_rva));
                            let cv_owned;
                            let cv_slice = if let Some(s) =
                                slice_within_base(base_buf, hints.base_address, cv_addr, capped_cv)
                            {
                                Some(s)
                            } else if let Ok(bytes) = read_live_memory(
                                session_manager,
                                frida_manager,
                                backend,
                                session_id,
                                cv_addr,
                                capped_cv,
                            )
                            .await
                            {
                                cv_owned = bytes;
                                Some(cv_owned.as_slice())
                            } else {
                                None
                            };
                            if let Some(cv_bytes) = cv_slice {
                                if let Some(cv) = parse_rsds_codeview(cv_bytes) {
                                    live_cv = Some(cv);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        compare_file_to_live_pe(primary, parsed_hdr.as_ref(), live_cv.as_ref(), &hints)
    } else if primary.elf.is_some() {
        let parsed = hdr_bytes.as_deref().and_then(parse_live_elf_header);
        let (live_hdr, note_ranges) = match parsed {
            Some((h, notes)) => (Some(h), notes),
            None => (None, Vec::new()),
        };
        let mut live_build_id = None;
        if let (Some(ref hdr), Some(ref base_buf)) = (&live_hdr, &hdr_bytes) {
            let load_bias = hints.base_address.wrapping_sub(primary.image_base);
            for note in note_ranges {
                let capped = usize::try_from(note.memsz)
                    .unwrap_or(MAX_HEADER_PROBE_BYTES)
                    .min(MAX_HEADER_PROBE_BYTES);
                if capped < 12 {
                    continue;
                }
                let note_va = load_bias.wrapping_add(note.vaddr);
                let owned;
                let slice = if let Some(s) =
                    slice_within_base(base_buf, hints.base_address, note_va, capped)
                {
                    Some(s)
                } else if let Ok(bytes) = read_live_memory(
                    session_manager,
                    frida_manager,
                    backend,
                    session_id,
                    note_va,
                    capped,
                )
                .await
                {
                    owned = bytes;
                    Some(owned.as_slice())
                } else {
                    None
                };
                if let Some(bytes) = slice {
                    if let Some(found) =
                        parse_gnu_build_id_from_note_bytes(bytes, hdr.little_endian)
                    {
                        live_build_id = Some(found);
                        break;
                    }
                }
            }
        }
        compare_file_to_live_elf(primary, live_hdr.as_ref(), live_build_id.as_deref(), &hints)
    } else {
        ComparisonResult {
            verdict: Verdict::Unverified,
            summary: format!(
                "Live module header verification is not implemented for format '{}'",
                primary.format
            ),
            checks: Vec::<IdentityCheck>::new(),
            provenance: json!({
                "kind": "live_unsupported_format",
                "format": primary.format,
                "base_address": format!("0x{:x}", hints.base_address),
            }),
        }
    };

    if let Value::Object(ref mut map) = result.provenance {
        map.insert("backend".into(), json!(backend.as_str()));
        map.insert("session_id".into(), json!(session_id));
    }
    Ok((hints, result))
}

fn aggregate_verdict<'a, I>(verdicts: I) -> Verdict
where
    I: IntoIterator<Item = &'a ComparisonResult>,
{
    let mut saw_unverified = false;
    for res in verdicts {
        match res.verdict {
            Verdict::Mismatch => return Verdict::Mismatch,
            Verdict::Unverified => saw_unverified = true,
            Verdict::Verified => {}
        }
    }
    if saw_unverified {
        Verdict::Unverified
    } else {
        Verdict::Verified
    }
}

fn validate_live_pair(
    backend: Option<LiveBackend>,
    session_id: &Option<String>,
) -> Result<Option<(LiveBackend, String)>> {
    match (backend, session_id.as_ref()) {
        (Some(b), Some(s)) => Ok(Some((b, s.clone()))),
        (None, None) => Ok(None),
        _ => Err(DebugError::InvalidParameter {
            message: "live_backend and live_session_id must be supplied together".into(),
        }),
    }
}

pub async fn verify_identity(
    session_manager: &SessionManager,
    static_manager: &StaticManager,
    frida_manager: &frida::FridaManager,
    arguments: Value,
) -> Result<Value> {
    let args: VerifyIdentityArgs = serde_json::from_value(arguments)?;
    let compare_path = non_empty_opt(&args.compare_path, "compare_path")?;
    let pdb_path = non_empty_opt(&args.pdb_path, "pdb_path")?;
    let ida_session_id = non_empty_opt(&args.ida_session_id, "ida_session_id")?;
    let live_session_id = non_empty_opt(&args.live_session_id, "live_session_id")?;
    let module_filter = non_empty_opt(&args.module, "module")?;
    let live_pair = validate_live_pair(args.live_backend, &live_session_id)?;

    if live_pair.is_none() && (module_filter.is_some() || args.module_base.is_some()) {
        return Err(DebugError::InvalidParameter {
            message: "module and module_base require live_backend and live_session_id".into(),
        });
    }
    if compare_path.is_none()
        && pdb_path.is_none()
        && ida_session_id.is_none()
        && live_pair.is_none()
    {
        return Err(DebugError::InvalidParameter {
            message:
                "verify_identity requires at least one comparison target: compare_path, pdb_path, ida_session_id, or live_backend + live_session_id"
                    .into(),
        });
    }

    let path = args.path.clone();
    let (primary, _) = tokio::task::spawn_blocking(move || extract_file_identity(&path))
        .await
        .map_err(|e| DebugError::Com {
            message: format!("Identity extraction task panicked: {e}"),
        })??;

    let mut comparisons = serde_json::Map::new();
    let mut all_results = Vec::new();

    if let Some(cmp_path) = compare_path {
        let (other, _) = tokio::task::spawn_blocking(move || extract_file_identity(&cmp_path))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("Compare identity task panicked: {e}"),
            })??;
        let cmp = compare_file_to_file(&primary, &other);
        comparisons.insert("file".into(), json!(cmp));
        all_results.push(cmp);
    }

    if let Some(pdb) = pdb_path {
        let pdb_clone = pdb.clone();
        let pdb_info = tokio::task::spawn_blocking(move || symbols::inspect_pdb(&pdb_clone))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("PDB inspect task panicked: {e}"),
            })??;
        let cmp = compare_file_to_pdb(&primary, &pdb_info);
        comparisons.insert("pdb".into(), json!(cmp));
        all_results.push(cmp);
    }

    if let Some(ida_sid) = ida_session_id {
        let ida_meta = static_manager
            .call("ida", "database_info", Some(&ida_sid), json!({}))
            .await?;
        let mut cmp = compare_file_to_ida(&primary, &ida_meta);
        if let Value::Object(ref mut map) = cmp.provenance {
            map.insert("session_id".into(), json!(ida_sid));
        }
        comparisons.insert("ida".into(), json!(cmp));
        all_results.push(cmp);
    }

    let mut resolved_module = Value::Null;
    if let Some((backend, sid)) = live_pair {
        let (hints, cmp) = verify_live_target(
            session_manager,
            frida_manager,
            &primary,
            backend,
            &sid,
            module_filter.as_deref(),
            args.module_base.map(|a| a.0),
        )
        .await?;
        resolved_module = json!({
            "name": hints.name,
            "path": hints.path,
            "base_address": format!("0x{:x}", hints.base_address),
            "size": hints.size,
        });
        comparisons.insert("live".into(), json!(cmp));
        all_results.push(cmp);
    }

    let overall = aggregate_verdict(&all_results);
    Ok(json!({
        "overall_verdict": overall,
        "verified": overall == Verdict::Verified,
        "primary": primary,
        "resolved_module": resolved_module,
        "comparisons": Value::Object(comparisons),
    }))
}

fn format_mismatch_fields(cmp: &ComparisonResult) -> String {
    let fields: Vec<String> = cmp
        .checks
        .iter()
        .filter(|c| !c.matched)
        .map(|c| {
            format!(
                "{} (expected {}, observed {})",
                c.field, c.expected, c.observed
            )
        })
        .collect();
    if fields.is_empty() {
        cmp.summary.clone()
    } else {
        fields.join(", ")
    }
}

pub async fn correlate_address(
    session_manager: &SessionManager,
    static_manager: &StaticManager,
    frida_manager: &frida::FridaManager,
    arguments: Value,
) -> Result<Value> {
    let args: CorrelateAddressArgs = serde_json::from_value(arguments)?;
    let pdb_path = non_empty_opt(&args.pdb_path, "pdb_path")?;
    let ida_session_id = non_empty_opt(&args.ida_session_id, "ida_session_id")?;
    let live_session_id = non_empty_opt(&args.live_session_id, "live_session_id")?;
    let module_filter = non_empty_opt(&args.module, "module")?;
    let live_pair = validate_live_pair(args.live_backend, &live_session_id)?;

    if live_pair.is_none() && module_filter.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "module requires live_backend and live_session_id".into(),
        });
    }
    if args.from == CorrelateAddressBasis::LiveVa
        && live_pair.is_none()
        && args.module_base.is_none()
    {
        return Err(DebugError::InvalidParameter {
            message: "from='live_va' requires live_backend + live_session_id or module_base".into(),
        });
    }
    if args.from == CorrelateAddressBasis::IdaEa && ida_session_id.is_none() {
        return Err(DebugError::InvalidParameter {
            message: "from='ida_ea' requires ida_session_id".into(),
        });
    }

    let path = args.path.clone();
    let (primary, layout) = tokio::task::spawn_blocking(move || extract_file_identity(&path))
        .await
        .map_err(|e| DebugError::Com {
            message: format!("Identity extraction task panicked: {e}"),
        })??;

    let mut comparisons = serde_json::Map::new();
    let mut named_results: Vec<(&'static str, ComparisonResult)> = Vec::new();
    let mut ida_image_base: Option<u64> = None;
    let mut live_base: Option<u64> = args.module_base.map(|a| a.0);
    let mut resolved_module = Value::Null;

    if let Some(ref pdb) = pdb_path {
        let pdb_clone = pdb.clone();
        let pdb_info = tokio::task::spawn_blocking(move || symbols::inspect_pdb(&pdb_clone))
            .await
            .map_err(|e| DebugError::Com {
                message: format!("PDB inspect task panicked: {e}"),
            })??;
        let cmp = compare_file_to_pdb(&primary, &pdb_info);
        comparisons.insert("pdb".into(), json!(cmp));
        named_results.push(("pdb", cmp));
    }

    if let Some(ref ida_sid) = ida_session_id {
        let ida_meta = static_manager
            .call("ida", "database_info", Some(ida_sid), json!({}))
            .await?;
        ida_image_base = ida_meta.get("image_base").and_then(parse_u64_addr);
        if args.from == CorrelateAddressBasis::IdaEa && ida_image_base.is_none() {
            return Err(DebugError::InvalidParameter {
                message:
                    "IDA session metadata did not provide a valid image_base for from='ida_ea'"
                        .into(),
            });
        }
        let mut cmp = compare_file_to_ida(&primary, &ida_meta);
        if let Value::Object(ref mut map) = cmp.provenance {
            map.insert("session_id".into(), json!(ida_sid));
        }
        comparisons.insert("ida".into(), json!(cmp));
        named_results.push(("ida", cmp));
    }

    if let Some((backend, ref sid)) = live_pair {
        let (hints, cmp) = verify_live_target(
            session_manager,
            frida_manager,
            &primary,
            backend,
            sid,
            module_filter.as_deref(),
            args.module_base.map(|a| a.0),
        )
        .await?;
        live_base = Some(hints.base_address);
        resolved_module = json!({
            "name": hints.name,
            "path": hints.path,
            "base_address": format!("0x{:x}", hints.base_address),
            "size": hints.size,
        });
        comparisons.insert("live".into(), json!(cmp));
        named_results.push(("live", cmp));
    }

    let mismatched: Vec<String> = named_results
        .iter()
        .filter(|(_, cmp)| cmp.verdict == Verdict::Mismatch)
        .map(|(target, cmp)| format!("{target}: {}", format_mismatch_fields(cmp)))
        .collect();
    if !mismatched.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Refusing address correlation due to binary identity mismatch: {}",
                mismatched.join("; ")
            ),
        });
    }

    let unverified: Vec<String> = named_results
        .iter()
        .filter(|(_, cmp)| cmp.verdict == Verdict::Unverified)
        .map(|(target, cmp)| format!("{target}: {}", cmp.summary))
        .collect();
    if named_results.is_empty() && !args.allow_unverified {
        return Err(DebugError::InvalidParameter {
            message: "Refusing unverified address correlation without any verification target (provide pdb_path, ida_session_id, or live_backend + live_session_id, or pass allow_unverified=true)".into(),
        });
    }
    if !unverified.is_empty() && !args.allow_unverified {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "Refusing unverified address correlation (pass allow_unverified=true only if unverified provenance is acceptable): {}",
                unverified.join("; ")
            ),
        });
    }

    let overall = if named_results.is_empty() {
        Verdict::Unverified
    } else {
        aggregate_verdict(named_results.iter().map(|(_, c)| c))
    };
    let mut pdb_symbol = Value::Null;
    let mut provenance_notes = Vec::new();

    let resolved_rva: Option<u64> =
        match args.from {
            CorrelateAddressBasis::FileOffset => {
                file_offset_to_rva(&layout, args.address.0).map(|(rva, _)| rva)
            }
            CorrelateAddressBasis::Rva => Some(args.address.0),
            CorrelateAddressBasis::ImageVa => Some(
                args.address
                    .0
                    .checked_sub(layout.image_base)
                    .ok_or_else(|| DebugError::InvalidParameter {
                        message: format!(
                            "image_va 0x{:x} is below binary image_base 0x{:x}",
                            args.address.0, layout.image_base
                        ),
                    })?,
            ),
            CorrelateAddressBasis::LiveVa => {
                let base = live_base.ok_or_else(|| DebugError::InvalidParameter {
                    message: "No live module base address resolved for from='live_va'".into(),
                })?;
                Some(args.address.0.checked_sub(base).ok_or_else(|| {
                    DebugError::InvalidParameter {
                        message: format!(
                            "live_va 0x{:x} is below resolved live module base 0x{:x}",
                            args.address.0, base
                        ),
                    }
                })?)
            }
            CorrelateAddressBasis::IdaEa => {
                let base = ida_image_base.ok_or_else(|| DebugError::InvalidParameter {
                    message: "IDA session did not report image_base for from='ida_ea'".into(),
                })?;
                Some(args.address.0.checked_sub(base).ok_or_else(|| {
                    DebugError::InvalidParameter {
                        message: format!(
                            "ida_ea 0x{:x} is below IDA image_base 0x{:x}",
                            args.address.0, base
                        ),
                    }
                })?)
            }
        };

    let coordinates = if let Some(rva) = resolved_rva {
        if let Some(ref pdb) = pdb_path {
            let pdb_clone = pdb.clone();
            match tokio::task::spawn_blocking(move || {
                symbols::symbol_at_rva_in_pdb(&pdb_clone, rva)
            })
            .await
            {
                Ok(Ok(sym)) => pdb_symbol = sym,
                Ok(Err(e)) => provenance_notes.push(format!("pdb_symbol_miss: {e}")),
                Err(e) => provenance_notes.push(format!("pdb_symbol_panic: {e}")),
            }
        }
        correlate_rva(&layout, rva, live_base, ida_image_base)
    } else {
        let region = if args.address.0 < primary.size_bytes as u64
            && args.address.0 >= layout.last_section_file_end
        {
            "overlay"
        } else {
            "unmapped"
        };
        json!({
            "mapped": false,
            "region": region,
            "section": Value::Null,
            "rva": Value::Null,
            "file_offset": format!("0x{:x}", args.address.0),
            "image_va": Value::Null,
            "runtime_va": Value::Null,
            "live_va": Value::Null,
            "ida_ea": Value::Null,
            "unbacked_in_file": false
        })
    };

    Ok(json!({
        "overall_verdict": overall,
        "verified": overall == Verdict::Verified,
        "allow_unverified": args.allow_unverified,
        "primary": primary,
        "resolved_module": resolved_module,
        "ida_image_base": ida_image_base.map(|b| format!("0x{b:x}")),
        "comparisons": Value::Object(comparisons),
        "coordinates": coordinates,
        "pdb_symbol": pdb_symbol,
        "notes": provenance_notes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_modules() -> Vec<LiveModuleHints> {
        vec![
            LiveModuleHints {
                name: Some("probe_pdb.exe".into()),
                path: Some(r"C:\Temp\a\probe_pdb.exe".into()),
                base_address: 0x7ff7_1000_0000,
                size: Some(0x2000),
                timestamp: None,
                checksum: None,
            },
            LiveModuleHints {
                name: Some("plugin.dll".into()),
                path: Some(r"C:\Temp\a\plugin.dll".into()),
                base_address: 0x7ff7_2000_0000,
                size: Some(0x1000),
                timestamp: None,
                checksum: None,
            },
            LiveModuleHints {
                name: Some("plugin.dll".into()),
                path: Some(r"C:\Temp\b\plugin.dll".into()),
                base_address: 0x7ff7_3000_0000,
                size: Some(0x1000),
                timestamp: None,
                checksum: None,
            },
        ]
    }

    #[test]
    fn select_live_module_handles_exact_ambiguous_base_and_missing() {
        let mods = sample_modules();

        let exact = select_live_module(&mods, r"C:\Temp\a\probe_pdb.exe", None, None).unwrap();
        assert_eq!(exact.base_address, 0x7ff7_1000_0000);

        let by_stem = select_live_module(&mods, r"C:\Other\probe_pdb.exe", None, None).unwrap();
        assert_eq!(by_stem.base_address, 0x7ff7_1000_0000);

        let by_full = select_live_module(&mods, r"C:/Temp/b/plugin.dll", None, None).unwrap();
        assert_eq!(by_full.base_address, 0x7ff7_3000_0000);

        let ambig = select_live_module(&mods, r"C:\Temp\a\probe_pdb.exe", Some("plugin.dll"), None)
            .unwrap_err();
        assert!(ambig.to_string().contains("0x7ff720000000"));
        assert!(ambig.to_string().contains("0x7ff730000000"));

        let by_base = select_live_module(
            &mods,
            r"C:\Temp\a\probe_pdb.exe",
            None,
            Some(0x7ff7_3000_0000),
        )
        .unwrap();
        assert_eq!(by_base.path.as_deref(), Some(r"C:\Temp\b\plugin.dll"));

        let synthetic_base = select_live_module(
            &mods,
            r"C:\Temp\a\probe_pdb.exe",
            Some("main.elf"),
            Some(0x400000),
        )
        .unwrap();
        assert_eq!(synthetic_base.base_address, 0x400000);
        assert_eq!(synthetic_base.name.as_deref(), Some("main.elf"));

        let missing = select_live_module(&mods, r"C:\Temp\nope.exe", None, None).unwrap_err();
        assert!(missing.to_string().contains("No loaded module matched"));
    }
}
