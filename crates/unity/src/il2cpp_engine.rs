use crate::catalogue::{
    Il2CppAssembliesArgs, Il2CppCloseArgs, Il2CppDisassembleMethodArgs, Il2CppExportArgs,
    Il2CppInspectArgs, Il2CppMethodAtArgs, Il2CppMethodsArgs, Il2CppOpenArgs, Il2CppStringsArgs,
    Il2CppTypeLayoutArgs, Il2CppTypesArgs, MAX_QUERY_LIMIT,
};
use crate::il2cpp_binary::{
    decode_type_name, disassemble_resolved_method, resolve_binary_metadata, sanitize_c_ident,
    DisassemblyOptions, LoadedBinary, ResolvedImageData,
};
use crate::il2cpp_meta::ParsedMetadata;
use crate::simd::{contains_bytes, FoldMatcher, SimdBackend};
use common::{DebugError, Result};
use models::Address;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

const MAX_SESSIONS: usize = 8;
const MAX_DISASM_BYTES: usize = 8192;
const MAX_DISASM_INSNS: usize = 1000;

pub struct Il2CppSession {
    pub id: String,
    pub binary: LoadedBinary,
    pub meta: ParsedMetadata,
    pub resolved: ResolvedImageData,
    pub simd: SimdBackend,
}

pub struct ExportScope<'a> {
    pub assembly: Option<&'a str>,
    pub namespace: Option<&'a str>,
    pub types: Option<&'a [String]>,
    pub method_query: Option<&'a str>,
    pub method_indices: Option<&'a [u32]>,
    pub max_types: usize,
    pub max_methods: usize,
}

#[derive(Clone, Debug)]
pub struct ExportedTypeSpec {
    pub type_index: usize,
    pub full_name: String,
    pub c_name: String,
    pub c_struct: String,
}

#[derive(Clone, Debug)]
pub struct ExportedMethodSpec {
    pub method_index: usize,
    pub full_name: String,
    pub c_name: String,
    pub c_signature: String,
    pub signature: String,
    pub rva: u64,
    pub va: u64,
    pub token: u32,
    pub comment: String,
}

impl Il2CppSession {
    pub fn format_method_sig(&self, method_idx: usize) -> (String, String, String, String) {
        let Some(md) = self.meta.methods.get(method_idx) else {
            return (String::new(), String::new(), String::new(), String::new());
        };
        let owner = if md.declaring_type >= 0 {
            self.meta.type_full_name(md.declaring_type as usize)
        } else {
            String::new()
        };
        let mname = self.meta.name_at(md.name_index);
        let full_name = if owner.is_empty() {
            mname.to_string()
        } else {
            format!("{owner}::{mname}")
        };
        let c_name = sanitize_c_ident(&full_name);
        let (ret_cs, ret_c) = decode_type_name(
            &self.binary,
            &self.meta,
            &self.resolved.type_ptrs,
            md.return_type,
            0,
        );
        let mut cs_params = Vec::with_capacity(md.parameter_count as usize + 1);
        let mut c_params = Vec::with_capacity(md.parameter_count as usize + 2);
        if !md.is_static() && md.declaring_type >= 0 {
            let owner_c = format!("{}_o*", sanitize_c_ident(&owner));
            c_params.push(format!("{owner_c} __this"));
        }
        if md.parameter_start >= 0 {
            let ps = md.parameter_start as usize;
            let pe = ps
                .saturating_add(md.parameter_count as usize)
                .min(self.meta.params.len());
            for param in &self.meta.params[ps.min(self.meta.params.len())..pe] {
                let pname = self.meta.name_at(param.name_index);
                let (p_cs, p_c) = decode_type_name(
                    &self.binary,
                    &self.meta,
                    &self.resolved.type_ptrs,
                    param.type_index,
                    0,
                );
                let safe_p = if pname.is_empty() {
                    "arg".to_string()
                } else {
                    sanitize_c_ident(pname)
                };
                cs_params.push(format!("{p_cs} {safe_p}"));
                c_params.push(format!("{p_c} {safe_p}"));
            }
        }
        c_params.push("const MethodInfo* method".to_string());
        let cs_sig = format!("{ret_cs} {mname}({})", cs_params.join(", "));
        let c_sig = format!("{ret_c} {c_name}({})", c_params.join(", "));
        (full_name, c_name, cs_sig, c_sig)
    }

    pub fn build_type_struct(&self, type_idx: usize) -> Option<ExportedTypeSpec> {
        let td = self.meta.type_defs.get(type_idx)?;
        let full_name = self.meta.type_full_name(type_idx);
        let c_name = format!("{}_o", sanitize_c_ident(&full_name));
        let mut lines = Vec::new();
        lines.push(format!("struct {c_name} {{"));
        if !td.is_value_type() {
            lines.push("    void* klass;".to_string());
            lines.push("    void* monitor;".to_string());
        }
        let mut emitted = 0usize;
        if td.field_start >= 0 && td.field_count > 0 {
            let fs = td.field_start as usize;
            let fe = fs
                .saturating_add(td.field_count as usize)
                .min(self.meta.fields.len());
            let mut pairs = Vec::new();
            for fi in fs.min(self.meta.fields.len())..fe {
                let fld = &self.meta.fields[fi];
                let fname = sanitize_c_ident(self.meta.name_at(fld.name_index));
                let (_, ftype_c) = decode_type_name(
                    &self.binary,
                    &self.meta,
                    &self.resolved.type_ptrs,
                    fld.type_index,
                    0,
                );
                let off_info = self.resolved.field_offsets.get(fi).and_then(|o| o.as_ref());
                let off = off_info.and_then(|o| o.offset);
                pairs.push((
                    off,
                    fi,
                    fname,
                    ftype_c,
                    off_info.and_then(|o| o.suspicious_raw),
                ));
            }
            pairs.sort_by_key(|p| (p.0.unwrap_or(u32::MAX), p.1));
            for (off, _fi, fname, ftype_c, susp) in pairs {
                match off {
                    Some(o) => {
                        lines.push(format!("    {ftype_c} {fname}; /* offset 0x{o:x} */"));
                        emitted += 1;
                    }
                    None => {
                        if let Some(raw) = susp {
                            lines.push(format!(
                                "    /* unresolved field {fname} (rejected raw 0x{raw:x}) */"
                            ));
                        } else {
                            lines.push(format!("    {ftype_c} {fname};"));
                            emitted += 1;
                        }
                    }
                }
            }
        }
        if emitted == 0 && td.is_value_type() {
            lines.push("    uint8_t _opaque;".to_string());
        }
        lines.push("};".to_string());
        Some(ExportedTypeSpec {
            type_index: type_idx,
            full_name,
            c_name,
            c_struct: lines.join("\n"),
        })
    }

    pub fn collect_scope(
        &self,
        scope: ExportScope<'_>,
    ) -> (Vec<ExportedTypeSpec>, Vec<ExportedMethodSpec>) {
        let ExportScope {
            assembly,
            namespace,
            types: types_filter,
            method_query,
            method_indices,
            max_types,
            max_methods,
        } = scope;
        let asm_low = assembly
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let ns_low = namespace
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mq_low = method_query
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let type_set: Option<BTreeSet<String>> = types_filter.and_then(|arr| {
            let set: BTreeSet<String> = arr
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if set.is_empty() {
                None
            } else {
                Some(set)
            }
        });
        let mid_set: Option<BTreeSet<usize>> =
            method_indices.map(|arr| arr.iter().map(|&v| v as usize).collect());

        let mut selected_type_ids = Vec::new();
        for (ti, td) in self.meta.type_defs.iter().enumerate() {
            if selected_type_ids.len() >= max_types {
                break;
            }
            if let Some(ref af) = asm_low {
                let img_name = self
                    .meta
                    .image_for_type
                    .get(ti)
                    .and_then(|o| *o)
                    .map(|idx| self.meta.image_name(idx))
                    .unwrap_or("");
                if !contains_bytes(self.simd, img_name.as_bytes(), af.as_bytes(), false) {
                    continue;
                }
            }
            if let Some(ref nf) = ns_low {
                let ns = self.meta.name_at(td.namespace_index);
                if !contains_bytes(self.simd, ns.as_bytes(), nf.as_bytes(), false) {
                    continue;
                }
            }
            if let Some(ref tf) = type_set {
                let full_low = self.meta.type_full_name(ti).to_ascii_lowercase();
                let short_low = self.meta.name_at(td.name_index).to_ascii_lowercase();
                if !tf.contains(&full_low) && !tf.contains(&short_low) {
                    continue;
                }
            }
            selected_type_ids.push(ti);
        }

        let mut type_specs = Vec::with_capacity(selected_type_ids.len());
        let mut selected_type_set = BTreeSet::new();
        for ti in selected_type_ids {
            selected_type_set.insert(ti);
            if let Some(spec) = self.build_type_struct(ti) {
                type_specs.push(spec);
            }
        }

        let mut method_specs = Vec::new();
        for (mi, md) in self.meta.methods.iter().enumerate() {
            if method_specs.len() >= max_methods {
                break;
            }
            let Some(res) = self.resolved.method_addrs.get(mi).and_then(|r| *r) else {
                continue;
            };
            if let Some(ref mids) = mid_set {
                if !mids.contains(&mi) {
                    continue;
                }
            } else {
                let in_type = md.declaring_type >= 0
                    && selected_type_set.contains(&(md.declaring_type as usize));
                let has_type_scope = asm_low.is_some() || ns_low.is_some() || type_set.is_some();
                if has_type_scope && !in_type {
                    continue;
                }
                if let Some(ref mq) = mq_low {
                    let mname = self.meta.name_at(md.name_index);
                    let owner = if md.declaring_type >= 0 {
                        self.meta.type_full_name(md.declaring_type as usize)
                    } else {
                        String::new()
                    };
                    let full = format!("{owner}::{mname}");
                    if !contains_bytes(self.simd, full.as_bytes(), mq.as_bytes(), false) {
                        continue;
                    }
                }
            }
            let (full_name, c_name, signature, c_signature) = self.format_method_sig(mi);
            let comment = format!(
                "IL2CPP {full_name} | {signature} | token=0x{:08x} | rva=0x{:x} | source={}",
                md.token, res.rva, res.provenance
            );
            method_specs.push(ExportedMethodSpec {
                method_index: mi,
                full_name,
                c_name,
                c_signature,
                signature,
                rva: res.rva,
                va: res.va,
                token: md.token,
                comment,
            });
        }

        (type_specs, method_specs)
    }

    pub fn summary_json(&self) -> Value {
        let resolved_methods = self
            .resolved
            .method_addrs
            .iter()
            .filter(|m| m.is_some())
            .count();
        json!({
            "session_id": self.id,
            "simd_backend": self.simd.as_str(),
            "binary_identity": self.resolved.binary_identity,
            "metadata": self.meta.summary_json(),
            "registrations": {
                "code_registration": self.resolved.registrations.code_registration.map(|v| format!("0x{v:x}")),
                "metadata_registration": self.resolved.registrations.metadata_registration.map(|v| format!("0x{v:x}")),
                "provenance": self.resolved.registrations.provenance,
                "codegen_modules_matched": self.resolved.registrations.codegen_modules_matched,
                "code_reg_layout": self.resolved.registrations.code_reg_layout,
                "meta_reg_layout": self.resolved.registrations.meta_reg_layout,
            },
            "counts": {
                "assemblies": self.meta.images.len(),
                "types": self.meta.type_defs.len(),
                "methods": self.meta.methods.len(),
                "resolved_methods": resolved_methods,
                "fields": self.meta.fields.len(),
                "properties": self.meta.props.len(),
                "string_literals": self.meta.string_literals.len(),
                "suspicious_field_offsets_rejected": self.resolved.suspicious_field_offsets_rejected,
            },
        })
    }

    fn resolve_type_index(
        &self,
        type_index: Option<u32>,
        full_name: Option<&str>,
    ) -> Result<usize> {
        if let Some(ti) = type_index {
            let idx = ti as usize;
            if idx >= self.meta.type_defs.len() {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "type_index {idx} out of range (total {})",
                        self.meta.type_defs.len()
                    ),
                });
            }
            return Ok(idx);
        }
        let target = full_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DebugError::InvalidParameter {
                message: "type_layout requires either type_index or full_name".to_string(),
            })?;
        let target_low = target.to_ascii_lowercase();
        let mut short_match = None;
        for (idx, td) in self.meta.type_defs.iter().enumerate() {
            let full = self.meta.type_full_name(idx);
            if full.eq_ignore_ascii_case(&target_low) {
                return Ok(idx);
            }
            if short_match.is_none()
                && self
                    .meta
                    .name_at(td.name_index)
                    .eq_ignore_ascii_case(&target_low)
            {
                short_match = Some(idx);
            }
        }
        short_match.ok_or_else(|| DebugError::InvalidParameter {
            message: format!("Type '{target}' not found in loaded IL2CPP metadata"),
        })
    }

    fn resolve_method_target(
        &self,
        method_index: Option<u32>,
        name: Option<&str>,
        rva: Option<Address>,
    ) -> Result<(usize, u64)> {
        if let Some(mi) = method_index {
            let idx = mi as usize;
            let res = self
                .resolved
                .method_addrs
                .get(idx)
                .and_then(|m| *m)
                .ok_or_else(|| DebugError::InvalidParameter {
                    message: format!("Method index {idx} has no resolved native address"),
                })?;
            return Ok((idx, res.va));
        }
        if let Some(rva_addr) = rva {
            let target_va = self.binary.image_base.wrapping_add(rva_addr.0);
            let pos = self
                .resolved
                .method_va_index
                .binary_search_by_key(&target_va, |&(a, _)| a)
                .map_err(|_| DebugError::InvalidParameter {
                    message: format!("No resolved IL2CPP method starts at RVA 0x{:x}", rva_addr.0),
                })?;
            let (va, mi) = self.resolved.method_va_index[pos];
            return Ok((mi as usize, va));
        }
        let target = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DebugError::InvalidParameter {
                message: "disassemble_method requires method_index, name, or rva".to_string(),
            })?;
        let target_low = target.to_ascii_lowercase();
        let mut partial = None;
        for (mi, md) in self.meta.methods.iter().enumerate() {
            let Some(res) = self.resolved.method_addrs.get(mi).and_then(|m| *m) else {
                continue;
            };
            let owner = if md.declaring_type >= 0 {
                self.meta.type_full_name(md.declaring_type as usize)
            } else {
                String::new()
            };
            let mname = self.meta.name_at(md.name_index);
            let full = if owner.is_empty() {
                mname.to_string()
            } else {
                format!("{owner}::{mname}")
            };
            if full.eq_ignore_ascii_case(&target_low) || mname.eq_ignore_ascii_case(&target_low) {
                return Ok((mi, res.va));
            }
            if partial.is_none() && full.to_ascii_lowercase().contains(&target_low) {
                partial = Some((mi, res.va));
            }
        }
        partial.ok_or_else(|| DebugError::InvalidParameter {
            message: format!("Resolved method '{target}' not found"),
        })
    }
}

#[derive(Default)]
pub struct Il2CppManager {
    sessions: RwLock<HashMap<String, Arc<Il2CppSession>>>,
    next_id: RwLock<u64>,
}

fn page_rows<T>(
    matching: impl Iterator<Item = T>,
    offset: usize,
    limit: usize,
    mut render: impl FnMut(T) -> Value,
) -> (usize, Vec<Value>) {
    let mut rows = Vec::new();
    let mut total = 0;
    for item in matching {
        if total >= offset && rows.len() < limit {
            rows.push(render(item));
        }
        total += 1;
    }
    (total, rows)
}

fn table_page(
    count: usize,
    offset: usize,
    limit: usize,
    filtered: bool,
    mut matches: impl FnMut(usize) -> bool,
    render: impl FnMut(usize) -> Value,
) -> (usize, Vec<Value>) {
    if !filtered {
        let end = offset.saturating_add(limit).min(count);
        return (count, (offset.min(count)..end).map(render).collect());
    }
    page_rows((0..count).filter(|&i| matches(i)), offset, limit, render)
}

fn text_filter(input: Option<&str>) -> Option<&str> {
    input.map(str::trim).filter(|v| !v.is_empty())
}

fn folded_hit(backend: SimdBackend, matcher: &FoldMatcher, text: &[u8]) -> bool {
    matcher
        .visit_matches(backend, text, |_| Err::<usize, ()>(()))
        .is_err()
}

enum ImageMatch {
    Skip,
    NestedOnly,
    All,
}

enum OwnerMatch {
    Skip,
    All,
    MethodName,
    Qualified { buffer: String, prefix: usize },
}

impl Il2CppSession {
    fn excludes_name(&self, query: Option<&str>) -> bool {
        query.is_some_and(|q| {
            !q.contains(['.', '+', ':']) && !self.meta.str_pool_signature.admits_query(q)
        })
    }

    fn name_page(
        &self,
        key: &str,
        offset: usize,
        limit: usize,
        (total, rows): (usize, Vec<Value>),
    ) -> Value {
        let mut result =
            json!({"total":total,"offset":offset,"limit":limit,"simd_backend":self.simd.as_str()});
        result[key] = Value::Array(rows);
        result
    }

    fn image_filter(
        &self,
        assembly: Option<&str>,
        query: Option<&str>,
    ) -> impl Fn(usize) -> bool + '_ {
        let trigram = query
            .filter(|q| q.len() >= 3 && q.is_ascii() && !q.contains(['+', ':']))
            .map(str::to_ascii_lowercase);
        let allowed = (assembly.is_some() || trigram.is_some()).then(|| {
            self.meta
                .images
                .iter()
                .enumerate()
                .map(|(idx, img)| {
                    if assembly.is_some_and(|a| {
                        !contains_bytes(
                            self.simd,
                            self.meta.name_at(img.name_index).as_bytes(),
                            a.as_bytes(),
                            false,
                        )
                    }) {
                        ImageMatch::Skip
                    } else if trigram.as_deref().is_some_and(|q| {
                        self.meta
                            .assembly_signatures
                            .get(idx)
                            .is_some_and(|sig| !sig.admits_bytes(q.as_bytes()))
                    }) {
                        ImageMatch::NestedOnly
                    } else {
                        ImageMatch::All
                    }
                })
                .collect::<Vec<_>>()
        });
        let unknown = assembly.is_none();
        move |ti| {
            let Some(mask) = &allowed else { return true };
            let image = self.meta.image_for_type.get(ti).copied().flatten();
            match image.and_then(|i| mask.get(i)) {
                Some(ImageMatch::Skip) => false,
                Some(ImageMatch::All) => true,
                Some(ImageMatch::NestedOnly) => self.meta.type_defs[ti].declaring_type_index >= 0,
                None => unknown,
            }
        }
    }

    fn type_name_matches(&self, ti: usize, query: &str) -> bool {
        let Some(td) = self.meta.type_defs.get(ti) else {
            return false;
        };
        if td.declaring_type_index >= 0 || query.contains('.') {
            return contains_bytes(
                self.simd,
                self.meta.type_full_name(ti).as_bytes(),
                query.as_bytes(),
                false,
            );
        }
        [td.name_index, td.namespace_index].iter().any(|&index| {
            contains_bytes(
                self.simd,
                self.meta.name_at(index).as_bytes(),
                query.as_bytes(),
                false,
            )
        })
    }

    fn method_owner_match(
        &self,
        declaring_type: i32,
        image_matches: &impl Fn(usize) -> bool,
        namespace: Option<&str>,
        type_name: Option<&str>,
        query: Option<&str>,
    ) -> OwnerMatch {
        let ti = declaring_type as usize;
        if !image_matches(ti) {
            return OwnerMatch::Skip;
        }
        if let Some(ns) = namespace {
            let actual = self
                .meta
                .type_defs
                .get(ti)
                .map(|td| self.meta.name_at(td.namespace_index))
                .unwrap_or("");
            if !contains_bytes(self.simd, actual.as_bytes(), ns.as_bytes(), false) {
                return OwnerMatch::Skip;
            }
        }
        if type_name.is_some_and(|name| !self.type_name_matches(ti, name)) {
            return OwnerMatch::Skip;
        }
        let Some(q) = query else {
            return OwnerMatch::All;
        };
        if q.contains(':') {
            let mut buffer = self.meta.type_full_name(ti);
            buffer.push_str("::");
            let prefix = buffer.len();
            return OwnerMatch::Qualified { buffer, prefix };
        }
        if self.type_name_matches(ti, q) {
            OwnerMatch::All
        } else {
            OwnerMatch::MethodName
        }
    }

    fn method_matches(&self, mi: usize, scope: &mut OwnerMatch, query: Option<&str>) -> bool {
        let needle = query.unwrap_or_default().as_bytes();
        let name = || self.meta.name_at(self.meta.methods[mi].name_index);
        match scope {
            OwnerMatch::Skip => false,
            OwnerMatch::All => true,
            OwnerMatch::MethodName => contains_bytes(self.simd, name().as_bytes(), needle, false),
            OwnerMatch::Qualified { buffer, prefix } => {
                buffer.truncate(*prefix);
                buffer.push_str(name());
                contains_bytes(self.simd, buffer.as_bytes(), needle, false)
            }
        }
    }
}

fn validate_limit(limit: usize) -> Result<usize> {
    if limit == 0 || limit > MAX_QUERY_LIMIT {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {MAX_QUERY_LIMIT}"),
        });
    }
    Ok(limit)
}

fn discover_game_paths(game_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    if !game_dir.is_dir() {
        return Err(DebugError::InvalidParameter {
            message: format!("game_dir not found: '{}'", game_dir.display()),
        });
    }
    let mut bin_path = None;
    for candidate in ["GameAssembly.dll", "libil2cpp.so", "UnityFramework"] {
        let p = game_dir.join(candidate);
        if p.is_file() {
            bin_path = Some(p);
            break;
        }
    }
    let mut meta_path = None;
    let direct_meta = game_dir
        .join("il2cpp_data")
        .join("Metadata")
        .join("global-metadata.dat");
    if direct_meta.is_file() {
        meta_path = Some(direct_meta);
    } else if let Ok(rd) = fs::read_dir(game_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if name.ends_with("_data") || name == "data" {
                    let cand = p
                        .join("il2cpp_data")
                        .join("Metadata")
                        .join("global-metadata.dat");
                    if cand.is_file() {
                        meta_path = Some(cand);
                        break;
                    }
                }
            }
        }
    }
    let bp = bin_path.ok_or_else(|| DebugError::InvalidParameter {
        message: format!(
            "Could not find GameAssembly.dll, libil2cpp.so, or UnityFramework in '{}'",
            game_dir.display()
        ),
    })?;
    let mp = meta_path.ok_or_else(|| DebugError::InvalidParameter {
        message: format!(
            "Could not find *_Data/il2cpp_data/Metadata/global-metadata.dat in '{}'",
            game_dir.display()
        ),
    })?;
    Ok((bp, mp))
}

impl Il2CppManager {
    pub fn get_session(&self, session_id: &str) -> Result<Arc<Il2CppSession>> {
        let key = session_id.trim();
        let guard = self.sessions.read().map_err(|_| DebugError::Com {
            message: "IL2CPP session lock poisoned".to_string(),
        })?;
        guard
            .get(key)
            .cloned()
            .ok_or_else(|| DebugError::SessionNotFound {
                id: key.to_string(),
            })
    }

    pub async fn dispatch(&self, operation: &str, arguments: Value) -> Result<Value> {
        match operation {
            "open" => {
                let args: Il2CppOpenArgs = serde_json::from_value(arguments)?;
                let (bin_path, meta_path) = match (
                    args.game_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    args.binary_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    args.metadata_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (_, Some(b), Some(m)) => (PathBuf::from(b), PathBuf::from(m)),
                    (Some(g), None, None) => discover_game_paths(Path::new(g))?,
                    _ => {
                        return Err(DebugError::InvalidParameter {
                            message: "open requires either game_dir or both binary_path and metadata_path".to_string(),
                        });
                    }
                };
                {
                    let guard = self.sessions.read().map_err(|_| DebugError::Com {
                        message: "IL2CPP session lock poisoned".to_string(),
                    })?;
                    if guard.len() >= MAX_SESSIONS {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Maximum of {MAX_SESSIONS} concurrent IL2CPP sessions reached; close one first"
                            ),
                        });
                    }
                }
                let code_override = args.code_registration.map(|a| a.0);
                let meta_override = args.metadata_registration.map(|a| a.0);
                let simd = SimdBackend::detect();
                let (binary, meta, resolved) = tokio::task::spawn_blocking(move || -> Result<_> {
                    let binary = LoadedBinary::load(&bin_path)?;
                    let meta = ParsedMetadata::load(&meta_path, simd)?;
                    let resolved =
                        resolve_binary_metadata(&binary, &meta, simd, code_override, meta_override);
                    Ok((binary, meta, resolved))
                })
                .await
                .map_err(|e| DebugError::Com {
                    message: format!("IL2CPP open worker failed: {e}"),
                })??;

                let id = {
                    let mut n = self.next_id.write().map_err(|_| DebugError::Com {
                        message: "IL2CPP session id lock poisoned".to_string(),
                    })?;
                    *n += 1;
                    format!("il2cpp-{}", *n)
                };
                let session = Arc::new(Il2CppSession {
                    id: id.clone(),
                    binary,
                    meta,
                    resolved,
                    simd,
                });
                let summary = session.summary_json();
                let mut guard = self.sessions.write().map_err(|_| DebugError::Com {
                    message: "IL2CPP session lock poisoned".to_string(),
                })?;
                guard.insert(id, session);
                Ok(summary)
            }
            "sessions" => {
                let guard = self.sessions.read().map_err(|_| DebugError::Com {
                    message: "IL2CPP session lock poisoned".to_string(),
                })?;
                let mut items: Vec<Value> = guard
                    .values()
                    .map(|s| {
                        let resolved_methods = s
                            .resolved
                            .method_addrs
                            .iter()
                            .filter(|m| m.is_some())
                            .count();
                        json!({
                            "session_id": s.id,
                            "binary_path": s.binary.path.display().to_string(),
                            "binary_sha256": s.binary.sha256,
                            "arch": s.binary.arch,
                            "metadata_version": s.meta.version,
                            "types": s.meta.type_defs.len(),
                            "methods": s.meta.methods.len(),
                            "resolved_methods": resolved_methods,
                        })
                    })
                    .collect();
                items.sort_by(|a, b| a["session_id"].as_str().cmp(&b["session_id"].as_str()));
                Ok(json!({ "count": items.len(), "sessions": items }))
            }
            "close" => {
                let args: Il2CppCloseArgs = serde_json::from_value(arguments)?;
                let mut guard = self.sessions.write().map_err(|_| DebugError::Com {
                    message: "IL2CPP session lock poisoned".to_string(),
                })?;
                let removed = guard.remove(args.session_id.trim()).is_some();
                if !removed {
                    return Err(DebugError::SessionNotFound {
                        id: args.session_id,
                    });
                }
                Ok(json!({ "session_id": args.session_id, "closed": true }))
            }
            "inspect" => {
                let args: Il2CppInspectArgs = serde_json::from_value(arguments)?;
                let s = self.get_session(&args.session_id)?;
                let mut out = s.summary_json();
                let secs: Vec<Value> = s
                    .binary
                    .sections
                    .iter()
                    .map(|sec| {
                        json!({
                            "name": sec.name,
                            "va": format!("0x{:x}", sec.va),
                            "rva": format!("0x{:x}", sec.rva),
                            "file_offset": format!("0x{:x}", sec.file_offset),
                            "size": sec.size,
                            "readable": sec.readable,
                            "writable": sec.writable,
                            "executable": sec.executable,
                            "is_bss": sec.is_bss,
                        })
                    })
                    .collect();
                if let Value::Object(ref mut m) = out {
                    m.insert("sections".into(), json!(secs));
                }
                Ok(out)
            }
            "assemblies" => {
                let args: Il2CppAssembliesArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit)?;
                let s = self.get_session(&args.session_id)?;
                let filter = text_filter(args.filter.as_deref());
                let (total, rows) = table_page(
                    s.meta.images.len(),
                    args.offset,
                    limit,
                    filter.is_some(),
                    |idx| {
                        filter.is_none_or(|q| {
                            contains_bytes(
                                s.simd,
                                s.meta.image_name(idx).as_bytes(),
                                q.as_bytes(),
                                false,
                            )
                        })
                    },
                    |idx| {
                        let img = &s.meta.images[idx];
                        let name = s.meta.name_at(img.name_index);
                        let cgm = s.resolved.codegen_modules.get(&idx);
                        json!({
                            "image_index": idx,
                            "name": name,
                            "assembly_index": img.assembly_index,
                            "type_start": img.type_start,
                            "type_count": img.type_count,
                            "token": format!("0x{:08x}", img.token),
                            "codegen_module_va": cgm.map(|c| format!("0x{:x}", c.module_va)),
                            "method_pointer_count": cgm.map(|c| c.method_pointer_count),
                        })
                    },
                );
                let mut result = json!({"total":total,"offset":args.offset,"limit":limit});
                result["assemblies"] = Value::Array(rows);
                Ok(result)
            }
            "types" => {
                let args: Il2CppTypesArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit)?;
                let s = self.get_session(&args.session_id)?;
                let query = text_filter(args.query.as_deref());
                if s.excludes_name(query) {
                    return Ok(s.name_page("types", args.offset, limit, (0, Vec::new())));
                }
                let ns_filter = text_filter(args.namespace.as_deref());
                let assembly = text_filter(args.assembly.as_deref());
                let kind = text_filter(args.kind.as_deref());
                let raw_namespace = query.and_then(|q| FoldMatcher::new(q.as_bytes()));
                let image_matches = s.image_filter(assembly, query);
                let filtered =
                    query.is_some() || ns_filter.is_some() || assembly.is_some() || kind.is_some();
                let (total, rows) = table_page(
                    s.meta.type_defs.len(),
                    args.offset,
                    limit,
                    filtered,
                    |ti| {
                        let td = &s.meta.type_defs[ti];
                        image_matches(ti)
                            && kind.is_none_or(|k| td.kind_label().eq_ignore_ascii_case(k))
                            && ns_filter.is_none_or(|ns| {
                                contains_bytes(
                                    s.simd,
                                    s.meta.name_at(td.namespace_index).as_bytes(),
                                    ns.as_bytes(),
                                    false,
                                )
                            })
                            && query.is_none_or(|q| {
                                s.type_name_matches(ti, q)
                                    || (td.declaring_type_index >= 0
                                        && raw_namespace.as_ref().is_some_and(|matcher| {
                                            folded_hit(
                                                s.simd,
                                                matcher,
                                                s.meta.name_at(td.namespace_index).as_bytes(),
                                            )
                                        }))
                            })
                    },
                    |ti| {
                        let td = &s.meta.type_defs[ti];
                        let img_idx = s.meta.image_for_type.get(ti).copied().flatten();
                        json!({
                            "type_index": ti,
                            "full_name": s.meta.type_full_name(ti),
                            "namespace": s.meta.name_at(td.namespace_index),
                            "name": s.meta.name_at(td.name_index),
                            "assembly": img_idx.map(|i| s.meta.image_name(i)),
                            "kind": td.kind_label(),
                            "field_count": td.field_count,
                            "method_count": td.method_count,
                            "property_count": td.property_count,
                            "token": format!("0x{:08x}", td.token),
                        })
                    },
                );
                Ok(s.name_page("types", args.offset, limit, (total, rows)))
            }
            "type_layout" => {
                let args: Il2CppTypeLayoutArgs = serde_json::from_value(arguments)?;
                let s = self.get_session(&args.session_id)?;
                let ti = s.resolve_type_index(args.type_index, args.full_name.as_deref())?;
                let td = &s.meta.type_defs[ti];
                let full_name = s.meta.type_full_name(ti);
                let img_idx = s.meta.image_for_type.get(ti).and_then(|o| *o);
                let parent = (td.parent_index >= 0).then(|| {
                    decode_type_name(
                        &s.binary,
                        &s.meta,
                        &s.resolved.type_ptrs,
                        td.parent_index,
                        0,
                    )
                    .0
                });

                let mut fields_out = Vec::new();
                if td.field_start >= 0 && td.field_count > 0 {
                    let fs = td.field_start as usize;
                    let fe = fs
                        .saturating_add(td.field_count as usize)
                        .min(s.meta.fields.len());
                    for fi in fs.min(s.meta.fields.len())..fe {
                        let fld = &s.meta.fields[fi];
                        let (ft_cs, ft_c) = decode_type_name(
                            &s.binary,
                            &s.meta,
                            &s.resolved.type_ptrs,
                            fld.type_index,
                            0,
                        );
                        let off_rec = s.resolved.field_offsets.get(fi).and_then(|o| o.as_ref());
                        let (offset_hex, provenance, suspicious_raw) = match off_rec {
                            Some(rec) => (
                                rec.offset.map(|v| format!("0x{v:x}")),
                                rec.provenance,
                                rec.suspicious_raw.map(|v| format!("0x{v:x}")),
                            ),
                            None => (None, "unresolved", None),
                        };
                        fields_out.push(json!({
                            "field_index": fi,
                            "name": s.meta.name_at(fld.name_index),
                            "type": ft_cs,
                            "c_type": ft_c,
                            "offset": offset_hex,
                            "provenance": provenance,
                            "suspicious_raw": suspicious_raw,
                            "token": format!("0x{:08x}", fld.token),
                        }));
                    }
                }

                let mut methods_out = Vec::new();
                if td.method_start >= 0 && td.method_count > 0 {
                    let ms = td.method_start as usize;
                    let me = ms
                        .saturating_add(td.method_count as usize)
                        .min(s.meta.methods.len());
                    for mi in ms.min(s.meta.methods.len())..me {
                        let md = &s.meta.methods[mi];
                        let (_, c_name, sig, c_sig) = s.format_method_sig(mi);
                        let res = s.resolved.method_addrs.get(mi).and_then(|m| *m);
                        methods_out.push(json!({
                            "method_index": mi,
                            "name": s.meta.name_at(md.name_index),
                            "c_name": c_name,
                            "signature": sig,
                            "c_signature": c_sig,
                            "is_static": md.is_static(),
                            "is_virtual": md.is_virtual(),
                            "token": format!("0x{:08x}", md.token),
                            "rva": res.map(|r| format!("0x{:x}", r.rva)),
                            "va": res.map(|r| format!("0x{:x}", r.va)),
                            "file_offset": res.and_then(|r| r.file_offset).map(|o| format!("0x{o:x}")),
                            "provenance": res.map(|r| r.provenance).unwrap_or("unresolved"),
                        }));
                    }
                }

                let mut props_out = Vec::new();
                if td.property_start >= 0 && td.property_count > 0 {
                    let ps = td.property_start as usize;
                    let pe = ps
                        .saturating_add(td.property_count as usize)
                        .min(s.meta.props.len());
                    for pi in ps.min(s.meta.props.len())..pe {
                        let pr = &s.meta.props[pi];
                        props_out.push(json!({
                            "property_index": pi,
                            "name": s.meta.name_at(pr.name_index),
                            "get": (pr.get >= 0).then_some(pr.get),
                            "set": (pr.set >= 0).then_some(pr.set),
                            "token": format!("0x{:08x}", pr.token),
                        }));
                    }
                }

                let c_struct = s.build_type_struct(ti).map(|sp| sp.c_struct);
                Ok(json!({
                    "type_index": ti,
                    "full_name": full_name,
                    "namespace": s.meta.name_at(td.namespace_index),
                    "name": s.meta.name_at(td.name_index),
                    "assembly": img_idx.map(|i| s.meta.image_name(i)),
                    "kind": td.kind_label(),
                    "parent": parent,
                    "token": format!("0x{:08x}", td.token),
                    "flags": format!("0x{:08x}", td.flags),
                    "fields": fields_out,
                    "methods": methods_out,
                    "properties": props_out,
                    "c_struct": c_struct,
                }))
            }
            "methods" => {
                let args: Il2CppMethodsArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit)?;
                let s = self.get_session(&args.session_id)?;
                let query = text_filter(args.query.as_deref());
                if s.excludes_name(query) {
                    return Ok(s.name_page("methods", args.offset, limit, (0, Vec::new())));
                }
                let type_name = text_filter(args.type_name.as_deref());
                let namespace = text_filter(args.namespace.as_deref());
                let assembly = text_filter(args.assembly.as_deref());
                let image_matches = s.image_filter(assembly, query);
                let filtered = args.only_resolved
                    || query.is_some()
                    || type_name.is_some()
                    || namespace.is_some()
                    || assembly.is_some();
                let mut previous = None;
                let mut scope = OwnerMatch::Skip;
                let (total, rows) = table_page(
                    s.meta.methods.len(),
                    args.offset,
                    limit,
                    filtered,
                    |mi| {
                        if args.only_resolved
                            && !s.resolved.method_addrs.get(mi).is_some_and(Option::is_some)
                        {
                            return false;
                        }
                        let owner = s.meta.methods[mi].declaring_type;
                        if previous != Some(owner) {
                            previous = Some(owner);
                            scope = s.method_owner_match(
                                owner,
                                &image_matches,
                                namespace,
                                type_name,
                                query,
                            );
                        }
                        s.method_matches(mi, &mut scope, query)
                    },
                    |mi| {
                        let md = &s.meta.methods[mi];
                        let res = s.resolved.method_addrs.get(mi).and_then(|m| *m);
                        let (full_name, c_name, sig, c_sig) = s.format_method_sig(mi);
                        json!({
                            "method_index": mi,
                            "full_name": full_name,
                            "c_name": c_name,
                            "signature": sig,
                            "c_signature": c_sig,
                            "token": format!("0x{:08x}", md.token),
                            "rva": res.map(|r| format!("0x{:x}", r.rva)),
                            "va": res.map(|r| format!("0x{:x}", r.va)),
                            "file_offset": res.and_then(|r| r.file_offset).map(|o| format!("0x{o:x}")),
                            "provenance": res.map(|r| r.provenance).unwrap_or("unresolved"),
                        })
                    },
                );
                Ok(s.name_page("methods", args.offset, limit, (total, rows)))
            }
            "method_at" => {
                let args: Il2CppMethodAtArgs = serde_json::from_value(arguments)?;
                let s = self.get_session(&args.session_id)?;
                let basis = args
                    .from
                    .as_deref()
                    .map(|v| v.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "va".to_string());
                let target_va = match basis.as_str() {
                    "va" => args.address.0,
                    "rva" => s.binary.image_base.wrapping_add(args.address.0),
                    "file_offset" => s.binary.offset_to_va(args.address.0).ok_or_else(|| {
                        DebugError::InvalidParameter {
                            message: format!(
                                "file_offset 0x{:x} does not map to any section VA",
                                args.address.0
                            ),
                        }
                    })?,
                    other => {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Unsupported basis '{other}'; expected va, rva, or file_offset"
                            ),
                        });
                    }
                };
                if s.resolved.method_va_index.is_empty() {
                    return Err(DebugError::InvalidParameter {
                        message: "No resolved IL2CPP methods available in this session".to_string(),
                    });
                }
                let idx_pos = match s
                    .resolved
                    .method_va_index
                    .binary_search_by_key(&target_va, |&(a, _)| a)
                {
                    Ok(pos) => pos,
                    Err(0) => {
                        return Err(DebugError::InvalidParameter {
                            message: format!(
                                "Address 0x{target_va:x} precedes first resolved IL2CPP method"
                            ),
                        });
                    }
                    Err(pos) => pos - 1,
                };
                let (method_va, mi_u32) = s.resolved.method_va_index[idx_pos];
                let next_va = s.resolved.method_va_index.get(idx_pos + 1).map(|&(a, _)| a);
                let mi = mi_u32 as usize;
                let (full_name, c_name, sig, c_sig) = s.format_method_sig(mi);
                let md = &s.meta.methods[mi];
                Ok(json!({
                    "query_va": format!("0x{target_va:x}"),
                    "query_rva": format!("0x{:x}", target_va.wrapping_sub(s.binary.image_base)),
                    "offset_in_method": target_va.saturating_sub(method_va),
                    "method_index": mi,
                    "full_name": full_name,
                    "c_name": c_name,
                    "signature": sig,
                    "c_signature": c_sig,
                    "token": format!("0x{:08x}", md.token),
                    "va": format!("0x{method_va:x}"),
                    "rva": format!("0x{:x}", method_va.wrapping_sub(s.binary.image_base)),
                    "next_method_va": next_va.map(|a| format!("0x{a:x}")),
                }))
            }
            "strings" => {
                let args: Il2CppStringsArgs = serde_json::from_value(arguments)?;
                let limit = validate_limit(args.limit)?;
                let s = self.get_session(&args.session_id)?;
                let query = text_filter(args.query.as_deref());
                let matcher = query
                    .filter(|_| !args.case_sensitive)
                    .and_then(|q| FoldMatcher::new(q.as_bytes()));
                let literal = query
                    .filter(|_| args.case_sensitive)
                    .map(memchr::memmem::Finder::new);
                let matching = s
                    .meta
                    .string_literals
                    .iter()
                    .enumerate()
                    .filter_map(|(i, rec)| {
                        let raw = s.meta.string_literal_bytes(i)?;
                        if let Some(q) = query {
                            let hit = if let Some(ref fm) = matcher {
                                folded_hit(s.simd, fm, raw)
                            } else if let Some(ref finder) = literal {
                                finder.find(raw).is_some()
                            } else {
                                contains_bytes(s.simd, raw, q.as_bytes(), false)
                            };
                            if !hit {
                                return None;
                            }
                        }
                        Some((i, rec, std::str::from_utf8(raw).ok()?))
                    });
                let (total, rows) = page_rows(matching, args.offset, limit, |(i, rec, val)| {
                    json!({
                        "index": i,
                        "data_offset": format!("0x{:x}", rec.data_index),
                        "length": rec.length,
                        "value": val,
                    })
                });
                let mut result = json!({"total_matches":total,"offset":args.offset,"limit":limit,"simd_backend":s.simd.as_str()});
                result["strings"] = Value::Array(rows);
                Ok(result)
            }
            "disassemble_method" => {
                let args: Il2CppDisassembleMethodArgs = serde_json::from_value(arguments)?;
                let s = self.get_session(&args.session_id)?;
                let byte_len = args.byte_len.clamp(1, MAX_DISASM_BYTES);
                let max_insns = args.max_instructions.clamp(1, MAX_DISASM_INSNS);
                let (mi, va) =
                    s.resolve_method_target(args.method_index, args.name.as_deref(), args.rva)?;
                disassemble_resolved_method(
                    &s.binary,
                    &s.meta,
                    &s.resolved.method_va_index,
                    mi,
                    va,
                    DisassemblyOptions {
                        byte_len,
                        max_instructions: max_insns,
                        stop_at_ret: args.stop_at_ret,
                    },
                )
            }
            "export" => {
                let args: Il2CppExportArgs = serde_json::from_value(arguments)?;
                let s = self.get_session(&args.session_id)?;
                let out_dir = PathBuf::from(args.output_dir.trim());
                crate::metadata::ensure_output_dir_ready(&out_dir, args.overwrite, "output_dir")?;
                fs::create_dir_all(&out_dir)?;

                let (types, methods) = s.collect_scope(ExportScope {
                    assembly: args.assembly.as_deref(),
                    namespace: args.namespace.as_deref(),
                    types: args.types.as_deref(),
                    method_query: None,
                    method_indices: None,
                    max_types: args.max_types,
                    max_methods: args.max_methods,
                });
                let mut written = Vec::new();
                if args.include_header {
                    let mut hdr =
                        String::from("#pragma once\n#include <stdint.h>\n#include <stdbool.h>\n\n");
                    hdr.push_str("typedef struct Il2CppObject { void* klass; void* monitor; } Il2CppObject;\n");
                    hdr.push_str("typedef struct Il2CppString Il2CppString;\n");
                    hdr.push_str("typedef struct Il2CppArray Il2CppArray;\n");
                    hdr.push_str("typedef struct MethodInfo MethodInfo;\n\n");
                    for t in &types {
                        hdr.push_str(&t.c_struct);
                        hdr.push_str("\n\n");
                    }
                    let hp = out_dir.join("il2cpp.h");
                    fs::write(&hp, hdr)?;
                    written.push(hp.display().to_string());
                }
                if args.include_script_json {
                    let script_methods: Vec<Value> = methods
                        .iter()
                        .map(|m| {
                            json!({
                                "Address": m.rva,
                                "Name": m.c_name,
                                "Signature": m.c_signature,
                                "TypeSignature": "",
                            })
                        })
                        .collect();
                    let script_strings: Vec<Value> = s
                        .meta
                        .string_literals
                        .iter()
                        .enumerate()
                        .take(50_000)
                        .filter_map(|(i, rec)| {
                            s.meta.string_literal_at(i).map(|v| {
                                json!({
                                    "Value": v,
                                    "Offset": rec.data_index,
                                })
                            })
                        })
                        .collect();
                    let sj = json!({
                        "BinarySha256": s.binary.sha256,
                        "ImageBase": format!("0x{:x}", s.binary.image_base),
                        "MetadataVersion": s.meta.version,
                        "ScriptMethod": script_methods,
                        "ScriptString": script_strings,
                    });
                    let sp = out_dir.join("script.json");
                    fs::write(&sp, serde_json::to_string_pretty(&sj)?)?;
                    written.push(sp.display().to_string());
                }
                if args.include_cs_stubs {
                    let mut cs = String::new();
                    let mut by_type: BTreeMap<String, Vec<&ExportedMethodSpec>> = BTreeMap::new();
                    for m in &methods {
                        let owner = m
                            .full_name
                            .split_once("::")
                            .map(|(o, _)| o.to_string())
                            .unwrap_or_else(|| "Global".to_string());
                        by_type.entry(owner).or_default().push(m);
                    }
                    for t in &types {
                        cs.push_str(&format!("public class {} {{\n", t.full_name));
                        if let Some(ms) = by_type.get(&t.full_name) {
                            for m in ms {
                                cs.push_str(&format!(
                                    "    {} {{ }} /* RVA: 0x{:x} */\n",
                                    m.signature, m.rva
                                ));
                            }
                        }
                        cs.push_str("}\n\n");
                    }
                    let cp = out_dir.join("stubs.cs");
                    fs::write(&cp, cs)?;
                    written.push(cp.display().to_string());
                }
                Ok(json!({
                    "session_id": s.id,
                    "output_dir": out_dir.display().to_string(),
                    "types_exported": types.len(),
                    "methods_exported": methods.len(),
                    "files": written,
                }))
            }
            other => Err(DebugError::InvalidParameter {
                message: format!("Unknown unity.il2cpp operation '{other}'"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_i32(buf: &mut Vec<u8>, v: i32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u64(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn put_range(hdr: &mut [u8], off: usize, r_off: u32, r_sz: u32) {
        hdr[off..off + 4].copy_from_slice(&r_off.to_le_bytes());
        hdr[off + 4..off + 8].copy_from_slice(&r_sz.to_le_bytes());
    }

    fn build_synthetic_metadata(version: u32) -> Vec<u8> {
        let mut pool = Vec::new();
        let mut add_str = |s: &str| -> u32 {
            let off = pool.len() as u32;
            pool.extend_from_slice(s.as_bytes());
            pool.push(0);
            off
        };
        let empty = add_str("");
        let img_mscorlib = add_str("mscorlib.dll");
        let img_game = add_str("Assembly-CSharp.dll");
        let ns_sys = add_str("System");
        let ns_game = add_str("Game.Core");
        let t_obj = add_str("Object");
        let t_player = add_str("PlayerController");
        let m_update = add_str("Update");
        let m_check = add_str("CheckLicense");
        let f_hp = add_str("health");
        let f_bad = add_str("corruptedField");
        let p_code = add_str("code");

        let mut str_lit_data = Vec::new();
        let s1 = b"UMBRA_SECRET_KEY";
        let s2 = b"PlayerReady";
        let s1_off = str_lit_data.len() as u32;
        str_lit_data.extend_from_slice(s1);
        let s2_off = str_lit_data.len() as u32;
        str_lit_data.extend_from_slice(s2);

        let mut str_lits = Vec::new();
        push_u32(&mut str_lits, s1.len() as u32);
        push_u32(&mut str_lits, s1_off);
        push_u32(&mut str_lits, s2.len() as u32);
        push_u32(&mut str_lits, s2_off);

        let mut fields = Vec::new();
        push_u32(&mut fields, f_hp);
        push_i32(&mut fields, 0);
        push_u32(&mut fields, 0x0400_0001);
        push_u32(&mut fields, f_bad);
        push_i32(&mut fields, 0);
        push_u32(&mut fields, 0x0400_0002);

        let mut params = Vec::new();
        push_u32(&mut params, p_code);
        push_u32(&mut params, 0x0800_0001);
        push_i32(&mut params, 0);

        let mut methods = Vec::new();
        push_u32(&mut methods, m_update);
        push_i32(&mut methods, 1);
        push_i32(&mut methods, 1);
        push_i32(&mut methods, 0);
        push_i32(&mut methods, -1);
        push_u32(&mut methods, 0x0600_0001);
        push_u16(&mut methods, 0x0006);
        push_u16(&mut methods, 0);
        push_u16(&mut methods, 0);
        push_u16(&mut methods, 0);

        push_u32(&mut methods, m_check);
        push_i32(&mut methods, 1);
        push_i32(&mut methods, 2);
        push_i32(&mut methods, 0);
        push_i32(&mut methods, -1);
        push_u32(&mut methods, 0x0600_0002);
        push_u16(&mut methods, 0x0006);
        push_u16(&mut methods, 0);
        push_u16(&mut methods, 0);
        push_u16(&mut methods, 1);

        let mut types = Vec::new();
        let mut t0 = vec![0u8; 88];
        t0[0..4].copy_from_slice(&t_obj.to_le_bytes());
        t0[4..8].copy_from_slice(&ns_sys.to_le_bytes());
        t0[12..16].copy_from_slice(&(-1i32).to_le_bytes());
        t0[16..20].copy_from_slice(&(-1i32).to_le_bytes());
        t0[32..36].copy_from_slice(&(-1i32).to_le_bytes());
        t0[36..40].copy_from_slice(&(-1i32).to_le_bytes());
        t0[84..88].copy_from_slice(&0x0200_0001u32.to_le_bytes());
        types.extend_from_slice(&t0);

        let mut t1 = vec![0u8; 88];
        t1[0..4].copy_from_slice(&t_player.to_le_bytes());
        t1[4..8].copy_from_slice(&ns_game.to_le_bytes());
        t1[12..16].copy_from_slice(&(-1i32).to_le_bytes());
        t1[16..20].copy_from_slice(&0i32.to_le_bytes());
        t1[32..36].copy_from_slice(&0i32.to_le_bytes());
        t1[36..40].copy_from_slice(&0i32.to_le_bytes());
        t1[64..66].copy_from_slice(&2u16.to_le_bytes());
        t1[68..70].copy_from_slice(&2u16.to_le_bytes());
        t1[84..88].copy_from_slice(&0x0200_0002u32.to_le_bytes());
        types.extend_from_slice(&t1);

        let mut images = Vec::new();
        let mut i0 = vec![0u8; 40];
        i0[0..4].copy_from_slice(&img_mscorlib.to_le_bytes());
        i0[4..8].copy_from_slice(&0i32.to_le_bytes());
        i0[8..12].copy_from_slice(&0i32.to_le_bytes());
        i0[12..16].copy_from_slice(&1u32.to_le_bytes());
        i0[20..24].copy_from_slice(&0x0000_0001u32.to_le_bytes());
        images.extend_from_slice(&i0);

        let mut i1 = vec![0u8; 40];
        i1[0..4].copy_from_slice(&img_game.to_le_bytes());
        i1[4..8].copy_from_slice(&1i32.to_le_bytes());
        i1[8..12].copy_from_slice(&1i32.to_le_bytes());
        i1[12..16].copy_from_slice(&1u32.to_le_bytes());
        i1[20..24].copy_from_slice(&0x0000_0002u32.to_le_bytes());
        images.extend_from_slice(&i1);

        if version >= 38 {
            let mut lit_offs = Vec::new();
            push_u32(&mut lit_offs, s1_off);
            push_u32(&mut lit_offs, s2_off);
            push_u32(&mut lit_offs, str_lit_data.len() as u32);

            let mut t0_v39 = vec![0u8; 82];
            t0_v39[0..4].copy_from_slice(&t_obj.to_le_bytes());
            t0_v39[4..8].copy_from_slice(&ns_sys.to_le_bytes());
            t0_v39[8..12].copy_from_slice(&0i32.to_le_bytes());
            t0_v39[12..16].copy_from_slice(&(-1i32).to_le_bytes());
            t0_v39[16..20].copy_from_slice(&(-1i32).to_le_bytes());
            t0_v39[20..22].copy_from_slice(&(-1i16).to_le_bytes());
            t0_v39[26..30].copy_from_slice(&(-1i32).to_le_bytes());
            t0_v39[30..34].copy_from_slice(&(-1i32).to_le_bytes());
            t0_v39[78..82].copy_from_slice(&0x0200_0001u32.to_le_bytes());

            let mut t1_v39 = vec![0u8; 82];
            t1_v39[0..4].copy_from_slice(&t_player.to_le_bytes());
            t1_v39[4..8].copy_from_slice(&ns_game.to_le_bytes());
            t1_v39[8..12].copy_from_slice(&1i32.to_le_bytes());
            t1_v39[12..16].copy_from_slice(&(-1i32).to_le_bytes());
            t1_v39[16..20].copy_from_slice(&0i32.to_le_bytes());
            t1_v39[20..22].copy_from_slice(&(-1i16).to_le_bytes());
            t1_v39[26..30].copy_from_slice(&0i32.to_le_bytes());
            t1_v39[30..34].copy_from_slice(&0i32.to_le_bytes());
            t1_v39[58..60].copy_from_slice(&2u16.to_le_bytes());
            t1_v39[62..64].copy_from_slice(&2u16.to_le_bytes());
            t1_v39[78..82].copy_from_slice(&0x0200_0002u32.to_le_bytes());

            let mut m_v39 = Vec::new();
            push_u32(&mut m_v39, m_update);
            push_u16(&mut m_v39, 1);
            push_i32(&mut m_v39, 1);
            m_v39.extend_from_slice(&[0, 0, 0, 0]);
            push_i32(&mut m_v39, 0);
            m_v39.extend_from_slice(&(-1i16).to_le_bytes());
            push_u32(&mut m_v39, 0x0600_0001);
            push_u16(&mut m_v39, 0x0006);
            push_u16(&mut m_v39, 0);
            push_u16(&mut m_v39, 0);
            push_u16(&mut m_v39, 0);

            push_u32(&mut m_v39, m_check);
            push_u16(&mut m_v39, 1);
            push_i32(&mut m_v39, 2);
            m_v39.extend_from_slice(&[0, 0, 0, 0]);
            push_i32(&mut m_v39, 0);
            m_v39.extend_from_slice(&(-1i16).to_le_bytes());
            push_u32(&mut m_v39, 0x0600_0002);
            push_u16(&mut m_v39, 0x0006);
            push_u16(&mut m_v39, 0);
            push_u16(&mut m_v39, 0);
            push_u16(&mut m_v39, 1);

            let mut imgs_v39 = Vec::new();
            let mut im0 = vec![0u8; 36];
            im0[0..4].copy_from_slice(&img_mscorlib.to_le_bytes());
            im0[4..8].copy_from_slice(&0i32.to_le_bytes());
            im0[8..10].copy_from_slice(&0u16.to_le_bytes());
            im0[10..12].copy_from_slice(&1u16.to_le_bytes());
            imgs_v39.extend_from_slice(&im0);
            let mut im1 = vec![0u8; 36];
            im1[0..4].copy_from_slice(&img_game.to_le_bytes());
            im1[4..8].copy_from_slice(&1i32.to_le_bytes());
            im1[8..10].copy_from_slice(&1u16.to_le_bytes());
            im1[10..12].copy_from_slice(&1u16.to_le_bytes());
            imgs_v39.extend_from_slice(&im1);

            let mut out = vec![0u8; 380];
            out[0..4].copy_from_slice(&crate::il2cpp_meta::IL2CPP_METADATA_MAGIC.to_le_bytes());
            out[4..8].copy_from_slice(&version.to_le_bytes());
            let append = |buf: &mut Vec<u8>, chunk: &[u8]| -> (u32, u32) {
                let off = buf.len() as u32;
                buf.extend_from_slice(chunk);
                (off, chunk.len() as u32)
            };
            let (sl_o, sl_s) = append(&mut out, &lit_offs);
            let (sld_o, sld_s) = append(&mut out, &str_lit_data);
            let (st_o, st_s) = append(&mut out, &pool);
            let (m_o, m_s) = append(&mut out, &m_v39);
            let (p_o, p_s) = append(&mut out, &params);
            let (f_o, f_s) = append(&mut out, &fields);
            let mut t_v39 = Vec::new();
            t_v39.extend_from_slice(&t0_v39);
            t_v39.extend_from_slice(&t1_v39);
            let (t_o, t_s) = append(&mut out, &t_v39);
            let (im_o, im_s) = append(&mut out, &imgs_v39);
            let eof = out.len() as u32;
            let mut put_triple = |idx: usize, off: u32, sz: u32, cnt: u32| {
                let p = 8 + idx * 12;
                out[p..p + 4].copy_from_slice(&off.to_le_bytes());
                out[p + 4..p + 8].copy_from_slice(&sz.to_le_bytes());
                out[p + 8..p + 12].copy_from_slice(&cnt.to_le_bytes());
            };
            for idx in 0..31 {
                put_triple(idx, eof, 0, 0);
            }
            put_triple(0, sl_o, sl_s, 3);
            put_triple(1, sld_o, sld_s, sld_s);
            put_triple(2, st_o, st_s, st_s);
            put_triple(5, m_o, m_s, 2);
            put_triple(10, p_o, p_s, 1);
            put_triple(11, f_o, f_s, 2);
            put_triple(19, t_o, t_s, 2);
            put_triple(20, im_o, im_s, 2);
            return out;
        }

        let _ = empty;
        let mut out = vec![0u8; 256];
        out[0..4].copy_from_slice(&crate::il2cpp_meta::IL2CPP_METADATA_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&version.to_le_bytes());

        let append = |buf: &mut Vec<u8>, chunk: &[u8]| -> (u32, u32) {
            let off = buf.len() as u32;
            buf.extend_from_slice(chunk);
            (off, chunk.len() as u32)
        };
        let (sl_o, sl_s) = append(&mut out, &str_lits);
        let (sld_o, sld_s) = append(&mut out, &str_lit_data);
        let (st_o, st_s) = append(&mut out, &pool);
        let (m_o, m_s) = append(&mut out, &methods);
        let (p_o, p_s) = append(&mut out, &params);
        let (f_o, f_s) = append(&mut out, &fields);
        let (t_o, t_s) = append(&mut out, &types);
        let (im_o, im_s) = append(&mut out, &images);

        put_range(&mut out, 8, sl_o, sl_s);
        put_range(&mut out, 16, sld_o, sld_s);
        put_range(&mut out, 24, st_o, st_s);
        put_range(&mut out, 48, m_o, m_s);
        put_range(&mut out, 88, p_o, p_s);
        put_range(&mut out, 96, f_o, f_s);
        put_range(&mut out, 160, t_o, t_s);
        let img_hdr = if version < 29 { 184 } else { 168 };
        put_range(&mut out, img_hdr, im_o, im_s);
        out
    }

    fn build_pe64_fixture(include_xcu: bool) -> Vec<u8> {
        let image_base: u64 = 0x1800_0000;
        let text_rva: u32 = 0x1000;
        let rdata_rva: u32 = 0x2000;
        let xcu_rva: u32 = 0x3000;

        let text_va = image_base + text_rva as u64;
        let rdata_va = image_base + rdata_rva as u64;
        let xcu_va = image_base + xcu_rva as u64;

        let m_update_va = text_va;
        let m_check_va = text_va + 0x20;
        let init_stub_va = text_va + 0x40;

        let mut rdata = vec![0u8; 0x400];
        let s_mscorlib_va = rdata_va;
        rdata[0x00..0x0d].copy_from_slice(b"mscorlib.dll\0");
        let s_game_va = rdata_va + 0x10;
        rdata[0x10..0x24].copy_from_slice(b"Assembly-CSharp.dll\0");

        let t0_va = rdata_va + 0x40;
        rdata[0x40..0x48].copy_from_slice(&0u64.to_le_bytes());
        rdata[0x48..0x4c].copy_from_slice(&0x0012_0000u32.to_le_bytes());
        let t1_va = rdata_va + 0x50;
        rdata[0x50..0x58].copy_from_slice(&0u64.to_le_bytes());
        rdata[0x58..0x5c].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        let t2_va = rdata_va + 0x60;
        rdata[0x60..0x68].copy_from_slice(&0u64.to_le_bytes());
        rdata[0x68..0x6c].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        let types_arr_va = rdata_va + 0x70;
        rdata[0x70..0x78].copy_from_slice(&t0_va.to_le_bytes());
        rdata[0x78..0x80].copy_from_slice(&t1_va.to_le_bytes());
        rdata[0x80..0x88].copy_from_slice(&t2_va.to_le_bytes());

        let f_offsets_t1_va = rdata_va + 0x90;
        rdata[0x90..0x94].copy_from_slice(&0x10u32.to_le_bytes());
        rdata[0x94..0x98].copy_from_slice(&0x6767_6767u32.to_le_bytes());
        let field_off_arr_va = rdata_va + 0xa0;
        rdata[0xa0..0xa8].copy_from_slice(&0u64.to_le_bytes());
        rdata[0xa8..0xb0].copy_from_slice(&f_offsets_t1_va.to_le_bytes());

        let game_mptrs_va = rdata_va + 0xc0;
        rdata[0xc0..0xc8].copy_from_slice(&m_update_va.to_le_bytes());
        rdata[0xc8..0xd0].copy_from_slice(&m_check_va.to_le_bytes());

        let mod_mscorlib_va = rdata_va + 0xe0;
        rdata[0xe0..0xe8].copy_from_slice(&s_mscorlib_va.to_le_bytes());
        rdata[0xe8..0xf0].copy_from_slice(&0u64.to_le_bytes());
        rdata[0xf0..0xf8].copy_from_slice(&0u64.to_le_bytes());

        let mod_game_va = rdata_va + 0x100;
        rdata[0x100..0x108].copy_from_slice(&s_game_va.to_le_bytes());
        rdata[0x108..0x110].copy_from_slice(&2u64.to_le_bytes());
        rdata[0x110..0x118].copy_from_slice(&game_mptrs_va.to_le_bytes());

        let mods_arr_va = rdata_va + 0x120;
        rdata[0x120..0x128].copy_from_slice(&mod_mscorlib_va.to_le_bytes());
        rdata[0x128..0x130].copy_from_slice(&mod_game_va.to_le_bytes());

        let code_reg_va = rdata_va + 0x180;
        rdata[0x180 + 15 * 8..0x180 + 16 * 8].copy_from_slice(&2u64.to_le_bytes());
        rdata[0x180 + 16 * 8..0x180 + 17 * 8].copy_from_slice(&mods_arr_va.to_le_bytes());

        let meta_reg_va = rdata_va + 0x280;
        rdata[0x280 + 6 * 8..0x280 + 7 * 8].copy_from_slice(&3u64.to_le_bytes());
        rdata[0x280 + 7 * 8..0x280 + 8 * 8].copy_from_slice(&types_arr_va.to_le_bytes());
        rdata[0x280 + 10 * 8..0x280 + 11 * 8].copy_from_slice(&2u64.to_le_bytes());
        rdata[0x280 + 11 * 8..0x280 + 12 * 8].copy_from_slice(&field_off_arr_va.to_le_bytes());
        rdata[0x280 + 12 * 8..0x280 + 13 * 8].copy_from_slice(&2u64.to_le_bytes());

        let mut text = vec![0x90u8; 0x200];
        let call_disp = (m_check_va as i64 - (m_update_va + 5) as i64) as i32;
        text[0] = 0xe8;
        text[1..5].copy_from_slice(&call_disp.to_le_bytes());
        text[5] = 0xc3;

        text[0x20..0x24].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00]);
        text[0x24..0x26].copy_from_slice(&[0x00, 0xc3]);

        let lea_rcx_disp = (code_reg_va as i64 - (init_stub_va + 7) as i64) as i32;
        let lea_rdx_disp = (meta_reg_va as i64 - (init_stub_va + 14) as i64) as i32;
        text[0x40..0x43].copy_from_slice(&[0x48, 0x8d, 0x0d]);
        text[0x43..0x47].copy_from_slice(&lea_rcx_disp.to_le_bytes());
        text[0x47..0x4a].copy_from_slice(&[0x48, 0x8d, 0x15]);
        text[0x4a..0x4e].copy_from_slice(&lea_rdx_disp.to_le_bytes());
        let jmp_disp = (m_check_va as i64 - (init_stub_va + 14 + 5) as i64) as i32;
        text[0x4e] = 0xe9;
        text[0x4f..0x53].copy_from_slice(&jmp_disp.to_le_bytes());

        let mut xcu = vec![0u8; 0x200];
        if include_xcu {
            xcu[0..8].copy_from_slice(&init_stub_va.to_le_bytes());
        }

        let num_sections: u16 = if include_xcu { 3 } else { 2 };
        let pe_off = 0x80u32;
        let opt_size = 0xf0u16;
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        let c = pe_off as usize;
        pe[c..c + 4].copy_from_slice(b"PE\0\0");
        pe[c + 4..c + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[c + 6..c + 8].copy_from_slice(&num_sections.to_le_bytes());
        pe[c + 20..c + 22].copy_from_slice(&opt_size.to_le_bytes());
        pe[c + 22..c + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        let o = c + 24;
        pe[o..o + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[o + 16..o + 20].copy_from_slice(&text_rva.to_le_bytes());
        pe[o + 24..o + 32].copy_from_slice(&image_base.to_le_bytes());
        pe[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[o + 56..o + 60]
            .copy_from_slice(&(if include_xcu { 0x4000u32 } else { 0x3000u32 }).to_le_bytes());
        pe[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes());

        let mut write_sec = |idx: usize,
                             name: &[u8; 8],
                             vsize: u32,
                             rva: u32,
                             raw_sz: u32,
                             raw_ptr: u32,
                             chars: u32| {
            let s = o + opt_size as usize + idx * 40;
            pe[s..s + 8].copy_from_slice(name);
            pe[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
            pe[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
            pe[s + 16..s + 20].copy_from_slice(&raw_sz.to_le_bytes());
            pe[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
        };
        write_sec(
            0,
            b".text\0\0\0",
            0x200,
            text_rva,
            0x200,
            0x400,
            0x6000_0020,
        );
        write_sec(
            1,
            b".rdata\0\0",
            0x400,
            rdata_rva,
            0x400,
            0x600,
            0x4000_0040,
        );
        if include_xcu {
            write_sec(2, b".CRT$XCU", 0x200, xcu_rva, 0x200, 0xa00, 0x4000_0040);
        }
        let _ = xcu_va;
        pe.extend_from_slice(&text);
        pe.extend_from_slice(&rdata);
        if include_xcu {
            pe.extend_from_slice(&xcu);
        }
        pe
    }

    fn build_elf64_arm64_fixture() -> Vec<u8> {
        let base: u64 = 0x400000;
        let text_va = base + 0x1000;
        let data_va = base + 0x2000;
        let init_va = base + 0x3000;

        let m_update_va = text_va;
        let m_check_va = text_va + 0x20;
        let init_stub_va = text_va + 0x40;

        let mut text = vec![0u8; 0x200];
        let ret_arm64 = 0xd65f_03c0u32;
        text[0..4].copy_from_slice(&ret_arm64.to_le_bytes());
        text[0x20..0x24].copy_from_slice(&ret_arm64.to_le_bytes());
        let code_reg_va = data_va + 0x180;
        let meta_reg_va = data_va + 0x280;
        let encode_adrp = |rd: u32, pc: u64, target: u64| -> u32 {
            let imm = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
            let immlo = ((imm as u32) & 0x3) << 29;
            let immhi = (((imm as u32) >> 2) & 0x7_ffff) << 5;
            0x9000_0000 | immlo | immhi | rd
        };
        let encode_add_imm = |rd: u32, rn: u32, imm12: u32| -> u32 {
            0x9100_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rd
        };
        let i0 = encode_adrp(0, init_stub_va, code_reg_va);
        let i1 = encode_add_imm(0, 0, (code_reg_va & 0xfff) as u32);
        let i2 = encode_adrp(1, init_stub_va + 8, meta_reg_va);
        let i3 = encode_add_imm(1, 1, (meta_reg_va & 0xfff) as u32);
        let i4 = 0x1400_0000u32
            | (((m_check_va as i64 - (init_stub_va + 16) as i64) >> 2) as u32 & 0x03ff_ffff);
        text[0x40..0x44].copy_from_slice(&i0.to_le_bytes());
        text[0x44..0x48].copy_from_slice(&i1.to_le_bytes());
        text[0x48..0x4c].copy_from_slice(&i2.to_le_bytes());
        text[0x4c..0x50].copy_from_slice(&i3.to_le_bytes());
        text[0x50..0x54].copy_from_slice(&i4.to_le_bytes());

        let mut data_sec = vec![0u8; 0x400];
        let s_mscorlib_va = data_va;
        data_sec[0..13].copy_from_slice(b"mscorlib.dll\0");
        let s_game_va = data_va + 0x10;
        data_sec[0x10..0x24].copy_from_slice(b"Assembly-CSharp.dll\0");
        let types_arr_va = data_va + 0x70;
        let t0_va = data_va + 0x40;
        data_sec[0x48..0x4c].copy_from_slice(&0x0012_0000u32.to_le_bytes());
        data_sec[0x70..0x78].copy_from_slice(&t0_va.to_le_bytes());
        let f_off_t1 = data_va + 0x90;
        data_sec[0x90..0x94].copy_from_slice(&0x18u32.to_le_bytes());
        let f_off_arr = data_va + 0xa0;
        data_sec[0xa8..0xb0].copy_from_slice(&f_off_t1.to_le_bytes());
        let game_mptrs_va = data_va + 0xc0;
        data_sec[0xc0..0xc8].copy_from_slice(&m_update_va.to_le_bytes());
        data_sec[0xc8..0xd0].copy_from_slice(&m_check_va.to_le_bytes());
        let mod_m_va = data_va + 0xe0;
        data_sec[0xe0..0xe8].copy_from_slice(&s_mscorlib_va.to_le_bytes());
        let mod_g_va = data_va + 0x100;
        data_sec[0x100..0x108].copy_from_slice(&s_game_va.to_le_bytes());
        data_sec[0x108..0x110].copy_from_slice(&2u64.to_le_bytes());
        data_sec[0x110..0x118].copy_from_slice(&game_mptrs_va.to_le_bytes());
        let mods_arr_va = data_va + 0x120;
        data_sec[0x120..0x128].copy_from_slice(&mod_m_va.to_le_bytes());
        data_sec[0x128..0x130].copy_from_slice(&mod_g_va.to_le_bytes());
        data_sec[0x180 + 15 * 8..0x180 + 16 * 8].copy_from_slice(&2u64.to_le_bytes());
        data_sec[0x180 + 16 * 8..0x180 + 17 * 8].copy_from_slice(&mods_arr_va.to_le_bytes());
        data_sec[0x280 + 6 * 8..0x280 + 7 * 8].copy_from_slice(&1u64.to_le_bytes());
        data_sec[0x280 + 7 * 8..0x280 + 8 * 8].copy_from_slice(&types_arr_va.to_le_bytes());
        data_sec[0x280 + 10 * 8..0x280 + 11 * 8].copy_from_slice(&2u64.to_le_bytes());
        data_sec[0x280 + 11 * 8..0x280 + 12 * 8].copy_from_slice(&f_off_arr.to_le_bytes());
        data_sec[0x280 + 12 * 8..0x280 + 13 * 8].copy_from_slice(&2u64.to_le_bytes());

        let mut init_arr = vec![0u8; 0x100];
        init_arr[0..8].copy_from_slice(&init_stub_va.to_le_bytes());

        let shstrtab = b"\0.text\0.data\0.init_array\0.shstrtab\0";
        let mut elf = vec![0u8; 0x1000];
        elf[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&text_va.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        let shoff = 0x1740u64;
        elf[40..48].copy_from_slice(&shoff.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&5u16.to_le_bytes());
        elf[62..64].copy_from_slice(&4u16.to_le_bytes());

        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&base.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&base.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&0x1800u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1800u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        elf.extend_from_slice(&text);
        elf.extend_from_slice(&data_sec);
        elf.extend_from_slice(&init_arr);
        let shstr_off = elf.len() as u64;
        elf.extend_from_slice(shstrtab);
        while elf.len() < shoff as usize {
            elf.push(0);
        }
        let mut add_sh = |name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64| {
            push_u32(&mut elf, name);
            push_u32(&mut elf, ty);
            push_u64(&mut elf, flags);
            push_u64(&mut elf, addr);
            push_u64(&mut elf, off);
            push_u64(&mut elf, sz);
            push_u32(&mut elf, 0);
            push_u32(&mut elf, 0);
            push_u64(&mut elf, 8);
            push_u64(&mut elf, 0);
        };
        add_sh(0, 0, 0, 0, 0, 0);
        add_sh(1, 1, 6, text_va, 0x1000, text.len() as u64);
        add_sh(7, 1, 3, data_va, 0x1200, data_sec.len() as u64);
        add_sh(13, 14, 3, init_va, 0x1600, init_arr.len() as u64);
        add_sh(25, 3, 0, 0, shstr_off, shstrtab.len() as u64);
        elf
    }

    fn query_fixture(configure: impl FnOnce(&mut Il2CppSession)) -> Il2CppManager {
        let simd = SimdBackend::detect();
        let binary = LoadedBinary::from_bytes(PathBuf::new(), build_pe64_fixture(true)).unwrap();
        let meta =
            ParsedMetadata::from_bytes(PathBuf::new(), build_synthetic_metadata(39), simd).unwrap();
        let resolved = resolve_binary_metadata(&binary, &meta, simd, None, None);
        let mut session = Il2CppSession {
            id: "fixture".into(),
            binary,
            meta,
            resolved,
            simd,
        };
        configure(&mut session);
        let manager = Il2CppManager::default();
        manager
            .sessions
            .write()
            .unwrap()
            .insert(session.id.clone(), Arc::new(session));
        manager
    }

    #[tokio::test]
    async fn absent_name_skips_preserve_the_page_and_generated_separators() {
        let manager = query_fixture(|_| {});
        let session = manager.get_session("fixture").unwrap();
        let absent = "xx_NoSuchLabel_7291";
        assert!(session.excludes_name(Some(absent)));
        for op in ["types", "methods"] {
            let page = manager
                .dispatch(
                    op,
                    json!({"session_id":"fixture","query":absent,"offset":17,"limit":5}),
                )
                .await
                .unwrap();
            assert_eq!(page, session.name_page(op, 17, 5, (0, Vec::new())));
        }
        for query in ["Core.Player", "Object+Player", "Controller::Update"] {
            assert!(!session.excludes_name(Some(query)));
        }
    }

    #[tokio::test]
    async fn query_qualified_names_span_owner_and_method() {
        let manager = query_fixture(|_| {});
        for query in [
            "Game.Core.PlayerController::Update",
            "r::U",
            "controller::up",
        ] {
            let result = manager
                .dispatch("methods", json!({"session_id":"fixture","query":query}))
                .await
                .unwrap();
            assert_eq!(result["total"], 1, "{query}");
            assert_eq!(
                result["methods"][0]["full_name"],
                "Game.Core.PlayerController::Update"
            );
        }
    }

    #[tokio::test]
    async fn method_filter_uses_the_queried_declaring_type() {
        let manager = query_fixture(|session| {
            let mut bytes = build_synthetic_metadata(39);
            let offset = session.meta.tables.methods.offset as usize + 4;
            bytes[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
            session.meta = ParsedMetadata::from_bytes(PathBuf::new(), bytes, session.simd).unwrap();
        });
        let result = manager
            .dispatch(
                "methods",
                json!({"session_id":"fixture","assembly":"mscorlib","query":"Update"}),
            )
            .await
            .unwrap();
        assert_eq!(result["total"], 1);
        assert_eq!(result["methods"][0]["full_name"], "System.Object::Update");
    }

    #[tokio::test]
    async fn query_nested_names_span_parent_and_child() {
        let manager = query_fixture(|session| {
            let types = &mut session.meta.type_defs;
            types[1].declaring_type_index = types[0].byval_type_index;
        });
        for (operation, total) in [("types", 1), ("methods", 2)] {
            let result = manager
                .dispatch(
                    operation,
                    json!({"session_id":"fixture","query":"Object+Player"}),
                )
                .await
                .unwrap();
            assert_eq!(result["total"], total, "{operation}");
        }
        for operation in ["types", "methods"] {
            let parent = manager
                .dispatch(
                    operation,
                    json!({"session_id":"fixture","query":"System.Object","assembly":"CSharp"}),
                )
                .await
                .unwrap();
            assert_eq!(parent["total"], if operation == "types" { 1 } else { 2 });
        }
        let raw_namespace = manager
            .dispatch("types", json!({"session_id":"fixture","query":"Game.Core"}))
            .await
            .unwrap();
        assert_eq!(raw_namespace["total"], 1);
    }

    #[tokio::test]
    async fn query_pages_preserve_totals_order_and_boundary_offsets() {
        let manager = query_fixture(|_| {});
        for (operation, total_field) in [
            ("assemblies", "total"),
            ("types", "total"),
            ("methods", "total"),
            ("strings", "total_matches"),
        ] {
            let all = manager
                .dispatch(operation, json!({"session_id":"fixture"}))
                .await
                .unwrap();
            assert_eq!(all[total_field], 2, "{operation}");
            for offset in [0, 1, 2, usize::MAX] {
                let result = manager
                    .dispatch(
                        operation,
                        json!({"session_id":"fixture","offset":offset,"limit":1}),
                    )
                    .await
                    .unwrap();
                assert_eq!(result[total_field], all[total_field]);
                assert_eq!(result["offset"], offset);
                assert_eq!(
                    result[operation].as_array().unwrap().len(),
                    usize::from(offset < 2)
                );
                if offset < 2 {
                    assert_eq!(result[operation][0], all[operation][offset]);
                }
            }
        }
        let result = manager
            .dispatch(
                "methods",
                json!({
                    "session_id":"fixture",
                    "assembly":"CSharp",
                    "type_name":"Controller",
                    "namespace":"Core",
                    "query":"PLAYER",
                    "limit":1,
                    "offset":1
                }),
            )
            .await
            .unwrap();
        assert_eq!(result["total"], 2);
        assert_eq!(result["methods"][0]["method_index"], 1);
        let result = manager
            .dispatch(
                "strings",
                json!({"session_id":"fixture","query":"player","case_sensitive":true}),
            )
            .await
            .unwrap();
        assert_eq!(result["total_matches"], 0);
        let result = manager
            .dispatch(
                "strings",
                json!({"session_id":"fixture","query":"player","case_sensitive":false}),
            )
            .await
            .unwrap();
        assert_eq!(result["total_matches"], 1);
        assert_eq!(result["strings"][0]["value"], "PlayerReady");
    }

    #[tokio::test]
    async fn query_literals_validate_utf8_and_keep_embedded_nuls() {
        let manager = query_fixture(|session| {
            let meta = &mut session.meta;
            let base = meta.tables.string_literal_data.offset as usize;
            meta.data[base] = 0xff;
            let start = base + meta.string_literals[1].data_index as usize;
            meta.data[start..start + 4].copy_from_slice("é\0Y".as_bytes());
        });
        for (query, case_sensitive, total) in [
            ("", false, 1),
            ("SECRET", false, 0),
            ("SECRET", true, 0),
            ("é\0Y", true, 1),
            ("é\0y", true, 0),
            ("é\0y", false, 1),
            ("É\0Y", false, 0),
        ] {
            let result = manager
                .dispatch(
                    "strings",
                    json!({"session_id":"fixture","query":query,"case_sensitive":case_sensitive}),
                )
                .await
                .unwrap();
            assert_eq!(
                result["total_matches"], total,
                "{query:?}, {case_sensitive}"
            );
            if total > 0 {
                assert_eq!(result["strings"][0]["value"], "é\0YerReady");
            }
        }
    }

    #[tokio::test]
    async fn query_unresolved_methods_keep_their_indices() {
        let manager = query_fixture(|session| {
            session.resolved.method_addrs[0] = None;
            session.meta.methods[0].declaring_type = -1;
        });
        let result = manager
            .dispatch(
                "methods",
                json!({"session_id":"fixture","query":"::Update"}),
            )
            .await
            .unwrap();
        assert_eq!(result["total"], 1);
        assert_eq!(result["methods"][0]["method_index"], 0);
        let resolved = manager
            .dispatch(
                "methods",
                json!({"session_id":"fixture","only_resolved":true}),
            )
            .await
            .unwrap();
        assert_eq!(resolved["total"], 1);
        assert_eq!(resolved["methods"][0]["method_index"], 1);
    }

    #[test]
    fn manual_registration_keeps_unknown_addresses_and_skips_discovery() {
        let simd = SimdBackend::detect();
        let bin = LoadedBinary::from_bytes(PathBuf::new(), build_pe64_fixture(true)).unwrap();
        let meta =
            ParsedMetadata::from_bytes(PathBuf::new(), build_synthetic_metadata(29), simd).unwrap();
        let automatic = resolve_binary_metadata(&bin, &meta, simd, None, None).registrations;
        assert!(automatic.code_registration.is_some());
        assert!(automatic.metadata_registration.is_some());

        for (code, metadata) in [(Some(0), None), (None, Some(0))] {
            let manual = resolve_binary_metadata(&bin, &meta, simd, code, metadata).registrations;
            assert_eq!(manual.provenance, "manual_override");
            assert_eq!(manual.code_registration, code);
            assert_eq!(manual.metadata_registration, metadata);
            assert_eq!(manual.code_reg_layout, None);
            assert_eq!(manual.meta_reg_layout, None);
            assert_eq!(manual.codegen_modules_matched, 0);
        }
    }

    #[tokio::test]
    async fn il2cpp_engine_pe_iced_simd_arm64_and_v39() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("umbra_il2cpp_engine_{stamp}"));
        fs::create_dir_all(&tmp).unwrap();

        let pe_xcu = tmp.join("GameAssembly.dll");
        let pe_scan = tmp.join("GameAssembly_noxcu.dll");
        let elf_arm = tmp.join("libil2cpp.so");
        let meta_v29 = tmp.join("global-metadata-v29.dat");
        let meta_v39 = tmp.join("global-metadata-v39.dat");
        fs::write(&pe_xcu, build_pe64_fixture(true)).unwrap();
        fs::write(&pe_scan, build_pe64_fixture(false)).unwrap();
        fs::write(&elf_arm, build_elf64_arm64_fixture()).unwrap();
        fs::write(&meta_v29, build_synthetic_metadata(29)).unwrap();
        fs::write(&meta_v39, build_synthetic_metadata(39)).unwrap();

        let mgr = Il2CppManager::default();
        let opened = mgr
            .dispatch(
                "open",
                json!({ "binary_path": pe_xcu, "metadata_path": meta_v29 }),
            )
            .await
            .unwrap();
        let sid = opened["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            opened["registrations"]["provenance"],
            "codegen_register_iced"
        );
        assert_eq!(opened["counts"]["resolved_methods"], 2);
        assert_eq!(opened["counts"]["suspicious_field_offsets_rejected"], 1);

        let types = mgr
            .dispatch("types", json!({ "session_id": sid, "query": "player" }))
            .await
            .unwrap();
        assert_eq!(types["total"], 1);
        assert_eq!(types["types"][0]["full_name"], "Game.Core.PlayerController");

        let layout = mgr
            .dispatch(
                "type_layout",
                json!({ "session_id": sid, "full_name": "Game.Core.PlayerController" }),
            )
            .await
            .unwrap();
        assert_eq!(layout["fields"][0]["offset"], "0x10");
        assert_eq!(layout["fields"][0]["provenance"], "native_table");
        assert!(layout["fields"][1]["offset"].is_null());
        assert_eq!(layout["fields"][1]["provenance"], "unresolved");
        assert_eq!(layout["fields"][1]["suspicious_raw"], "0x67676767");

        let rev = mgr
            .dispatch(
                "method_at",
                json!({ "session_id": sid, "address": "0x18001022", "from": "va" }),
            )
            .await
            .unwrap();
        assert_eq!(rev["full_name"], "Game.Core.PlayerController::CheckLicense");
        assert_eq!(rev["offset_in_method"], 2);

        let strs = mgr
            .dispatch("strings", json!({ "session_id": sid, "query": "secret" }))
            .await
            .unwrap();
        assert_eq!(strs["total_matches"], 1);
        assert_eq!(strs["strings"][0]["value"], "UMBRA_SECRET_KEY");

        let dis = mgr
            .dispatch(
                "disassemble_method",
                json!({ "session_id": sid, "name": "Update", "stop_at_ret": true }),
            )
            .await
            .unwrap();
        assert_eq!(dis["decoder"], "iced-x86");
        assert_eq!(
            dis["instructions"][0]["target_method"],
            "Game.Core.PlayerController::CheckLicense"
        );

        let exp_dir = tmp.join("export");
        let exp = mgr
            .dispatch(
                "export",
                json!({
                    "session_id": sid,
                    "output_dir": exp_dir,
                    "namespace": "Game.Core",
                    "include_cs_stubs": true
                }),
            )
            .await
            .unwrap();
        assert_eq!(exp["types_exported"], 1);
        assert!(exp_dir.join("il2cpp.h").is_file());
        assert!(exp_dir.join("script.json").is_file());
        assert!(exp_dir.join("stubs.cs").is_file());
        let guard_err = mgr
            .dispatch(
                "export",
                json!({ "session_id": sid, "output_dir": exp_dir, "overwrite": false }),
            )
            .await
            .unwrap_err();
        assert!(matches!(guard_err, DebugError::InvalidParameter { .. }));

        let scan_open = mgr
            .dispatch(
                "open",
                json!({ "binary_path": pe_scan, "metadata_path": meta_v29 }),
            )
            .await
            .unwrap();
        assert_eq!(
            scan_open["registrations"]["provenance"],
            "simd_pointer_scan"
        );
        assert_eq!(scan_open["counts"]["resolved_methods"], 2);

        let arm_open = mgr
            .dispatch(
                "open",
                json!({ "binary_path": elf_arm, "metadata_path": meta_v39 }),
            )
            .await
            .unwrap();
        assert_eq!(
            arm_open["registrations"]["provenance"],
            "codegen_register_capstone"
        );
        assert_eq!(arm_open["metadata"]["version"], 39);
        assert_eq!(arm_open["counts"]["resolved_methods"], 2);

        let sessions = mgr.dispatch("sessions", json!({})).await.unwrap();
        assert_eq!(sessions["count"], 3);
        mgr.dispatch("close", json!({ "session_id": sid }))
            .await
            .unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }
}
