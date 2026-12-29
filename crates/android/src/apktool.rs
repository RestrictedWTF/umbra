use crate::catalogue::{
    ApktoolBuildArgs, ApktoolDecodeArgs, ApktoolInfoArgs, ApktoolInspectManifestArgs,
    DEFAULT_INFO_TIMEOUT_MS, DEFAULT_TIMEOUT_MS,
};
use crate::jadx::{
    ensure_output_dir_ready, find_in_path, run_bounded_cmd, sha256_file, validate_non_empty,
    validate_timeout_ms,
};
use common::{DebugError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

fn resolve_java(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(validate_non_empty(raw, "java_path")?);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("Java executable not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    let name = if cfg!(windows) { "java.exe" } else { "java" };
    if let Some(p) = find_in_path(name) {
        return Ok(p);
    }
    if let Some(jh) = std::env::var_os("JAVA_HOME") {
        let p = PathBuf::from(jh).join("bin").join(name);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(DebugError::NotSupported {
        message: "Java runtime (`java`) not found in PATH or JAVA_HOME".to_string(),
    })
}

fn resolve_apktool_jar(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(validate_non_empty(raw, "apktool_path")?);
        if !p.is_file() {
            return Err(DebugError::NotSupported {
                message: format!("Apktool JAR not found at '{}'", p.display()),
            });
        }
        return Ok(p);
    }
    for env_key in ["UMBRA_APKTOOL_PATH", "UMBRA_APKTOOL_JAR"] {
        if let Some(raw) = std::env::var_os(env_key) {
            let p = PathBuf::from(raw);
            if !p.as_os_str().is_empty() {
                if !p.is_file() {
                    return Err(DebugError::NotSupported {
                        message: format!("{env_key} points to missing file '{}'", p.display()),
                    });
                }
                return Ok(p);
            }
        }
    }
    #[cfg(windows)]
    {
        let default_jar = PathBuf::from(r"C:\Dev\apktool\apktool.jar");
        if default_jar.is_file() {
            return Ok(default_jar);
        }
    }
    if let Some(p) = find_in_path("apktool.jar") {
        return Ok(p);
    }
    Err(DebugError::NotSupported {
        message: "Apktool JAR not found. Place apktool.jar at C:\\Dev\\apktool\\apktool.jar or set UMBRA_APKTOOL_PATH.".to_string(),
    })
}

fn parse_xml_attributes(tag_body: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = tag_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' && bytes[i] != b'>'
    {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' || bytes[i] == b'>' {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let key = tag_body[key_start..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = tag_body[val_start..i].to_string();
        if i < bytes.len() {
            i += 1;
        }
        attrs.insert(key, val);
    }
    attrs
}

fn parse_apktool_yml(path: &Path) -> Option<Value> {
    let content = fs::read_to_string(path).ok()?;
    let mut version_code = None;
    let mut version_name = None;
    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut apk_file_name = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("versionCode:") {
            version_code = Some(v.trim().trim_matches('\'').trim_matches('"').to_string());
        } else if let Some(v) = trimmed.strip_prefix("versionName:") {
            version_name = Some(v.trim().trim_matches('\'').trim_matches('"').to_string());
        } else if let Some(v) = trimmed.strip_prefix("minSdkVersion:") {
            min_sdk = Some(v.trim().trim_matches('\'').trim_matches('"').to_string());
        } else if let Some(v) = trimmed.strip_prefix("targetSdkVersion:") {
            target_sdk = Some(v.trim().trim_matches('\'').trim_matches('"').to_string());
        } else if let Some(v) = trimmed.strip_prefix("apkFileName:") {
            apk_file_name = Some(v.trim().trim_matches('\'').trim_matches('"').to_string());
        }
    }
    Some(json!({
        "apk_file_name": apk_file_name,
        "version_code": version_code,
        "version_name": version_name,
        "min_sdk_version": min_sdk,
        "target_sdk_version": target_sdk,
    }))
}

pub fn parse_android_manifest(raw_path: &Path) -> Result<Value> {
    let (manifest_path, yml_path) = if raw_path.is_dir() {
        (
            raw_path.join("AndroidManifest.xml"),
            raw_path.join("apktool.yml"),
        )
    } else {
        let parent = raw_path.parent().unwrap_or_else(|| Path::new("."));
        (raw_path.to_path_buf(), parent.join("apktool.yml"))
    };
    if !manifest_path.is_file() {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "AndroidManifest.xml not found at '{}'",
                manifest_path.display()
            ),
        });
    }
    let content = fs::read_to_string(&manifest_path)?;

    let mut package = None;
    let mut version_code = None;
    let mut version_name = None;
    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut debuggable = None;
    let mut allow_backup = None;
    let mut permissions = Vec::new();
    let mut activities = Vec::new();
    let mut services = Vec::new();
    let mut receivers = Vec::new();
    let mut providers = Vec::new();

    let mut pos = 0usize;
    while let Some(rel_start) = content[pos..].find('<') {
        let start = pos + rel_start + 1;
        if content[start..].starts_with("!--") {
            if let Some(end_c) = content[start + 3..].find("-->") {
                pos = start + 3 + end_c + 3;
                continue;
            }
            break;
        }
        let Some(rel_end) = content[start..].find('>') else {
            break;
        };
        let tag_body = content[start..start + rel_end].trim();
        pos = start + rel_end + 1;
        if tag_body.starts_with('?') || tag_body.starts_with('/') || tag_body.starts_with('!') {
            continue;
        }
        let tag_name: String = tag_body
            .chars()
            .take_while(|c| !c.is_ascii_whitespace() && *c != '/')
            .collect();
        let attrs = parse_xml_attributes(tag_body);
        match tag_name.as_str() {
            "manifest" => {
                package = attrs.get("package").cloned();
                version_code = attrs.get("android:versionCode").cloned();
                version_name = attrs.get("android:versionName").cloned();
            }
            "uses-sdk" => {
                min_sdk = attrs.get("android:minSdkVersion").cloned();
                target_sdk = attrs.get("android:targetSdkVersion").cloned();
            }
            "application" => {
                debuggable = attrs.get("android:debuggable").map(|v| v == "true");
                allow_backup = attrs.get("android:allowBackup").map(|v| v == "true");
            }
            "uses-permission" => {
                if let Some(name) = attrs.get("android:name") {
                    permissions.push(name.clone());
                }
            }
            "activity" | "activity-alias" => {
                if let Some(name) = attrs.get("android:name") {
                    activities.push(json!({
                        "name": name,
                        "exported": attrs.get("android:exported").map(|v| v == "true"),
                    }));
                }
            }
            "service" => {
                if let Some(name) = attrs.get("android:name") {
                    services.push(json!({
                        "name": name,
                        "exported": attrs.get("android:exported").map(|v| v == "true"),
                    }));
                }
            }
            "receiver" => {
                if let Some(name) = attrs.get("android:name") {
                    receivers.push(json!({
                        "name": name,
                        "exported": attrs.get("android:exported").map(|v| v == "true"),
                    }));
                }
            }
            "provider" => {
                if let Some(name) = attrs.get("android:name") {
                    providers.push(json!({
                        "name": name,
                        "exported": attrs.get("android:exported").map(|v| v == "true"),
                        "authorities": attrs.get("android:authorities"),
                    }));
                }
            }
            _ => {}
        }
    }

    let yml = if yml_path.is_file() {
        parse_apktool_yml(&yml_path)
    } else {
        None
    };

    Ok(json!({
        "manifest_path": manifest_path.display().to_string(),
        "package": package,
        "version_code": version_code,
        "version_name": version_name,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "debuggable": debuggable,
        "allow_backup": allow_backup,
        "permissions": permissions,
        "activities": activities,
        "services": services,
        "receivers": receivers,
        "providers": providers,
        "apktool_yml": yml,
    }))
}

fn count_dir_files(root: &Path) -> (usize, usize) {
    let mut total = 0usize;
    let mut smali = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && total < 50_000 {
                stack.push(p);
            } else if p.is_file() {
                total += 1;
                if p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("smali"))
                {
                    smali += 1;
                }
            }
        }
    }
    (total, smali)
}

pub async fn dispatch(operation: &str, arguments: Value) -> Result<Value> {
    match operation {
        "info" => {
            let args: ApktoolInfoArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_INFO_TIMEOUT_MS)?;
            let java = resolve_java(args.java_path.as_deref())?;
            let jar = resolve_apktool_jar(args.apktool_path.as_deref())?;
            let mut cmd = Command::new(&java);
            cmd.arg("-jar").arg(&jar).arg("--version");
            let (code, stdout, stderr) = run_bounded_cmd(cmd, "apktool", timeout_ms).await?;
            let version = stdout
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_string();
            Ok(json!({
                "apktool_jar": jar.display().to_string(),
                "java_path": java.display().to_string(),
                "exit_code": code,
                "version": version,
                "stderr": stderr,
            }))
        }
        "decode" => {
            let args: ApktoolDecodeArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let apk_path = PathBuf::from(validate_non_empty(&args.apk_path, "apk_path")?);
            if !apk_path.is_file() {
                return Err(DebugError::InvalidParameter {
                    message: format!("apk_path not found: '{}'", apk_path.display()),
                });
            }
            let output_dir = PathBuf::from(validate_non_empty(&args.output_dir, "output_dir")?);
            ensure_output_dir_ready(&output_dir, args.overwrite, "output_dir")?;
            let java = resolve_java(args.java_path.as_deref())?;
            let jar = resolve_apktool_jar(args.apktool_path.as_deref())?;

            let mut cmd = Command::new(&java);
            cmd.arg("-jar").arg(&jar).arg("d");
            if args.overwrite {
                cmd.arg("-f");
            }
            if args.no_src {
                cmd.arg("-s");
            }
            if args.no_res {
                cmd.arg("-r");
            }
            if args.only_main_classes {
                cmd.arg("--only-main-classes");
            }
            cmd.arg("-o").arg(&output_dir).arg(&apk_path);
            let (code, stdout, stderr) = run_bounded_cmd(cmd, "apktool", timeout_ms).await?;
            if code != Some(0) {
                return Err(DebugError::Target {
                    message: format!(
                        "Apktool decode failed (exit {code:?}): {}",
                        if stderr.is_empty() { stdout } else { stderr }
                    ),
                });
            }
            let (total_files, smali_files) = count_dir_files(&output_dir);
            Ok(json!({
                "apk_path": apk_path.display().to_string(),
                "output_dir": output_dir.display().to_string(),
                "exit_code": code,
                "has_manifest": output_dir.join("AndroidManifest.xml").is_file(),
                "has_apktool_yml": output_dir.join("apktool.yml").is_file(),
                "total_files": total_files,
                "smali_files": smali_files,
                "stdout_tail": stdout,
                "stderr_tail": stderr,
            }))
        }
        "build" => {
            let args: ApktoolBuildArgs = serde_json::from_value(arguments)?;
            let timeout_ms = validate_timeout_ms(args.timeout_ms, DEFAULT_TIMEOUT_MS)?;
            let project_dir = PathBuf::from(validate_non_empty(&args.project_dir, "project_dir")?);
            if !project_dir.is_dir() {
                return Err(DebugError::InvalidParameter {
                    message: format!("project_dir not found: '{}'", project_dir.display()),
                });
            }
            let output_apk = PathBuf::from(validate_non_empty(&args.output_apk, "output_apk")?);
            if output_apk.exists() && !args.overwrite {
                return Err(DebugError::InvalidParameter {
                    message: format!(
                        "output_apk '{}' already exists; pass overwrite=true to replace it",
                        output_apk.display()
                    ),
                });
            }
            if let Some(parent) = output_apk.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let java = resolve_java(args.java_path.as_deref())?;
            let jar = resolve_apktool_jar(args.apktool_path.as_deref())?;

            let mut cmd = Command::new(&java);
            cmd.arg("-jar").arg(&jar).arg("b");
            if !args.use_aapt2 {
                cmd.arg("--no-crunch");
            }
            cmd.arg(&project_dir).arg("-o").arg(&output_apk);
            let (code, stdout, stderr) = run_bounded_cmd(cmd, "apktool", timeout_ms).await?;
            if code != Some(0) || !output_apk.is_file() {
                return Err(DebugError::Target {
                    message: format!(
                        "Apktool build failed (exit {code:?}): {}",
                        if stderr.is_empty() { stdout } else { stderr }
                    ),
                });
            }
            let size = output_apk.metadata()?.len();
            let sha256 = sha256_file(&output_apk)?;
            Ok(json!({
                "project_dir": project_dir.display().to_string(),
                "output_apk": output_apk.display().to_string(),
                "size_bytes": size,
                "sha256": sha256,
                "exit_code": code,
                "stdout_tail": stdout,
                "stderr_tail": stderr,
            }))
        }
        "inspect_manifest" => {
            let args: ApktoolInspectManifestArgs = serde_json::from_value(arguments)?;
            let path = PathBuf::from(validate_non_empty(&args.path, "path")?);
            parse_android_manifest(&path)
        }
        other => Err(DebugError::InvalidParameter {
            message: format!("Unknown android.apktool operation '{other}'"),
        }),
    }
}
