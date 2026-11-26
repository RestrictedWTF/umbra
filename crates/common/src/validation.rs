use crate::{DebugError, Result};

const FORBIDDEN_CHARS: &[char] = &[
    '"', '\'', '`', ';', '|', '<', '>', '{', '}', '\n', '\r', '\0',
];

const ALLOWED_META_COMMANDS: &[&str] = &[
    ".reload",
    ".sympath",
    ".srcpath",
    ".symfix",
    ".symopt",
    ".sympath+",
    ".srcpath+",
    ".effmach",
    ".frame",
    ".thread",
    ".process",
    ".context",
    ".formats",
    ".ttime",
    ".time",
    ".lastevent",
    ".exr",
    ".cxr",
    ".ecxr",
    ".trap",
    ".chain",
    ".echo",
    ".cls",
    ".lines",
    ".prefer_dml",
    ".help",
];

const ALLOWED_REGULAR_COMMANDS: &[&str] = &[
    "u",
    "ub",
    "uf",
    "db",
    "dc",
    "dd",
    "dda",
    "ddp",
    "ddu",
    "df",
    "dp",
    "dpa",
    "dpp",
    "dps",
    "dpu",
    "dq",
    "ds",
    "dt",
    "du",
    "dw",
    "dyb",
    "dyd",
    "x",
    "r",
    "k",
    "kb",
    "kc",
    "kd",
    "kp",
    "kv",
    "lm",
    "lmf",
    "lml",
    "lmv",
    "ln",
    "bl",
    "version",
    "vertarget",
];

pub fn validate_command_arg(s: &str) -> Result<String> {
    if let Some(c) = s.chars().find(|c| FORBIDDEN_CHARS.contains(c)) {
        return Err(DebugError::InvalidParameter {
            message: format!("argument contains forbidden character {:?}", c),
        });
    }
    Ok(s.to_string())
}

fn denied(verb: &str) -> DebugError {
    DebugError::InvalidParameter {
        message: format!(
            "Command '{}' is not permitted. This surface is reachable by autonomous agents, so \
             it is restricted to read-only inspection: host/process/file/DLL-loading verbs, alias \
             definition, command chaining, nesting, scripting, and redirection are all denied.",
            verb
        ),
    }
}

pub fn validate_debugger_command(s: &str) -> Result<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(DebugError::InvalidParameter {
            message: "empty command".to_string(),
        });
    }

    if let Some(c) = s.chars().find(|c| {
        FORBIDDEN_CHARS.contains(c)
            || matches!(c, '$' | '@' | '=')
            || (c.is_control() && *c != '\t')
    }) {
        return Err(DebugError::InvalidParameter {
            message: format!(
                "command contains forbidden character {:?}; chaining, nesting, scripting, and \
                 redirection are not allowed",
                c
            ),
        });
    }

    let verb_raw = trimmed.split_whitespace().next().unwrap_or("");
    let verb = verb_raw.to_ascii_lowercase();

    if verb.starts_with("!!") {
        return Err(denied("!! (.shell alias)"));
    }

    if verb.starts_with('.') {
        if !ALLOWED_META_COMMANDS.contains(&verb.as_str()) {
            return Err(denied(verb_raw));
        }
    } else if verb.starts_with('!') {
        return Err(denied(verb_raw));
    } else {
        if !ALLOWED_REGULAR_COMMANDS.contains(&verb.as_str()) {
            return Err(denied(verb_raw));
        }
    }

    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(cmd: &str) -> bool {
        validate_debugger_command(cmd).is_ok()
    }

    #[test]
    fn blocks_host_code_execution_verbs() {
        assert!(!allowed(".shell calc.exe"));
        assert!(!allowed(".shell_quote whoami"));
        assert!(!allowed("!! calc.exe"));
        assert!(!allowed(".create c:\\evil.exe"));
        assert!(!allowed(".attach 4"));
    }

    #[test]
    fn blocks_dll_loading() {
        assert!(!allowed(".load c:\\path\\evil.dll"));
        assert!(!allowed(".loadby evil dbgeng"));
        assert!(!allowed(".LOAD c:\\evil.dll"));
    }

    #[test]
    fn blocks_file_write_verbs() {
        assert!(!allowed(".writemem c:\\x.bin 401000 L100"));
        assert!(!allowed(".dump /f c:\\x.dmp"));
        assert!(!allowed(".logappend c:\\x.log"));
        assert!(!allowed(".logopen c:\\x.log"));
        assert!(!allowed(".write_cmd c:\\x.txt"));
        assert!(!allowed(".dumpcab c:\\x.cab"));
    }

    #[test]
    fn blocks_control_flow_nesting_bypass() {
        assert!(!allowed(".block {.shell calc.exe}"));
        assert!(!allowed(".if (1) {.shell calc.exe}"));
        assert!(!allowed(".foreach (a {x}) {.shell calc}"));
        assert!(!allowed(".for (r $t0=0; @$t0<1; r $t0=@$t0+1) {.shell}"));
    }

    #[test]
    fn blocks_alias_definition_bypass() {
        assert!(!allowed("aS bang .shell"));
        assert!(!allowed("as bang .shell"));
        assert!(!allowed("ad bang"));
    }

    #[test]
    fn blocks_chaining_scripting_and_redirection() {
        assert!(!allowed("u 401000; .shell calc"));
        assert!(!allowed("dd 1000 > c:\\x.bin"));
        assert!(!allowed("$<c:\\script.txt"));
        assert!(!allowed("$$>a<c:\\s.txt arg"));
        assert!(!allowed("$$<c:\\s.txt"));
    }

    #[test]
    fn blocks_empty() {
        assert!(!allowed(""));
        assert!(!allowed("   "));
    }

    #[test]
    fn allows_read_only_inspection() {
        assert!(allowed("u 00401000"));
        assert!(allowed("dd 1000 L4"));
        assert!(allowed("dt nt!_EPROCESS"));
        assert!(allowed("x nt!*CreateFile*"));
        assert!(allowed("r"));
        assert!(allowed("r rax"));
        assert!(allowed("k"));
        assert!(allowed("kb"));
        assert!(allowed("lm"));
        assert!(allowed("bl"));
        assert!(allowed("ln 401000"));
    }

    #[test]
    fn allows_safe_meta_commands() {
        assert!(allowed(".reload"));
        assert!(allowed(".reload /f"));
        assert!(allowed(".sympath"));
        assert!(allowed(".effmach x86"));
        assert!(allowed(".frame 3"));
        assert!(allowed(".process"));
        assert!(allowed(".chain"));
    }

    #[test]
    fn blocks_all_extension_commands_and_dll_autoload_syntax() {
        for command in [
            "!analyze -v",
            "!process 0 0",
            "!handle",
            "!peb",
            "!module.command",
            "!module.load",
            "!C:\\payload\\evil.dll.run",
            "!evil.run",
            " !MODULE.COMMAND ",
        ] {
            assert!(!allowed(command), "accepted {command:?}");
        }
    }

    #[test]
    fn blocks_unknown_regular_commands_and_argument_execution() {
        for command in [
            "unknown_alias",
            "dx @$scriptContents.run()",
            "g",
            "p",
            "eb 401000 90",
            "r rax=1",
            "r $t0",
            "dt ${evil}",
            "u 401000\u{b}.shell calc",
            "bp 401000",
        ] {
            assert!(!allowed(command), "accepted {command:?}");
        }
    }

    #[test]
    fn arg_validator_rejects_metacharacters() {
        assert!(validate_command_arg("nt!_EPROCESS").is_ok());
        assert!(validate_command_arg("-v").is_ok());
        assert!(validate_command_arg("a; .shell").is_err());
        assert!(validate_command_arg("a > b").is_err());
        assert!(validate_command_arg("a {b}").is_err());
    }
}
