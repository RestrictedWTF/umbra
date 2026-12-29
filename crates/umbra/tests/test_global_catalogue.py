import collections
import hashlib
import http.server
import json
import os
from pathlib import Path
import queue
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request


ROOT = Path(__file__).resolve().parents[3]
EXE = Path(os.environ.get("UMBRA_EXE", ROOT / "target/debug/umbra.exe"))
REQUEST_TIMEOUT = float(os.environ.get("UMBRA_TEST_TIMEOUT", "30"))
MODERN_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOL = "2025-11-25"
PROTOCOL = os.environ.get("UMBRA_TEST_PROTOCOL", MODERN_PROTOCOL)
META_PREFIX = "io.modelcontextprotocol/"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

EXPECTED_TOOLS = {
    "umbra_help",
    "umbra_read",
    "umbra_call",
    "native_help",
    "native_call",
    "etw_start",
    "etw_stop",
    "etw_events",
    "ttd_open",
    "ttd_seek",
    "ttd_close",
    "pdb_resolve_type",
    "pdb_list_types",
}

MOCK_IDA_HOST_SOURCE = r'''
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn find_key_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let pos = json.find(&needle)?;
    Some(json[pos + needle.len()..].trim_start())
}

fn parse_string_field(json: &str, key: &str) -> Option<String> {
    let rest = find_key_value(json, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest[1..].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_u64_field(json: &str, key: &str) -> Option<u64> {
    let rest = find_key_value(json, key)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_bool_field(json: &str, key: &str) -> Option<bool> {
    let rest = find_key_value(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn emit(line: &str) -> bool {
    let mut out = io::stdout().lock();
    if out.write_all(line.as_bytes()).is_err() || out.write_all(b"\n").is_err() {
        return false;
    }
    out.flush().is_ok()
}

fn append_log(log_path: Option<&str>, line: &str) {
    if let Some(path) = log_path {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn main() {
    if !emit(r#"{"hello":"umbra-ida-headless","protocol":1,"headless":true,"runtime_contract":1}"#) {
        return;
    }
    let log_path = std::env::var("UMBRA_TEST_IDA_LOG").ok();
    let test_sha = std::env::var("UMBRA_TEST_IDA_SHA256").ok();
    let test_image_base = std::env::var("UMBRA_TEST_IDA_IMAGE_BASE")
        .unwrap_or_else(|_| "0x140000000".to_string());
    let env_disable_python = std::env::var("UMBRA_IDA_DISABLE_PYTHON")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false);
    let mut python_enabled = !env_disable_python;
    let mut db_path = String::new();
    let mut func_name = "sub_140001200".to_string();
    let mut comment_text = String::new();
    let mut saved_count: u64 = 0;

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else {
            break;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        append_log(log_path.as_deref(), trimmed);
        let id = parse_u64_field(trimmed, "id").unwrap_or(0);
        let op = parse_string_field(trimmed, "op").unwrap_or_default();
        let mut exit_after = false;

        let response = match op.as_str() {
            "open_database" => {
                db_path = parse_string_field(trimmed, "path").unwrap_or_default();
                let arg_disable = parse_bool_field(trimmed, "disable_python").unwrap_or(false);
                if arg_disable || env_disable_python {
                    python_enabled = false;
                }
                format!(
                    r#"{{"id":{id},"result":{{"backend":"ida-headless-mock","path":{},"input_path":{},"idb_path":{},"sha256":"deadbeef","file_type":"PE64","processor":"metapc","bitness":64,"image_base":"0x140000000","entry_point":"0x140001000","segments":2,"functions":2,"names":3,"python_enabled":{python_enabled},"auto_analyse":true}}}}"#,
                    json_escape(&db_path),
                    json_escape(&db_path),
                    json_escape(&(db_path.clone() + ".i64")),
                )
            }
            "strings" => {
                let query = parse_string_field(trimmed, "query").unwrap_or_default();
                let mut items = Vec::new();
                if query.is_empty() || "license check failed".contains(&query.to_lowercase()) {
                    items.push(r#"{"address":"0x140005010","length":20,"string_type":"C","value":"license check failed"}"#);
                }
                format!(
                    r#"{{"id":{id},"result":{{"total":{},"offset":0,"strings":[{}],"next_offset":null}}}}"#,
                    items.len(),
                    items.join(",")
                )
            }
            "xrefs_to" => {
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140005010","offset":0,"xrefs":[{{"from":"0x140001234","to":"0x140005010","is_code":false,"type":"Data(Offset)","from_function":{{"name":{},"start":"0x140001200"}}}}],"truncated":false,"next_offset":null}}}}"#,
                    json_escape(&func_name)
                )
            }
            "function_at" => {
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001234","found":true,"name":{},"start":"0x140001200","end":"0x140001280","size":128}}}}"#,
                    json_escape(&func_name)
                )
            }
            "decompile" => {
                let pseudocode = format!(
                    "int __fastcall {func_name}(const char *key)\n{{\n  if (!check_key(key)) {{\n    puts(\"license check failed\");\n    return 0;\n  }}\n  return 1;\n}}\n"
                );
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001200","name":{},"pseudocode":{},"total_lines":8,"truncated":false}}}}"#,
                    json_escape(&func_name),
                    json_escape(&pseudocode)
                )
            }
            "callers" => {
                format!(
                    r#"{{"id":{id},"result":{{"function":{{"address":"0x140001200","name":{}}},"callers":[{{"call_site":"0x140001040","name":"main","address":"0x140001000"}}],"truncated":false}}}}"#,
                    json_escape(&func_name)
                )
            }
            "rename" => {
                let prev = func_name.clone();
                if let Some(next) = parse_string_field(trimmed, "new_name") {
                    func_name = next;
                }
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001200","previous_name":{},"name":{}}}}}"#,
                    json_escape(&prev),
                    json_escape(&func_name)
                )
            }
            "set_comment" => {
                comment_text = parse_string_field(trimmed, "comment").unwrap_or_default();
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001234","repeatable":false,"function_comment":false,"comment":{}}}}}"#,
                    json_escape(&comment_text)
                )
            }
            "get_comment" => {
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001234","comment":{},"repeatable_comment":null,"function_comment":null,"function_repeatable_comment":null}}}}"#,
                    json_escape(&comment_text)
                )
            }
            "declare_type" => {
                let decl = parse_string_field(trimmed, "decl").unwrap_or_default();
                let ok = decl.contains("struct ");
                format!(r#"{{"id":{id},"result":{{"declared":{ok},"replaced":true}}}}"#)
            }
            "set_type" => {
                let decl = parse_string_field(trimmed, "decl").unwrap_or_default();
                format!(
                    r#"{{"id":{id},"result":{{"applied":true,"decl":{}}}}}"#,
                    json_escape(&decl)
                )
            }
            "execute_python" => {
                if !python_enabled {
                    format!(
                        r#"{{"id":{id},"error":{{"code":"not_supported","message":"Python execution is disabled for this IDA session"}}}}"#
                    )
                } else {
                    format!(r#"{{"id":{id},"result":{{"success":true,"stdout":"","stderr":"","result":null,"result_raw":null,"result_is_repr":false}}}}"#)
                }
            }
            "save_database" => {
                saved_count += 1;
                format!(
                    r#"{{"id":{id},"result":{{"saved":true,"save_count":{saved_count},"idb_path":{}}}}}"#,
                    json_escape(&(db_path.clone() + ".i64"))
                )
            }
            "database_info" => {
                let sha_json = match test_sha.as_deref() {
                    Some(val) if !val.trim().is_empty() && val.trim() != "null" => {
                        json_escape(val.trim())
                    }
                    _ => "null".to_string(),
                };
                format!(
                    r#"{{"id":{id},"result":{{"path":{},"idb_path":{},"input_sha256":{sha_json},"arch":"x64","bitness":64,"image_base":{},"entry_point":"0x140001000","function_count":2,"segment_count":2,"string_count":1,"python_enabled":{python_enabled}}}}}"#,
                    json_escape(&db_path),
                    json_escape(&(db_path.clone() + ".i64")),
                    json_escape(&test_image_base),
                )
            }
            "close_database" | "shutdown" => {
                let save = parse_bool_field(trimmed, "save").unwrap_or(false);
                if save {
                    saved_count += 1;
                }
                exit_after = true;
                format!(r#"{{"id":{id},"result":{{"closed":true,"saved":{save}}}}}"#)
            }
            other => {
                format!(
                    r#"{{"id":{id},"error":{{"code":"not_supported","message":{}}}}}"#,
                    json_escape(&format!("Unexpected mock host op '{other}'"))
                )
            }
        };
        if !emit(&response) || exit_after {
            break;
        }
    }
}
'''


def runtime_environment():
    environment = os.environ.copy()
    candidates = []
    if environment.get("UMBRA_DBGENG_DIR"):
        candidates.append(Path(environment["UMBRA_DBGENG_DIR"]))
    candidates.append(EXE.parent)
    for variable in ("PROGRAMFILES(X86)", "PROGRAMFILES"):
        directory = environment.get(variable)
        if directory:
            candidates.append(Path(directory) / "Windows Kits/10/Debuggers/x64")
    candidates.extend(Path(part) for part in environment.get("PATH", "").split(os.pathsep) if part)
    directory = next((entry for entry in candidates if (entry / "dbgeng.dll").is_file()), None)
    if directory:
        directory = directory.resolve()
        if not environment.get("UMBRA_DBGENG_DIR"):
            environment["UMBRA_DBGENG_DIR"] = str(directory)
        environment["PATH"] = str(directory) + os.pathsep + environment.get("PATH", "")
    if not environment.get("UMBRA_GDB") and Path(r"C:\msys64\ucrt64\bin\gdb.exe").is_file():
        environment["UMBRA_GDB"] = r"C:\msys64\ucrt64\bin\gdb.exe"
    if not environment.get("UMBRA_LLDB_DAP"):
        llvm_dap = shutil.which("lldb-dap", path=environment.get("PATH"))
        if not llvm_dap:
            scoop = Path(environment["SCOOP"]) if environment.get("SCOOP") else Path.home() / "scoop"
            candidate = scoop / "apps" / "llvm" / "current" / "bin" / "lldb-dap.exe"
            if candidate.is_file():
                llvm_dap = str(candidate)
        if llvm_dap:
            environment["UMBRA_LLDB_DAP"] = llvm_dap
    if not environment.get("UMBRA_X64DBG_HOST"):
        x64dbg_host = Path(r"C:\Dev\umbra-x64dbg-runtime\umbra-x64dbg-host.exe")
        if x64dbg_host.is_file():
            environment["UMBRA_X64DBG_HOST"] = str(x64dbg_host)
    return environment


class McpError(AssertionError):
    def __init__(self, error):
        self.error = error
        super().__init__(json.dumps(error))


class McpClient:
    def __init__(self, environment_overrides=None, protocol=PROTOCOL):
        if not EXE.is_file():
            raise AssertionError(f"Umbra executable missing: {EXE}")
        if protocol not in (MODERN_PROTOCOL, LEGACY_PROTOCOL):
            raise AssertionError(f"Unsupported UMBRA_TEST_PROTOCOL: {protocol}")
        self.protocol = protocol
        self.messages = queue.Queue()
        self.stderr = collections.deque(maxlen=100)
        self.identifier = 0
        self.responses = {}
        self.outstanding = {}
        self.closed = False
        environment = runtime_environment()
        environment.update(environment_overrides or {})
        self.process = subprocess.Popen(
            [str(EXE)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="strict",
            bufsize=1,
            env=environment,
            creationflags=CREATE_NO_WINDOW,
        )
        self.threads = [
            threading.Thread(target=self._read_stdout, daemon=True),
            threading.Thread(target=self._read_stderr, daemon=True),
        ]
        for thread in self.threads:
            thread.start()
        try:
            if self.protocol == LEGACY_PROTOCOL:
                self.initialize()
            else:
                self.discovery = self.request("server/discover", {})
        except BaseException:
            self.close()
            raise

    def initialize(self):
        result = self.request(
            "initialize",
            {
                "protocolVersion": LEGACY_PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "umbra-catalogue-tests", "version": "1"},
            },
        )
        if result.get("protocolVersion") != LEGACY_PROTOCOL:
            raise AssertionError(f"Unexpected protocol version: {result}")
        self.notify("notifications/initialized", {})
        return result

    @staticmethod
    def modern_metadata():
        return {
            META_PREFIX + "protocolVersion": MODERN_PROTOCOL,
            META_PREFIX + "clientInfo": {"name": "umbra-catalogue-tests", "version": "1"},
            META_PREFIX + "clientCapabilities": {},
        }

    def _read_stdout(self):
        try:
            for line in self.process.stdout:
                try:
                    value = json.loads(line)
                    if not isinstance(value, dict) or value.get("jsonrpc") != "2.0":
                        raise ValueError("expected JSON-RPC 2.0 object")
                    self.messages.put(value)
                except (ValueError, TypeError) as error:
                    self.messages.put(AssertionError(f"Non-protocol stdout: {line!r}: {error}"))
        except BaseException as error:
            self.messages.put(error)
        finally:
            self.messages.put(EOFError("Umbra stdout closed"))

    def _read_stderr(self):
        for line in self.process.stderr:
            self.stderr.append(line.rstrip())

    def _send(self, value):
        self.process.stdin.write(json.dumps(value, separators=(",", ":")) + "\n")
        self.process.stdin.flush()

    def notify(self, method, params):
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method, params, timeout=REQUEST_TIMEOUT):
        params = dict(params)
        if self.protocol == MODERN_PROTOCOL and method != "initialize":
            params.setdefault("_meta", self.modern_metadata())
        self.identifier += 1
        identifier = self.identifier
        self.outstanding[identifier] = (method, self.protocol)
        self._send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            if identifier in self.responses:
                message = self.responses.pop(identifier)
                req_method, version = self.outstanding.pop(identifier)
                if "error" in message:
                    raise McpError(message["error"])
                result = message["result"]
                if req_method != "initialize":
                    if version == MODERN_PROTOCOL and result.get("resultType") != "complete":
                        raise AssertionError(f"Missing modern completion discriminator: {message}")
                    if version == LEGACY_PROTOCOL and "resultType" in result:
                        raise AssertionError(f"Unexpected modern discriminator in legacy response: {message}")
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"MCP request {identifier} timed out; stderr={list(self.stderr)}")
            try:
                message = self.messages.get(timeout=remaining)
            except queue.Empty:
                raise AssertionError(f"MCP request {identifier} timed out; stderr={list(self.stderr)}") from None
            if isinstance(message, BaseException):
                raise AssertionError(f"{message}; exit={self.process.poll()}; stderr={list(self.stderr)}") from message
            if "id" not in message:
                continue
            response_id = message["id"]
            if response_id not in self.outstanding or response_id in self.responses:
                raise AssertionError(f"Unexpected response id: {message}")
            self.responses[response_id] = message

    @staticmethod
    def unpack(result):
        if "structuredContent" in result:
            value = result["structuredContent"]
        else:
            content = [item["text"] for item in result.get("content", []) if item.get("type") == "text"]
            if len(content) != 1:
                raise AssertionError(f"Expected single text item: {result}")
            try:
                value = json.loads(content[0])
            except ValueError:
                value = content[0]
        return result, value

    def call_raw(self, name, arguments, timeout=REQUEST_TIMEOUT):
        result = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        return self.unpack(result)

    def call_ok(self, name, arguments, timeout=REQUEST_TIMEOUT):
        raw, value = self.call_raw(name, arguments, timeout=timeout)
        if raw.get("isError"):
            raise McpError(raw)
        if isinstance(value, dict) and "error" in value:
            raise McpError(value)
        return value

    def call_err(self, name, arguments):
        raw, value = self.call_raw(name, arguments)
        self.assert_true_error = bool(raw.get("isError")) or (isinstance(value, dict) and "error" in value)
        if not self.assert_true_error:
            raise AssertionError(f"Expected MCP error for {name}({arguments}), got {raw}")
        return raw, value

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.process.stdin and not self.process.stdin.closed:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        for thread in self.threads:
            thread.join(timeout=2)
        for stream in (self.process.stdout, self.process.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass


def compile_mock_ida_host(directory: Path) -> Path:
    source = directory / "umbra_ida_host.rs"
    output = directory / "umbra-ida-host.exe"
    source.write_text(MOCK_IDA_HOST_SOURCE, encoding="utf-8")
    completed = subprocess.run(
        ["rustc", "--edition", "2021", str(source), "-O", "-o", str(output)],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        raise AssertionError(f"Failed compiling mock IDA host: {completed.stderr}")
    return output


PROBE_TARGET_SOURCE = r'''
#[repr(C)]
pub struct UmbraPdbRecord {
    pub value: u64,
    pub marker: u32,
    pub flags: [u8; 4],
}

#[repr(C)]
pub enum UmbraPdbKind {
    Alpha = 1,
    Beta = 2,
}

#[no_mangle]
pub static UMBRA_PDB_RECORD: UmbraPdbRecord = UmbraPdbRecord {
    value: 0x1122334455667788,
    marker: 42,
    flags: [1, 2, 3, 4],
};

#[no_mangle]
pub static UMBRA_PDB_KIND: UmbraPdbKind = UmbraPdbKind::Beta;

fn main() {
    std::hint::black_box(&UMBRA_PDB_RECORD);
    std::hint::black_box(&UMBRA_PDB_KIND);
    std::thread::sleep(std::time::Duration::from_millis(50));
}
'''


def compile_probe_with_pdb(directory: Path):
    source = directory / "probe_pdb.rs"
    output = directory / "probe_pdb.exe"
    pdb_path = directory / "probe_pdb.pdb"
    source.write_text(PROBE_TARGET_SOURCE, encoding="utf-8")
    completed = subprocess.run(
        ["rustc", "--edition", "2021", "-C", "debuginfo=2", str(source), "-o", str(output)],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        raise AssertionError(f"Failed compiling PDB probe: {completed.stderr}")
    return output, pdb_path


def semver_key(path: Path) -> tuple[int, ...]:
    version_text = path.parent.name if path.is_file() else path.name
    return tuple(int(part) if part.isdigit() else 0 for part in version_text.replace("-", ".").split("."))


def compile_managed_nested_fixture(directory: Path) -> Path | None:
    dotnet = shutil.which("dotnet")
    if not dotnet:
        return None
    dotnet_root = Path(dotnet).resolve().parent
    sdks = sorted((dotnet_root / "sdk").glob("*/Roslyn/bincore/csc.dll"), key=lambda p: semver_key(p.parents[2]))
    shared_apps = sorted((dotnet_root / "shared/Microsoft.NETCore.App").glob("*"), key=semver_key)
    if not sdks or not shared_apps:
        return None
    csc = sdks[-1]
    runtime_dir = shared_apps[-1]
    corelib = runtime_dir / "System.Private.CoreLib.dll"
    sys_runtime = runtime_dir / "System.Runtime.dll"
    if not corelib.is_file() or not sys_runtime.is_file():
        return None
    source = directory / "NestedFixture.cs"
    output = directory / "NestedFixture.dll"
    source.write_text(
        "\n".join(
            [
                "namespace Umbra.NestedTest",
                "{",
                "    public class Alpha",
                "    {",
                "        public sealed class SharedEntry",
                "        {",
                "            public static int Value() { return 1; }",
                "        }",
                "    }",
                "",
                "    public class Beta",
                "    {",
                "        public sealed class Container",
                "        {",
                "            public sealed class SharedEntry",
                "            {",
                "                public static int Value() { return 2; }",
                "            }",
                "        }",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            dotnet,
            "exec",
            str(csc),
            "-nologo",
            "-target:library",
            f"-out:{output}",
            f"-r:{corelib}",
            f"-r:{sys_runtime}",
            str(source),
        ],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0 or not output.is_file():
        raise AssertionError(f"csc.dll failed: {proc.stdout}\n{proc.stderr}")
    return output


class GlobalCatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="umbra-global-mcp-")
        cls.workdir = Path(cls.tempdir.name)
        cls.mock_host = compile_mock_ida_host(cls.workdir)
        cls.sample_bin = cls.workdir / "sample.exe"
        cls.sample_bin.write_bytes(b"MZ" + b"\x00" * 126)
        cls.probe_exe, cls.probe_pdb = compile_probe_with_pdb(cls.workdir)

    @classmethod
    def tearDownClass(cls):
        deadline = time.monotonic() + 3.0
        while True:
            try:
                cls.tempdir.cleanup()
                return
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def test_tools_list_advertises_global_catalogue_and_compat_tools(self):
        client = McpClient()
        try:
            tools = client.request("tools/list", {})["tools"]
            names = {tool["name"] for tool in tools}
            self.assertEqual(names, EXPECTED_TOOLS)
            self.assertNotIn("ida_help", names)
            self.assertNotIn("static_help", names)
            by_name = {tool["name"]: tool for tool in tools}
            for name in ("umbra_help", "umbra_read", "umbra_call", "native_help", "native_call"):
                schema = json.dumps(by_name[name]["inputSchema"])
                self.assertNotIn("oneOf", schema)
                self.assertNotIn("anyOf", schema)
                self.assertLess(len(schema), 5000)
            self.assertTrue(by_name["umbra_help"]["annotations"]["readOnlyHint"])
            self.assertTrue(by_name["umbra_read"]["annotations"]["readOnlyHint"])
            self.assertIsNone(by_name["umbra_call"].get("annotations"))
        finally:
            client.close()

    def test_discovery_pagination_ambiguity_and_lazy_schemas(self):
        client = McpClient({"UMBRA_IDA_HOST": str(self.workdir / "missing-host.exe")})
        try:
            root = client.call_ok("umbra_help", {})
            self.assertEqual(root["hierarchy"], "Umbra -> Category -> Tool -> Operation")
            cat_names = {entry["category"] for entry in root["categories"]}
            self.assertEqual(
                cat_names,
                {
                    "native",
                    "static",
                    "instrumentation",
                    "replay",
                    "symbols",
                    "emulation",
                    "comparison",
                    "forensics",
                    "network",
                    "fuzzing",
                    "solver",
                    "android",
                    "unity",
                },
            )
            root_all = client.call_ok("umbra_help", {"limit": 60})
            tool_ids = {entry["id"] for entry in root_all["tools"]}
            self.assertIn("static.ida", tool_ids)
            self.assertIn("static.ghidra", tool_ids)
            self.assertIn("static.binja", tool_ids)
            self.assertIn("native.dbgeng", tool_ids)
            self.assertNotIn("arguments_schema", json.dumps(root))

            page_two = client.call_ok("umbra_help", {"category": "static"})
            self.assertEqual(page_two["category"], "static")
            self.assertEqual(
                {entry["id"] for entry in page_two["tools"]},
                {
                    "static.binary",
                    "static.binja",
                    "static.binwalk",
                    "static.capa",
                    "static.capstone",
                    "static.die",
                    "static.floss",
                    "static.ghidra",
                    "static.iced",
                    "static.ida",
                    "static.ilspy",
                    "static.lief",
                    "static.nativeaot",
                    "static.pefile",
                    "static.yara",
                    "static.yaxpeax",
                    "static.zydis",
                },
            )
            self.assertNotIn("arguments_schema", json.dumps(page_two))

            inst_page = client.call_ok("umbra_help", {"category": "instrumentation"})
            self.assertEqual(inst_page["category"], "instrumentation")
            self.assertEqual(
                {entry["id"] for entry in inst_page["tools"]},
                {
                    "instrumentation.dynamorio",
                    "instrumentation.etw",
                    "instrumentation.frida",
                    "instrumentation.procmon",
                    "instrumentation.qbdi",
                },
            )
            self.assertNotIn("arguments_schema", json.dumps(inst_page))

            comp_page = client.call_ok("umbra_help", {"category": "comparison"})
            self.assertEqual(comp_page["category"], "comparison")
            self.assertEqual(
                {entry["id"] for entry in comp_page["tools"]},
                {"comparison.bindiff", "comparison.binexport", "comparison.diaphora"},
            )
            self.assertNotIn("arguments_schema", json.dumps(comp_page))

            for_page = client.call_ok("umbra_help", {"category": "forensics"})
            self.assertEqual(for_page["category"], "forensics")
            self.assertEqual(
                {entry["id"] for entry in for_page["tools"]},
                {"forensics.memprocfs", "forensics.volatility"},
            )
            self.assertNotIn("arguments_schema", json.dumps(for_page))

            sym_page = client.call_ok("umbra_help", {"category": "symbols"})
            self.assertEqual(sym_page["category"], "symbols")
            self.assertEqual(
                {entry["id"] for entry in sym_page["tools"]},
                {"symbols.dia", "symbols.llvm_pdb", "symbols.pdb"},
            )
            self.assertNotIn("arguments_schema", json.dumps(sym_page))

            net_page = client.call_ok("umbra_help", {"category": "network"})
            self.assertEqual(net_page["category"], "network")
            self.assertEqual(
                {entry["id"] for entry in net_page["tools"]},
                {"network.mitmproxy", "network.tshark"},
            )
            self.assertNotIn("arguments_schema", json.dumps(net_page))

            fuzz_page = client.call_ok("umbra_help", {"category": "fuzzing"})
            self.assertEqual(fuzz_page["category"], "fuzzing")
            self.assertEqual(
                {entry["id"] for entry in fuzz_page["tools"]},
                {"fuzzing.aflpp", "fuzzing.cape", "fuzzing.winafl"},
            )
            self.assertNotIn("arguments_schema", json.dumps(fuzz_page))

            ida_page_one = client.call_ok("umbra_help", {"tool": "ida", "limit": 20, "offset": 0})
            self.assertEqual(ida_page_one["tool"], "static.ida")
            self.assertEqual(len(ida_page_one["operations"]), 20)
            self.assertEqual(ida_page_one["next_offset"], 20)
            self.assertNotIn("arguments_schema", json.dumps(ida_page_one))

            ida_page_two = client.call_ok("umbra_help", {"tool": "static.ida", "limit": 20, "offset": 20})
            self.assertEqual(ida_page_two["tool"], "static.ida")
            self.assertGreaterEqual(len(ida_page_two["operations"]), 15)
            self.assertIsNone(ida_page_two["next_offset"])
            self.assertNotIn("arguments_schema", json.dumps(ida_page_two))

            ambig = client.call_ok("umbra_help", {"operation": "read_memory"})
            self.assertTrue(ambig["ambiguous"])
            self.assertEqual(ambig["kind"], "operation")
            self.assertEqual(
                {item["id"] for item in ambig["candidates"]},
                {
                    "native.dbgeng.read_memory",
                    "native.gdb.read_memory",
                    "native.lldb.read_memory",
                    "native.x64dbg.read_memory",
                    "emulation.unicorn.read_memory",
                    "forensics.memprocfs.read_memory",
                },
            )
            self.assertNotIn("arguments_schema", json.dumps(ambig))

            ambig_by_id = client.call_ok("umbra_help", {"id": "read_memory"})
            self.assertTrue(ambig_by_id["ambiguous"])
            self.assertEqual(len(ambig_by_id["candidates"]), 6)
            self.assertNotIn("arguments_schema", json.dumps(ambig_by_id))

            exact = client.call_ok("umbra_help", {"id": "static.ida.strings"})
            self.assertEqual(exact["id"], "static.ida.strings")
            self.assertEqual(exact["dispatcher"], "umbra_read")
            self.assertIn("arguments_schema", exact)
            self.assertIn("effects", exact)
            self.assertIn("prerequisites", exact)

            _, scoped_err = client.call_err("umbra_help", {"category": "native", "id": "static.ida.strings"})
            self.assertEqual(scoped_err["error"]["code"], "INVALID_ARGUMENT")

            scoped_read = client.call_ok("umbra_help", {"tool": "gdb", "id": "read_memory"})
            self.assertEqual(scoped_read["id"], "native.gdb.read_memory")
            self.assertIn("arguments_schema", scoped_read)

            list_db = client.call_ok("umbra_read", {"id": "static.ida.list_databases", "arguments": {}})
            self.assertEqual(list_db["databases"], [])

            ref = client.call_ok("umbra_read", {"id": "static.ida.reference", "arguments": {"query": "decompile"}})
            self.assertGreaterEqual(len(ref["results"]), 1)

            zydis = client.call_ok(
                "umbra_read",
                {
                    "id": "static.zydis.disassemble",
                    "arguments": {"bytes": "48 89 5c 24 08", "address": "0x140001000"},
                },
            )
            self.assertEqual(zydis["instructions"][0]["mnemonic"], "mov")

            zfile = client.call_ok(
                "umbra_read",
                {
                    "id": "static.zydis.disassemble_file",
                    "arguments": {"path": str(self.probe_exe), "byte_len": 128, "max_instructions": 16},
                },
            )
            self.assertGreaterEqual(zfile["instruction_count"], 1)
            self.assertEqual(zfile["rva"], zfile["entry_point_rva"])
            self.assertIn("control_flow", zfile["instructions"][0])
        finally:
            client.close()

    def test_ida_workflow_dispatcher_enforcement_and_compat_with_python_disabled(self):
        log_file = self.workdir / "ida_requests.log"
        if log_file.exists():
            log_file.unlink()
        env = {
            "UMBRA_IDA_HOST": str(self.mock_host),
            "UMBRA_TEST_IDA_LOG": str(log_file),
            "UMBRA_IDA_DISABLE_PYTHON": "1",
        }
        client = McpClient(env)
        try:
            search = client.call_ok("umbra_help", {"query": "strings"})
            hits = search["operations"]
            self.assertGreaterEqual(len(hits), 2)
            by_hit = {item["id"]: item for item in hits}
            self.assertIn("static.binary.strings", by_hit)
            self.assertIn("static.ida.strings", by_hit)
            self.assertEqual(by_hit["static.ida.strings"]["dispatcher"], "umbra_read")
            self.assertEqual(by_hit["static.binary.strings"]["dispatcher"], "umbra_read")
            self.assertNotIn("arguments_schema", json.dumps(search))

            _, non_canon_val = client.call_err("umbra_read", {"id": "strings", "arguments": {}})
            self.assertEqual(non_canon_val["error"]["code"], "INVALID_ARGUMENT")
            self.assertTrue(
                any(item["id"] == "static.ida.strings" for item in non_canon_val["error"]["candidates"])
            )

            opened = client.call_ok(
                "umbra_call",
                {
                    "id": "static.ida.open_database",
                    "arguments": {"path": str(self.sample_bin), "disable_python": True},
                },
            )
            session_id = opened["session_id"]
            self.assertEqual(opened["database_id"], session_id)
            self.assertFalse(opened["python_enabled"])

            log_after_open = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(log_after_open), 1)

            for rejected_id, args in (
                ("static.ida.rename", {"address": "0x140001200", "new_name": "hacked"}),
                ("static.ida.set_comment", {"address": "0x140001234", "comment": "bad"}),
                ("static.ida.execute_python", {"code": "1 + 1"}),
                ("static.ida.save_database", {}),
                ("static.ida.close_database", {}),
                ("native.dbgeng.symbols_path", {"path": "C:\\symbols"}),
                ("native.gdb.symbols_path", {"path": "/tmp"}),
                ("instrumentation.etw.events", {}),
                ("replay.ttd.seek", {"sequence": 1, "step": 0}),
            ):
                raw, err_val = client.call_err(
                    "umbra_read",
                    {"id": rejected_id, "session_id": session_id, "arguments": args},
                )
                self.assertTrue(raw.get("isError"), rejected_id)
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_id)
                self.assertEqual(err_val["error"]["accepted_dispatcher"], "umbra_call", rejected_id)

            raw_call_read, err_call_read = client.call_err(
                "umbra_call",
                {"id": "static.ida.strings", "session_id": session_id, "arguments": {"query": "license"}},
            )
            self.assertTrue(raw_call_read.get("isError"))
            self.assertEqual(err_call_read["error"]["code"], "WRONG_DISPATCHER")
            self.assertEqual(err_call_read["error"]["accepted_dispatcher"], "umbra_read")

            log_after_rejections = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(log_after_rejections), 1)

            py_err_raw, py_err_val = client.call_err(
                "umbra_call",
                {"id": "static.ida.execute_python", "session_id": session_id, "arguments": {"code": "1 + 1"}},
            )
            self.assertTrue(py_err_raw.get("isError"))
            self.assertIn("disabled", py_err_val["error"]["message"].lower())

            dbs = client.call_ok("umbra_read", {"id": "static.ida.list_databases", "arguments": {}})
            self.assertEqual(len(dbs["databases"]), 1)
            self.assertEqual(dbs["databases"][0]["session_id"], session_id)

            strings_res = client.call_ok(
                "umbra_read",
                {"id": "static.ida.strings", "session_id": session_id, "arguments": {"query": "license"}},
            )
            str_addr = strings_res["strings"][0]["address"]
            self.assertEqual(str_addr, "0x140005010")

            xrefs_res = client.call_ok(
                "umbra_read",
                {"id": "static.ida.xrefs_to", "session_id": session_id, "arguments": {"address": str_addr}},
            )
            ref_addr = xrefs_res["xrefs"][0]["from"]
            self.assertEqual(ref_addr, "0x140001234")

            fn_res = client.call_ok(
                "umbra_read",
                {"id": "static.ida.function_at", "session_id": session_id, "arguments": {"address": ref_addr}},
            )
            fn_start = fn_res["start"]
            self.assertEqual(fn_start, "0x140001200")

            decomp = client.call_ok(
                "umbra_read",
                {"id": "static.ida.decompile", "session_id": session_id, "arguments": {"address": fn_start}},
            )
            self.assertIn("license check failed", decomp["pseudocode"])

            callers = client.call_ok(
                "umbra_read",
                {"id": "static.ida.callers", "session_id": session_id, "arguments": {"address": fn_start}},
            )
            self.assertEqual(callers["callers"][0]["name"], "main")

            renamed = client.call_ok(
                "umbra_call",
                {
                    "id": "static.ida.rename",
                    "session_id": session_id,
                    "arguments": {"address": fn_start, "new_name": "verify_license_string"},
                },
            )
            self.assertEqual(renamed["name"], "verify_license_string")

            commented = client.call_ok(
                "umbra_call",
                {
                    "id": "static.ida.set_comment",
                    "session_id": session_id,
                    "arguments": {"address": ref_addr, "comment": "Validates license key"},
                },
            )
            self.assertEqual(commented["comment"], "Validates license key")

            fn_after = client.call_ok(
                "umbra_read",
                {"id": "static.ida.function_at", "session_id": session_id, "arguments": {"address": ref_addr}},
            )
            self.assertEqual(fn_after["name"], "verify_license_string")

            comment_after = client.call_ok(
                "umbra_read",
                {"id": "static.ida.get_comment", "session_id": session_id, "arguments": {"address": ref_addr}},
            )
            self.assertEqual(comment_after["comment"], "Validates license key")

            saved = client.call_ok(
                "umbra_call",
                {"id": "static.ida.save_database", "session_id": session_id, "arguments": {}},
            )
            self.assertTrue(saved["saved"])
            self.assertTrue(saved["idb_path"].endswith(".i64"))

            closed = client.call_ok(
                "umbra_call",
                {"id": "static.ida.close_database", "session_id": session_id, "arguments": {"save": False}},
            )
            self.assertTrue(closed["closed"])
            self.assertFalse(closed["saved"])

            dbs_after = client.call_ok("umbra_read", {"id": "static.ida.list_databases", "arguments": {}})
            self.assertEqual(dbs_after["databases"], [])

            native_legacy_help = client.call_ok("native_help", {"tool": "dbgeng"})
            self.assertEqual(native_legacy_help["tool"], "dbgeng")
            native_legacy_call = client.call_ok("native_call", {"tool": "dbgeng", "operation": "list_sessions"})
            self.assertEqual(native_legacy_call["sessions"], [])

            for backend_id in (
                "native.dbgeng.list_sessions",
                "native.gdb.list_sessions",
                "native.lldb.list_sessions",
                "native.x64dbg.list_sessions",
            ):
                sess = client.call_ok("umbra_read", {"id": backend_id, "arguments": {}})
                self.assertEqual(sess["sessions"], [])

            _, pdb_legacy = client.call_raw("pdb_list_types", {"pdb_path": str(self.workdir / "missing.pdb")})
            self.assertIn("error", pdb_legacy)
            _, etw_legacy = client.call_raw("etw_events", {"session_id": "missing"})
            self.assertIn("error", etw_legacy)
            _, ttd_legacy = client.call_raw("ttd_close", {"session_id": "missing"})
            self.assertIn("error", ttd_legacy)
        finally:
            client.close()

    def test_real_pdb_ttd_validation_and_live_native_backends_via_global_catalogue(self):
        client = McpClient()
        env = runtime_environment()
        sessions = []
        try:
            self.assertTrue(self.probe_pdb.is_file())
            listed = client.call_ok("umbra_read", {"id": "symbols.pdb.list_types", "arguments": {"pdb_path": str(self.probe_pdb)}})
            record_name = next((name for name in listed["types"] if name.endswith("UmbraPdbRecord")), None)
            enum_name = next((name for name in listed["types"] if name.endswith("UmbraPdbKind")), None)
            self.assertIsNotNone(record_name)
            self.assertIsNotNone(enum_name)

            resolved = client.call_ok(
                "umbra_read",
                {"id": "symbols.pdb.resolve_type", "arguments": {"pdb_path": str(self.probe_pdb), "type_name": record_name}},
            )
            self.assertEqual(resolved["size"], 16)
            fields = {f["name"]: f for f in resolved["fields"]}
            self.assertEqual(fields["value"]["offset"], 0)
            self.assertEqual(fields["marker"]["offset"], 8)
            self.assertEqual(fields["flags"]["offset"], 12)

            resolved_enum = client.call_ok(
                "umbra_read",
                {"id": "symbols.pdb.resolve_type", "arguments": {"pdb_path": str(self.probe_pdb), "type_name": enum_name}},
            )
            self.assertGreaterEqual(len(resolved_enum["fields"]), 2)

            legacy_types = client.call_ok("pdb_list_types", {"pdb_path": str(self.probe_pdb)})
            self.assertIn(record_name, legacy_types)
            legacy_resolved = client.call_ok("pdb_resolve_type", {"pdb_path": str(self.probe_pdb), "type_name": record_name})
            self.assertEqual(legacy_resolved["size"], 16)

            pdb_info = client.call_ok("umbra_read", {"id": "symbols.pdb.inspect", "arguments": {"pdb_path": str(self.probe_pdb)}})
            self.assertGreaterEqual(pdb_info["module_count"], 1)
            pdb_mods = client.call_ok("umbra_read", {"id": "symbols.pdb.modules", "arguments": {"pdb_path": str(self.probe_pdb), "limit": 10}})
            self.assertGreaterEqual(pdb_mods["total"], 1)
            pdb_syms = client.call_ok(
                "umbra_read",
                {"id": "symbols.pdb.search_symbols", "arguments": {"pdb_path": str(self.probe_pdb), "query": "UMBRA_PDB_RECORD", "limit": 10}},
            )
            self.assertGreaterEqual(pdb_syms["total"], 1)
            first_sym = pdb_syms["symbols"][0]
            sym_at = client.call_ok(
                "umbra_read",
                {"id": "symbols.pdb.symbol_at", "arguments": {"pdb_path": str(self.probe_pdb), "rva": first_sym["rva"]}},
            )
            self.assertTrue(sym_at["found"])

            _, ttd_bad = client.call_err("umbra_call", {"id": "replay.ttd.open", "arguments": {"trace_path": ""}})
            self.assertEqual(ttd_bad["error"]["code"], "INVALID_ARGUMENT")
            _, ttd_missing = client.call_err("umbra_call", {"id": "replay.ttd.seek", "session_id": "missing", "arguments": {"sequence": 1, "step": 0}})
            self.assertEqual(ttd_missing["error"]["code"], "SESSION_NOT_FOUND")
            _, etw_missing = client.call_err("umbra_call", {"id": "instrumentation.etw.events", "session_id": "missing", "arguments": {}})
            self.assertEqual(etw_missing["error"]["code"], "SESSION_NOT_FOUND")
            _, etw_zero_limit = client.call_err("umbra_call", {"id": "instrumentation.etw.events", "session_id": "missing", "arguments": {"limit": 0}})
            self.assertEqual(etw_zero_limit["error"]["code"], "INVALID_ARGUMENT")
            _, etw_oversized_limit = client.call_err("umbra_call", {"id": "instrumentation.etw.events", "session_id": "missing", "arguments": {"limit": 5001}})
            self.assertEqual(etw_oversized_limit["error"]["code"], "INVALID_ARGUMENT")

            checks = []
            if env.get("UMBRA_DBGENG_DIR"):
                checks.append(("dbgeng", {"command_line": str(self.probe_exe)}))
            if env.get("UMBRA_GDB") and Path(env["UMBRA_GDB"]).is_file():
                checks.append(("gdb", {"program": str(self.probe_exe)}))
            if env.get("UMBRA_LLDB_DAP") and Path(env["UMBRA_LLDB_DAP"]).is_file():
                checks.append(("lldb", {"program": str(self.probe_exe)}))
            if env.get("UMBRA_X64DBG_HOST") and Path(env["UMBRA_X64DBG_HOST"]).is_file():
                checks.append(("x64dbg", {"program": str(self.probe_exe)}))

            for backend, launch_args in checks:
                with self.subTest(backend=backend):
                    launched = client.call_ok(
                        "umbra_call",
                        {"id": f"native.{backend}.launch", "arguments": launch_args},
                    )
                    sid = launched["session_id"]
                    sessions.append((backend, sid))
                    if backend == "dbgeng":
                        client.call_ok("umbra_call", {"id": "native.dbgeng.wait", "session_id": sid, "arguments": {"timeout_ms": 5000}})
                    regs = client.call_ok("umbra_read", {"id": f"native.{backend}.get_registers", "session_id": sid, "arguments": {}})
                    self.assertTrue(len(regs) > 0)
                    mods = client.call_ok("umbra_read", {"id": f"native.{backend}.list_modules", "session_id": sid, "arguments": {}})
                    if backend == "dbgeng":
                        target_mod = next((m for m in mods["modules"] if "probe_pdb" in m["name"].lower()), mods["modules"][0])
                        read_addr = target_mod["base_address"]
                        expect_mz = True
                    elif backend == "x64dbg":
                        target_mod = next((m for m in mods["modules"] if "probe_pdb" in m["path"].lower()), mods["modules"][0])
                        read_addr = target_mod["base"]
                        expect_mz = True
                    elif backend == "lldb":
                        self.assertIn("modules", mods)
                        target_mod = next((m for m in mods["modules"] if "probe_pdb" in (m.get("name") or m.get("path") or "").lower()), None)
                        if target_mod and target_mod.get("addressRange"):
                            read_addr = target_mod["addressRange"].split("-")[0]
                            expect_mz = True
                        else:
                            rip_val = None
                            for group in regs.get("groups", []):
                                for reg in group.get("registers", []):
                                    if reg.get("name") in ("rip", "pc"):
                                        rip_val = reg.get("value")
                                        break
                            self.assertIsNotNone(rip_val)
                            read_addr = rip_val
                            expect_mz = False
                    else:
                        self.assertIn("shared_libraries", mods)
                        reg_data = regs.get("registers")
                        if isinstance(reg_data, dict):
                            read_addr = reg_data.get("rip") or reg_data.get("pc")
                        else:
                            read_addr = next(r["value"] for r in reg_data if r.get("name") in ("rip", "pc"))
                        self.assertIsNotNone(read_addr)
                        expect_mz = False
                    mem = client.call_ok(
                        "umbra_read",
                        {
                            "id": f"native.{backend}.read_memory",
                            "session_id": sid,
                            "arguments": {"address": read_addr, "size": 4},
                        },
                    )
                    if backend == "gdb":
                        self.assertEqual(mem["bytes_read"], 4)
                        self.assertEqual(len(mem["segments"][0]["data"]), 4)
                    else:
                        self.assertEqual(len(mem["data"]), 4)
                        if expect_mz:
                            self.assertEqual(mem["data"][:2], [0x4D, 0x5A])
                    client.call_ok("umbra_call", {"id": f"native.{backend}.detach", "session_id": sid, "arguments": {}})
                    sessions.pop()
        finally:
            for backend, sid in reversed(sessions):
                try:
                    client.call_raw("umbra_call", {"id": f"native.{backend}.detach", "session_id": sid, "arguments": {}})
                except Exception:
                    pass
            client.close()

    def test_static_binary_and_die_identification_via_global_catalogue(self):
        client = McpClient()
        try:
            inspected = client.call_ok("umbra_read", {"id": "static.binary.inspect", "arguments": {"path": str(self.probe_exe)}})
            self.assertEqual(inspected["format"], "pe32+")
            self.assertEqual(len(inspected["sha256"]), 64)
            self.assertIn("probe_pdb.pdb", inspected["codeview"]["pdb_path"].lower())
            self.assertGreaterEqual(inspected["counts"]["sections"], 1)

            sections = client.call_ok("umbra_read", {"id": "static.binary.sections", "arguments": {"path": str(self.probe_exe), "limit": 20}})
            self.assertGreaterEqual(sections["total"], 1)
            first_sec = sections["sections"][0]
            self.assertIn("entropy", first_sec)

            translated = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.translate_address",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "address": first_sec["virtual_address"],
                        "from": "rva",
                        "module_base": "0x7ff700000000",
                    },
                },
            )
            self.assertTrue(translated["mapped"])
            self.assertTrue(translated["runtime_va"].startswith("0x7ff7"))

            imports = client.call_ok("umbra_read", {"id": "static.binary.imports", "arguments": {"path": str(self.probe_exe), "limit": 50}})
            self.assertGreaterEqual(imports["total"], 1)

            exports = client.call_ok("umbra_read", {"id": "static.binary.exports", "arguments": {"path": str(self.probe_exe), "limit": 50}})
            self.assertIn("exports", exports)

            strings = client.call_ok("umbra_read", {"id": "static.binary.strings", "arguments": {"path": str(self.probe_exe), "min_len": 5, "limit": 20}})
            self.assertGreaterEqual(strings["total"], 1)

            _, bad_path = client.call_err("umbra_read", {"id": "static.binary.inspect", "arguments": {"path": str(self.workdir / "missing.exe")}})
            self.assertEqual(bad_path["error"]["code"], "INVALID_ARGUMENT")

            _, missing_diec = client.call_err(
                "umbra_read",
                {
                    "id": "static.die.scan",
                    "arguments": {"path": str(self.probe_exe), "executable": str(self.workdir / "missing-diec.exe")},
                },
            )
            self.assertEqual(missing_diec["error"]["code"], "NOT_SUPPORTED")

            diec_bin = shutil.which("diec") or (r"C:\Program Files\DetectItEasy\diec.exe" if Path(r"C:\Program Files\DetectItEasy\diec.exe").is_file() else None)
            if diec_bin:
                scan = client.call_ok("umbra_read", {"id": "static.die.scan", "arguments": {"path": str(self.probe_exe), "executable": diec_bin}})
                self.assertIn("detects", scan)
                self.assertGreaterEqual(len(scan["detects"]), 1)
                ent = client.call_ok("umbra_read", {"id": "static.die.entropy", "arguments": {"path": str(self.probe_exe), "executable": diec_bin}})
                self.assertIn("total", ent)
                self.assertIn("records", ent)

            _, yara_xor = client.call_err("umbra_read", {"id": "static.yara.scan", "arguments": {"path": str(self.probe_exe)}})
            self.assertEqual(yara_xor["error"]["code"], "INVALID_ARGUMENT")
            _, yara_missing = client.call_err(
                "umbra_read",
                {
                    "id": "static.yara.scan",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "rule_text": "rule x { condition: true }",
                        "executable": str(self.workdir / "missing-yr.exe"),
                    },
                },
            )
            self.assertEqual(yara_missing["error"]["code"], "NOT_SUPPORTED")

            yr_bin = shutil.which("yr") or str(Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/WinGet/Links/yr.exe")
            if yr_bin and Path(yr_bin).is_file():
                rule = 'rule probe_hit : testtag { meta: author = "umbra" strings: $s = "This program cannot be run in DOS mode" condition: $s }'
                yres = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.yara.scan",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "rule_text": rule,
                            "print_strings": True,
                            "executable": yr_bin,
                        },
                    },
                )
                self.assertGreaterEqual(yres["total"], 1)
                self.assertEqual(yres["matches"][0]["rule"], "probe_hit")
                self.assertEqual(yres["matches"][0]["strings"][0]["match"], "This program cannot be run in DOS mode")

            floss_bin = shutil.which("floss") or str(Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/WinGet/Links/floss.exe")
            if floss_bin and Path(floss_bin).is_file():
                fres = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.floss.analyze",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "only": ["stack", "tight", "decoded"],
                            "limit": 20,
                            "executable": floss_bin,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 120.0),
                )
                self.assertIn("counts", fres)
                self.assertIn("strings", fres)

            capa_bin = shutil.which("capa") or (r"C:\Dev\capa\capa.exe" if Path(r"C:\Dev\capa\capa.exe").is_file() else None)
            if capa_bin and Path(capa_bin).is_file():
                cres = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.capa.analyze",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "limit": 20,
                            "executable": capa_bin,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 120.0),
                )
                self.assertIn("capabilities", cres)
                self.assertIn("attack_ids", cres)

            _, ilspy_missing = client.call_err(
                "umbra_read",
                {
                    "id": "static.ilspy.types",
                    "arguments": {"path": str(self.probe_exe), "executable": str(self.workdir / "missing-ilspycmd.exe")},
                },
            )
            self.assertEqual(ilspy_missing["error"]["code"], "NOT_SUPPORTED")

            dotnet_shared = Path(r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App")
            shared_candidates = sorted(dotnet_shared.glob("*/System.Text.Json.dll"), key=semver_key) if dotnet_shared.is_dir() else []
            sample_managed = shared_candidates[-1] if shared_candidates else None
            ilspy_store = Path(os.environ.get("USERPROFILE", "")) / ".dotnet/tools/.store/ilspycmd"
            ilspy_bin = next(ilspy_store.glob("*/*/*/tools/*/win-x64/ilspycmd.exe"), None) if ilspy_store.is_dir() else None
            if ilspy_bin:
                nested_fixture = compile_managed_nested_fixture(self.workdir)
                if nested_fixture is not None:
                    nested_types = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.types",
                            "arguments": {"path": str(nested_fixture), "filter": "SharedEntry", "limit": 20, "executable": str(ilspy_bin)},
                        },
                    )
                    self.assertEqual(nested_types["total"], 2)
                    nested_names = {row["FullName"] for row in nested_types["types"] if row.get("Name") == "SharedEntry"}
                    self.assertEqual(
                        nested_names,
                        {"Umbra.NestedTest.Alpha+SharedEntry", "Umbra.NestedTest.Beta+Container+SharedEntry"},
                    )
                    alpha_decomp = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.decompile",
                            "arguments": {
                                "path": str(nested_fixture),
                                "type_name": "Umbra.NestedTest.Alpha+SharedEntry",
                                "max_lines": 25,
                                "executable": str(ilspy_bin),
                            },
                        },
                    )
                    self.assertIn("return 1;", alpha_decomp["source"])
                    beta_decomp = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.decompile",
                            "arguments": {
                                "path": str(nested_fixture),
                                "type_name": "Umbra.NestedTest.Beta+Container+SharedEntry",
                                "max_lines": 25,
                                "executable": str(ilspy_bin),
                            },
                        },
                    )
                    self.assertIn("return 2;", beta_decomp["source"])

                if sample_managed:
                    mtypes = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.types",
                            "arguments": {"path": str(sample_managed), "filter": "JsonException", "limit": 10, "executable": str(ilspy_bin)},
                        },
                    )
                    self.assertGreaterEqual(mtypes["total"], 1)
                    self.assertTrue(any("JsonException" in row.get("FullName", "") for row in mtypes["types"]))

                    runtime_nested = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.types",
                            "arguments": {"path": str(sample_managed), "filter": "+", "limit": 5, "executable": str(ilspy_bin)},
                        },
                    )
                    self.assertGreaterEqual(runtime_nested["total"], 1)
                    nested_full = runtime_nested["types"][0]["FullName"]
                    self.assertIn("+", nested_full)
                    runtime_nested_decomp = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.decompile",
                            "arguments": {
                                "path": str(sample_managed),
                                "type_name": nested_full,
                                "max_lines": 25,
                                "executable": str(ilspy_bin),
                            },
                        },
                    )
                    self.assertGreaterEqual(runtime_nested_decomp["line_count"], 1)

                    masm = client.call_ok(
                        "umbra_read",
                        {
                            "id": "static.ilspy.metadata",
                            "arguments": {"path": str(sample_managed), "table": "assembly", "limit": 5, "executable": str(ilspy_bin)},
                        },
                    )
                    self.assertEqual(masm["rows"][0]["Name"], "System.Text.Json")

                    for lang_ver in ("c_sharp10", "c_sharp11", "c_sharp12", "c_sharp13"):
                        mdecomp = client.call_ok(
                            "umbra_read",
                            {
                                "id": "static.ilspy.decompile",
                                "arguments": {
                                    "path": str(sample_managed),
                                    "type_name": "System.Text.Json.JsonException",
                                    "language_version": lang_ver,
                                    "max_lines": 25,
                                    "executable": str(ilspy_bin),
                                },
                            },
                        )
                        self.assertIn("class JsonException", mdecomp["source"])
        finally:
            client.close()

    def test_frida_dynamic_instrumentation_via_global_catalogue(self):
        client = McpClient()
        sid = None
        try:
            for bad_op in ("instrumentation.frida.spawn", "instrumentation.frida.load_script", "instrumentation.frida.events"):
                _, err = client.call_err("umbra_read", {"id": bad_op, "arguments": {}})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_call")

            _, missing_py = client.call_err(
                "umbra_read",
                {
                    "id": "instrumentation.frida.processes",
                    "arguments": {"python_executable": str(self.workdir / "missing-python.exe")},
                },
            )
            self.assertEqual(missing_py["error"]["code"], "NOT_SUPPORTED")

            frida_py = Path(os.environ.get("APPDATA", "")) / "uv/tools/frida-tools/Scripts/python.exe"
            if not frida_py.is_file():
                return

            procs = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.processes", "arguments": {"limit": 10, "python_executable": str(frida_py)}},
            )
            self.assertGreaterEqual(procs["total"], 1)

            spawned = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.frida.spawn",
                    "arguments": {"program": str(self.probe_exe), "paused": True, "python_executable": str(frida_py)},
                },
            )
            sid = spawned["session_id"]

            client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.frida.load_script",
                    "session_id": sid,
                    "arguments": {
                        "source": 'send({marker: "umbra_frida_live"}); rpc.exports = { ping: function(x) { return "pong:" + x; } };',
                    },
                },
            )

            mods = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.modules", "session_id": sid, "arguments": {"filter": "probe_pdb", "limit": 10}},
            )
            self.assertGreaterEqual(mods["total"], 1)
            target_mod = mods["modules"][0]

            exps = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.exports", "session_id": sid, "arguments": {"module_name": "ntdll.dll", "filter": "NtClose", "limit": 10}},
            )
            self.assertGreaterEqual(exps["total"], 1)

            imps = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.imports", "session_id": sid, "arguments": {"module_name": target_mod["name"], "limit": 10}},
            )
            self.assertIn("imports", imps)

            rngs = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.ranges", "session_id": sid, "arguments": {"protection": "r-x", "limit": 5}},
            )
            self.assertGreaterEqual(rngs["total"], 1)

            mem = client.call_ok(
                "umbra_read",
                {"id": "instrumentation.frida.read_bytes", "session_id": sid, "arguments": {"address": target_mod["base"], "size": 4}},
            )
            self.assertEqual(mem["data"][:2], [0x4D, 0x5A])

            rpc = client.call_ok(
                "umbra_call",
                {"id": "instrumentation.frida.rpc_call", "session_id": sid, "arguments": {"method": "ping", "args": ["ok"]}},
            )
            self.assertEqual(rpc["result"], "pong:ok")

            evs = client.call_ok(
                "umbra_call",
                {"id": "instrumentation.frida.events", "session_id": sid, "arguments": {"limit": 20}},
            )
            self.assertTrue(any((e.get("payload") or {}).get("payload", {}).get("marker") == "umbra_frida_live" for e in evs["events"]))

            client.call_ok("umbra_call", {"id": "instrumentation.frida.resume", "session_id": sid, "arguments": {}})
            client.call_ok("umbra_call", {"id": "instrumentation.frida.unload_script", "session_id": sid, "arguments": {}})
            client.call_ok("umbra_call", {"id": "instrumentation.frida.detach", "session_id": sid, "arguments": {"kill": True}})
            sid = None

            pipe_spawn = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.frida.spawn",
                    "arguments": {
                        "program": r"C:\Windows\System32\cmd.exe",
                        "args": ["/c", "echo", "UMBRA_FRIDA_PIPE_ISOLATED"],
                        "paused": True,
                        "python_executable": str(frida_py),
                    },
                },
            )
            sid = pipe_spawn["session_id"]
            client.call_ok("umbra_call", {"id": "instrumentation.frida.resume", "session_id": sid, "arguments": {}})
            seen_output = False
            seen_detached = False
            drain_deadline = time.monotonic() + 5.0
            while time.monotonic() < drain_deadline and not (seen_output and seen_detached):
                drained = client.call_ok(
                    "umbra_call",
                    {"id": "instrumentation.frida.events", "session_id": sid, "arguments": {"limit": 50}},
                )
                for ev in drained["events"]:
                    if ev.get("type") == "output" and "UMBRA_FRIDA_PIPE_ISOLATED" in ((ev.get("payload") or {}).get("text") or ""):
                        seen_output = True
                    if ev.get("type") == "detached":
                        seen_detached = True
                if not (seen_output and seen_detached):
                    time.sleep(0.05)
            self.assertTrue(seen_output)
            self.assertTrue(seen_detached)
            post_exit_drain = client.call_ok(
                "umbra_call",
                {"id": "instrumentation.frida.events", "session_id": sid, "arguments": {"limit": 10}},
            )
            self.assertIn("events", post_exit_drain)
            client.call_ok("umbra_call", {"id": "instrumentation.frida.detach", "session_id": sid, "arguments": {"kill": True}})
            sid = None
        finally:
            if sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "instrumentation.frida.detach", "session_id": sid, "arguments": {"kill": True}})
                except Exception:
                    pass
            client.close()

    def test_binary_identity_and_address_correlation_via_global_catalogue(self):
        probe_bytes = self.probe_exe.read_bytes()
        probe_sha = hashlib.sha256(probe_bytes).hexdigest()

        tampered_exe = self.workdir / "probe_tampered.exe"
        mutable = bytearray(probe_bytes)
        e_lfanew = struct.unpack_from("<I", mutable, 0x3C)[0]
        orig_ts = struct.unpack_from("<I", mutable, e_lfanew + 8)[0]
        struct.pack_into("<I", mutable, e_lfanew + 8, (orig_ts + 1) & 0xFFFFFFFF)
        tampered_exe.write_bytes(mutable)

        env = runtime_environment()
        has_dbgeng = bool(env.get("UMBRA_DBGENG_DIR"))
        frida_py = Path(os.environ.get("APPDATA", "")) / "uv/tools/frida-tools/Scripts/python.exe"

        client = McpClient(
            {
                "UMBRA_IDA_HOST": str(self.mock_host),
                "UMBRA_TEST_IDA_SHA256": probe_sha,
                "UMBRA_TEST_IDA_IMAGE_BASE": "0x140000000",
            }
        )
        dbgeng_sid = None
        frida_sid = None
        ida_sid = None
        try:
            for op_id in ("static.binary.verify_identity", "static.binary.correlate_address"):
                meta = client.call_ok("umbra_help", {"id": op_id})
                self.assertEqual(meta["id"], op_id)
                self.assertEqual(meta["category"], "static")
                self.assertEqual(meta["tool"], "binary")
                self.assertEqual(meta["dispatcher"], "umbra_read")
                self.assertIn("arguments_schema", meta)

                _, wrong_disp = client.call_err("umbra_call", {"id": op_id, "arguments": {}})
                self.assertEqual(wrong_disp["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(wrong_disp["error"]["accepted_dispatcher"], "umbra_read")

            pdb_ok = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.verify_identity",
                    "arguments": {"path": str(self.probe_exe), "pdb_path": str(self.probe_pdb)},
                },
            )
            self.assertEqual(pdb_ok["overall_verdict"], "verified")
            self.assertTrue(pdb_ok["verified"])
            self.assertEqual(pdb_ok["comparisons"]["pdb"]["verdict"], "verified")

            file_bad = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.verify_identity",
                    "arguments": {"path": str(self.probe_exe), "compare_path": str(tampered_exe)},
                },
            )
            self.assertEqual(file_bad["overall_verdict"], "mismatch")
            self.assertFalse(file_bad["verified"])
            self.assertEqual(file_bad["comparisons"]["file"]["verdict"], "mismatch")

            opened_ida = client.call_ok(
                "umbra_call",
                {"id": "static.ida.open_database", "arguments": {"path": str(self.probe_exe)}},
            )
            ida_sid = opened_ida["session_id"]

            ida_ok = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.verify_identity",
                    "arguments": {"path": str(self.probe_exe), "ida_session_id": ida_sid},
                },
            )
            self.assertEqual(ida_ok["overall_verdict"], "verified")
            self.assertEqual(ida_ok["comparisons"]["ida"]["verdict"], "verified")

            ida_bad = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.verify_identity",
                    "arguments": {"path": str(tampered_exe), "ida_session_id": ida_sid},
                },
            )
            self.assertEqual(ida_bad["overall_verdict"], "mismatch")

            pdb_syms = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.pdb.search_symbols",
                    "arguments": {"pdb_path": str(self.probe_pdb), "query": "UMBRA_PDB_RECORD", "limit": 10},
                },
            )
            self.assertGreaterEqual(pdb_syms["total"], 1)
            target_rva = pdb_syms["symbols"][0]["rva"]

            if has_dbgeng:
                launched = client.call_ok(
                    "umbra_call",
                    {"id": "native.dbgeng.launch", "arguments": {"command_line": str(self.probe_exe)}},
                )
                dbgeng_sid = launched["session_id"]
                client.call_ok(
                    "umbra_call",
                    {"id": "native.dbgeng.wait", "session_id": dbgeng_sid, "arguments": {"timeout_ms": 5000}},
                )

                live_ok = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.verify_identity",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "pdb_path": str(self.probe_pdb),
                            "ida_session_id": ida_sid,
                            "live_backend": "dbgeng",
                            "live_session_id": dbgeng_sid,
                        },
                    },
                )
                self.assertEqual(live_ok["overall_verdict"], "verified")
                self.assertTrue(live_ok["verified"])
                self.assertEqual(live_ok["comparisons"]["live"]["verdict"], "verified")
                self.assertTrue(live_ok["comparisons"]["live"]["provenance"]["header_read"])
                self.assertTrue(live_ok["comparisons"]["live"]["provenance"]["codeview_read"])

                live_mismatch = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.verify_identity",
                        "arguments": {
                            "path": str(tampered_exe),
                            "live_backend": "dbgeng",
                            "live_session_id": dbgeng_sid,
                            "module": "probe_pdb.exe",
                        },
                    },
                )
                self.assertEqual(live_mismatch["overall_verdict"], "mismatch")

                corr_rva = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.correlate_address",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "address": target_rva,
                            "from": "rva",
                            "pdb_path": str(self.probe_pdb),
                            "ida_session_id": ida_sid,
                            "live_backend": "dbgeng",
                            "live_session_id": dbgeng_sid,
                        },
                    },
                )
                self.assertEqual(corr_rva["overall_verdict"], "verified")
                self.assertTrue(corr_rva["verified"])
                coords = corr_rva["coordinates"]
                self.assertEqual(coords["rva"], target_rva)
                self.assertIsNotNone(coords["live_va"])
                self.assertIsNotNone(coords["ida_ea"])
                self.assertIsNotNone(coords["file_offset"])
                self.assertTrue(corr_rva["pdb_symbol"]["found"])
                self.assertIn("UMBRA_PDB_RECORD", corr_rva["pdb_symbol"]["symbol"])

                corr_live = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.correlate_address",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "address": coords["live_va"],
                            "from": "live_va",
                            "pdb_path": str(self.probe_pdb),
                            "ida_session_id": ida_sid,
                            "live_backend": "dbgeng",
                            "live_session_id": dbgeng_sid,
                        },
                    },
                )
                self.assertEqual(corr_live["coordinates"]["rva"], target_rva)
                self.assertEqual(corr_live["coordinates"]["ida_ea"], coords["ida_ea"])

                corr_ida = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.correlate_address",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "address": coords["ida_ea"],
                            "from": "ida_ea",
                            "pdb_path": str(self.probe_pdb),
                            "ida_session_id": ida_sid,
                            "live_backend": "dbgeng",
                            "live_session_id": dbgeng_sid,
                        },
                    },
                )
                self.assertEqual(corr_ida["coordinates"]["live_va"], coords["live_va"])

                for allow_flag in (False, True):
                    _, refused_mismatch = client.call_err(
                        "umbra_read",
                        {
                            "id": "static.binary.correlate_address",
                            "arguments": {
                                "path": str(tampered_exe),
                                "address": target_rva,
                                "from": "rva",
                                "live_backend": "dbgeng",
                                "live_session_id": dbgeng_sid,
                                "module": "probe_pdb.exe",
                                "allow_unverified": allow_flag,
                            },
                        },
                    )
                    self.assertEqual(refused_mismatch["error"]["code"], "INVALID_ARGUMENT")
                    self.assertIn("mismatch", refused_mismatch["error"]["message"].lower())

                client.call_ok("umbra_call", {"id": "native.dbgeng.detach", "session_id": dbgeng_sid, "arguments": {}})
                dbgeng_sid = None

            if frida_py.is_file():
                fspawn = client.call_ok(
                    "umbra_call",
                    {
                        "id": "instrumentation.frida.spawn",
                        "arguments": {"program": str(self.probe_exe), "paused": True, "python_executable": str(frida_py)},
                    },
                )
                frida_sid = fspawn["session_id"]
                frida_ok = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binary.verify_identity",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "pdb_path": str(self.probe_pdb),
                            "live_backend": "frida",
                            "live_session_id": frida_sid,
                        },
                    },
                )
                self.assertEqual(frida_ok["overall_verdict"], "verified")
                self.assertEqual(frida_ok["comparisons"]["live"]["verdict"], "verified")
                client.call_ok("umbra_call", {"id": "instrumentation.frida.detach", "session_id": frida_sid, "arguments": {"kill": True}})
                frida_sid = None

            client.call_ok("umbra_call", {"id": "static.ida.close_database", "session_id": ida_sid, "arguments": {"save": False}})
            ida_sid = None
        finally:
            if frida_sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "instrumentation.frida.detach", "session_id": frida_sid, "arguments": {"kill": True}})
                except Exception:
                    pass
            if dbgeng_sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "native.dbgeng.detach", "session_id": dbgeng_sid, "arguments": {}})
                except Exception:
                    pass
            if ida_sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "static.ida.close_database", "session_id": ida_sid, "arguments": {"save": False}})
                except Exception:
                    pass
            client.close()

        unverified_client = McpClient(
            {
                "UMBRA_IDA_HOST": str(self.mock_host),
                "UMBRA_TEST_IDA_SHA256": "null",
                "UMBRA_TEST_IDA_IMAGE_BASE": "0x140000000",
            }
        )
        unverified_ida_sid = None
        try:
            opened_u = unverified_client.call_ok(
                "umbra_call",
                {"id": "static.ida.open_database", "arguments": {"path": str(self.probe_exe)}},
            )
            unverified_ida_sid = opened_u["session_id"]

            unverified_check = unverified_client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.verify_identity",
                    "arguments": {"path": str(self.probe_exe), "ida_session_id": unverified_ida_sid},
                },
            )
            self.assertEqual(unverified_check["overall_verdict"], "unverified")
            self.assertFalse(unverified_check["verified"])

            _, refused_unverified = unverified_client.call_err(
                "umbra_read",
                {
                    "id": "static.binary.correlate_address",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "address": "0x1000",
                        "from": "rva",
                        "ida_session_id": unverified_ida_sid,
                    },
                },
            )
            self.assertEqual(refused_unverified["error"]["code"], "INVALID_ARGUMENT")
            self.assertIn("unverified", refused_unverified["error"]["message"].lower())

            allowed_unverified = unverified_client.call_ok(
                "umbra_read",
                {
                    "id": "static.binary.correlate_address",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "address": "0x1000",
                        "from": "rva",
                        "ida_session_id": unverified_ida_sid,
                        "allow_unverified": True,
                    },
                },
            )
            self.assertEqual(allowed_unverified["overall_verdict"], "unverified")
            self.assertFalse(allowed_unverified["verified"])
            self.assertEqual(allowed_unverified["coordinates"]["ida_ea"], "0x140001000")

            unverified_client.call_ok(
                "umbra_call",
                {"id": "static.ida.close_database", "session_id": unverified_ida_sid, "arguments": {"save": False}},
            )
            unverified_ida_sid = None
        finally:
            if unverified_ida_sid is not None:
                try:
                    unverified_client.call_raw(
                        "umbra_call",
                        {"id": "static.ida.close_database", "session_id": unverified_ida_sid, "arguments": {"save": False}},
                    )
                except Exception:
                    pass
            unverified_client.close()

    def test_emulation_unicorn_and_speakeasy_via_global_catalogue(self):
        client = McpClient()
        emu_py = Path(os.environ.get("APPDATA", "")) / "uv/tools/speakeasy-emulator/Scripts/python.exe"
        unicorn_sids = []
        try:
            emu_help = client.call_ok("umbra_help", {"category": "emulation"})
            self.assertEqual(emu_help["category"], "emulation")
            self.assertEqual(
                {t["id"] for t in emu_help["tools"]},
                {
                    "emulation.unicorn",
                    "emulation.speakeasy",
                    "emulation.angr",
                    "emulation.triton",
                    "emulation.qiling",
                },
            )
            self.assertNotIn("arguments_schema", json.dumps(emu_help))

            for mut_op in (
                "emulation.unicorn.create",
                "emulation.unicorn.run",
                "emulation.unicorn.write_memory",
                "emulation.unicorn.set_registers",
                "emulation.unicorn.snapshot",
            ):
                _, err = client.call_err("umbra_read", {"id": mut_op, "arguments": {}})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_call")

            for ro_op in (
                "emulation.unicorn.read_memory",
                "emulation.speakeasy.emulate_pe",
                "emulation.speakeasy.emulate_shellcode",
            ):
                _, err = client.call_err("umbra_call", {"id": ro_op, "arguments": {}})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_read")

            _, missing_u = client.call_err(
                "umbra_call",
                {
                    "id": "emulation.unicorn.create",
                    "arguments": {"arch": "x64", "python_executable": str(self.workdir / "missing-emu.exe")},
                },
            )
            self.assertEqual(missing_u["error"]["code"], "NOT_SUPPORTED")

            _, missing_s = client.call_err(
                "umbra_read",
                {
                    "id": "emulation.speakeasy.emulate_shellcode",
                    "arguments": {
                        "arch": "x64",
                        "bytes": "4831c0c3",
                        "python_executable": str(self.workdir / "missing-emu.exe"),
                    },
                },
            )
            self.assertEqual(missing_s["error"]["code"], "NOT_SUPPORTED")

            if not emu_py.is_file():
                return

            created = client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.create", "arguments": {"arch": "x64", "python_executable": str(emu_py)}},
            )
            sid = created["session_id"]
            unicorn_sids.append(sid)
            self.assertEqual(created["arch"], "x64")

            client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.map_memory",
                    "session_id": sid,
                    "arguments": {"address": "0x10000", "size": 4096, "permissions": "r-x"},
                },
            )
            client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.map_memory",
                    "session_id": sid,
                    "arguments": {"address": "0x20000", "size": 4096, "permissions": "rw-"},
                },
            )

            stub = (
                "48bb0000020000000000"
                "b905000000"
                "803355"
                "48ffc3"
                "ffc9"
                "75f6"
                "48b82a00000000000000"
                "c3"
            )
            encrypted = [b ^ 0x55 for b in b"UMBRA"]
            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.write_memory", "session_id": sid, "arguments": {"address": "0x10000", "data": stub}},
            )
            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.write_memory", "session_id": sid, "arguments": {"address": "0x20000", "data": encrypted}},
            )

            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.snapshot", "session_id": sid, "arguments": {"action": "save", "name": "before"}},
            )
            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.set_registers", "session_id": sid, "arguments": {"registers": {"rip": "0x10000"}}},
            )

            run_res = client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.run",
                    "session_id": sid,
                    "arguments": {"until_address": "0x10023", "trace_instructions": True, "trace_memory": True, "max_trace": 256},
                },
            )
            self.assertEqual(run_res["stop_reason"], "until_address")
            self.assertEqual(int(run_res["registers"]["rax"], 16), 42)
            self.assertGreater(len(run_res["trace"]), 0)

            decrypted = client.call_ok(
                "umbra_read",
                {"id": "emulation.unicorn.read_memory", "session_id": sid, "arguments": {"address": "0x20000", "size": 5}},
            )
            self.assertEqual(decrypted["data"], list(b"UMBRA"))

            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.snapshot", "session_id": sid, "arguments": {"action": "restore", "name": "before"}},
            )
            reverted = client.call_ok(
                "umbra_read",
                {"id": "emulation.unicorn.read_memory", "session_id": sid, "arguments": {"address": "0x20000", "size": 5}},
            )
            self.assertEqual(reverted["data"], encrypted)

            client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.set_registers", "session_id": sid, "arguments": {"registers": {"rip": "0x10000"}}},
            )
            step_res = client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.step", "session_id": sid, "arguments": {"count": 2}},
            )
            self.assertEqual(step_res["instructions_executed"], 2)
            self.assertEqual(int(step_res["registers"]["rbx"], 16), 0x20000)
            self.assertEqual(int(step_res["registers"]["rcx"], 16), 5)

            loaded_pe = client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.load_binary",
                    "session_id": sid,
                    "arguments": {"path": str(self.probe_exe), "module_base": "0x40000000", "set_pc": True},
                },
            )
            self.assertEqual(int(loaded_pe["module_base"], 16), 0x40000000)
            pe_hdr = client.call_ok(
                "umbra_read",
                {"id": "emulation.unicorn.read_memory", "session_id": sid, "arguments": {"address": "0x40000000", "size": 2}},
            )
            self.assertEqual(pe_hdr["data"], [0x4D, 0x5A])

            regions = client.call_ok("umbra_read", {"id": "emulation.unicorn.regions", "session_id": sid, "arguments": {}})
            self.assertTrue(any(int(r["base"], 16) == 0x40000000 for r in regions["regions"]))

            client.call_ok("umbra_call", {"id": "emulation.unicorn.close", "session_id": sid, "arguments": {}})
            unicorn_sids.remove(sid)

            arm64 = client.call_ok(
                "umbra_call",
                {"id": "emulation.unicorn.create", "arguments": {"arch": "arm64", "python_executable": str(emu_py)}},
            )
            arm_sid = arm64["session_id"]
            unicorn_sids.append(arm_sid)
            client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.map_memory",
                    "session_id": arm_sid,
                    "arguments": {"address": "0x10000", "size": 4096, "permissions": "rwx"},
                },
            )
            client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.write_memory",
                    "session_id": arm_sid,
                    "arguments": {"address": "0x10000", "data": "400580d200200091"},
                },
            )
            arm_run = client.call_ok(
                "umbra_call",
                {
                    "id": "emulation.unicorn.run",
                    "session_id": arm_sid,
                    "arguments": {"start_address": "0x10000", "until_address": "0x10008"},
                },
            )
            self.assertEqual(int(arm_run["registers"]["x0"], 16), 50)
            client.call_ok("umbra_call", {"id": "emulation.unicorn.close", "session_id": arm_sid, "arguments": {}})
            unicorn_sids.remove(arm_sid)

            se_sc = client.call_ok(
                "umbra_read",
                {
                    "id": "emulation.speakeasy.emulate_shellcode",
                    "arguments": {
                        "arch": "x64",
                        "bytes": "4831c048ffc0c3",
                        "python_executable": str(emu_py),
                    },
                },
                timeout=max(REQUEST_TIMEOUT, 60.0),
            )
            self.assertEqual(se_sc["file_type"], "shellcode")
            self.assertEqual(se_sc["arch"], "x64")
            self.assertGreaterEqual(se_sc["runs"][0]["instruction_count"], 3)

            se_pe = client.call_ok(
                "umbra_read",
                {
                    "id": "emulation.speakeasy.emulate_pe",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "max_api_count": 500,
                        "emulation_timeout_secs": 10,
                        "python_executable": str(emu_py),
                    },
                },
                timeout=max(REQUEST_TIMEOUT, 60.0),
            )
            self.assertEqual(se_pe["arch"], "x64")
            self.assertIn("api_calls", se_pe)
            self.assertGreaterEqual(len(se_pe["runs"]), 1)
        finally:
            for sid in list(unicorn_sids):
                try:
                    client.call_raw("umbra_call", {"id": "emulation.unicorn.close", "session_id": sid, "arguments": {}})
                except Exception:
                    pass
            client.close()

    def test_emulation_angr_triton_qiling_via_global_catalogue(self):
        client = McpClient()
        tools_root = Path(os.environ.get("APPDATA", "")) / "uv/tools"
        triton_py = tools_root / "triton/Scripts/python.exe"
        angr_py = tools_root / "angr/Scripts/python.exe"
        qiling_py = tools_root / "qiling/Scripts/python.exe"
        try:
            for ro_op in (
                "emulation.angr.cfg",
                "emulation.angr.solve_path",
                "emulation.angr.disassemble_block",
                "emulation.triton.taint_trace",
                "emulation.triton.solve_constraints",
                "emulation.qiling.emulate_shellcode",
                "emulation.qiling.emulate_binary",
            ):
                _, err = client.call_err("umbra_call", {"id": ro_op, "arguments": {}})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_read")

            for missing_id, extra_args in (
                ("emulation.angr.disassemble_block", {"bytes": "4831c0c3", "arch": "x64", "address": "0x10000"}),
                ("emulation.triton.taint_trace", {"bytes": "4831c0c3", "arch": "x64"}),
                ("emulation.qiling.emulate_shellcode", {"bytes": "4831c0c3", "arch": "x64", "ostype": "linux"}),
            ):
                _, err = client.call_err(
                    "umbra_read",
                    {"id": missing_id, "arguments": {**extra_args, "python_executable": str(self.workdir / "missing-emu.exe")}},
                )
                self.assertEqual(err["error"]["code"], "NOT_SUPPORTED")

            if triton_py.is_file():
                taint = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.triton.taint_trace",
                        "arguments": {
                            "arch": "x64",
                            "bytes": "4889f84883f0554889c348c7c107000000",
                            "tainted_registers": ["rdi"],
                            "initial_registers": {"rdi": "0x11"},
                            "python_executable": str(triton_py),
                        },
                    },
                )
                self.assertEqual(taint["instructions_executed"], 4)
                self.assertIn("rax", taint["tainted_registers"])
                self.assertIn("rbx", taint["tainted_registers"])
                self.assertNotIn("rcx", taint["tainted_registers"])

                solved_t = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.triton.solve_constraints",
                        "arguments": {
                            "arch": "x64",
                            "bytes": "4889f84883f0424883c010",
                            "symbolic_registers": ["rdi"],
                            "target_register": {"name": "rax", "value": "0x100"},
                            "python_executable": str(triton_py),
                        },
                    },
                )
                self.assertTrue(solved_t["sat"])
                rdi_val = int(solved_t["model"]["reg:rdi"]["value"], 16)
                self.assertEqual(((rdi_val ^ 0x42) + 0x10) & 0xFFFFFFFFFFFFFFFF, 0x100)

            if angr_py.is_file():
                cfg_res = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.angr.cfg",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "limit": 20,
                            "python_executable": str(angr_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertGreaterEqual(cfg_res["function_count"], 1)
                self.assertGreaterEqual(len(cfg_res["functions"]), 1)

                blk = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.angr.disassemble_block",
                        "arguments": {
                            "bytes": "4831c048ffc0c3",
                            "arch": "x64",
                            "address": "0x10000",
                            "python_executable": str(angr_py),
                        },
                    },
                )
                self.assertEqual(blk["instruction_count"], 3)
                self.assertGreater(blk["vex_statement_count"], 0)

                path_res = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.angr.solve_path",
                        "arguments": {
                            "bytes": "83f72a83ff157406b800000000c3b801000000c3",
                            "arch": "x64",
                            "find_addresses": ["0x1000e"],
                            "avoid_addresses": ["0x10008"],
                            "symbolic_registers": ["rdi"],
                            "python_executable": str(angr_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertTrue(path_res["found"])
                solved_edi = int(path_res["solutions"]["reg:rdi"]["int"], 16) & 0xFFFFFFFF
                self.assertEqual(solved_edi, 0x2A ^ 0x15)

            if qiling_py.is_file():
                ql_res = client.call_ok(
                    "umbra_read",
                    {
                        "id": "emulation.qiling.emulate_shellcode",
                        "arguments": {
                            "bytes": "48c7c02a0000004883c00890",
                            "arch": "x64",
                            "ostype": "linux",
                            "max_instructions": 3,
                            "python_executable": str(qiling_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertEqual(ql_res["instructions_executed"], 3)
                self.assertEqual(int(ql_res["registers"]["rax"], 16), 50)
        finally:
            client.close()

    def test_lief_pefile_and_binwalk_via_global_catalogue(self):
        import gzip
        import shutil

        client = McpClient()
        try:
            client.initialize()

            for mutating_id, args in [
                (
                    "static.lief.patch",
                    {
                        "path": str(self.probe_exe),
                        "output_path": str(self.workdir / "blocked_patch.exe"),
                        "patches": [{"address": "0x1000", "bytes": "90"}],
                    },
                ),
                (
                    "static.binwalk.extract",
                    {
                        "path": str(self.probe_exe),
                        "output_dir": str(self.workdir / "blocked_extract"),
                    },
                ),
            ]:
                _, err = client.call_err(
                    "umbra_read",
                    {"id": mutating_id, "arguments": args},
                )
                self.assertIn("umbra_call", err["error"]["message"])

            missing_py = self.workdir / "__missing_python__.exe"
            _, missing_lief = client.call_err(
                "umbra_read",
                {
                    "id": "static.lief.inspect",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "python_path": str(missing_py),
                    },
                },
            )
            self.assertEqual(missing_lief["error"].get("code"), "NOT_SUPPORTED")

            _, missing_pefile = client.call_err(
                "umbra_read",
                {
                    "id": "static.pefile.inspect",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "python_path": str(missing_py),
                    },
                },
            )
            self.assertEqual(missing_pefile["error"].get("code"), "NOT_SUPPORTED")

            _, missing_binwalk = client.call_err(
                "umbra_read",
                {
                    "id": "static.binwalk.scan",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "binwalk_path": str(self.workdir / "__missing_binwalk__.exe"),
                    },
                },
            )
            self.assertEqual(missing_binwalk["error"].get("code"), "NOT_SUPPORTED")

            appdata = Path(os.environ.get("APPDATA", ""))
            lief_py = (
                appdata / "uv" / "tools" / "lief" / "Scripts" / "python.exe"
                if os.name == "nt"
                else Path.home() / ".local" / "share" / "uv" / "tools" / "lief" / "bin" / "python"
            )
            if lief_py.is_file():
                inspected = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.lief.inspect",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "python_path": str(lief_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertEqual(inspected["format"], "PE")
                self.assertGreater(inspected["section_count"], 0)
                self.assertIn("authentihash_sha256", inspected["pe"])

                syms = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.lief.symbols",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "kind": "imports",
                            "limit": 20,
                            "python_path": str(lief_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertGreater(syms["total"], 0)
                self.assertTrue(any(item["kind"] == "import" for item in syms["items"]))

                patched_exe = self.workdir / "probe_patched.exe"
                patched = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.lief.patch",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "output_path": str(patched_exe),
                            "patches": [
                                {
                                    "address": inspected["entrypoint"],
                                    "bytes": "90 90 90 90",
                                    "va_type": "va",
                                }
                            ],
                            "python_path": str(lief_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertTrue(patched_exe.is_file())
                self.assertGreater(patched["output_size"], 0)

                disasm = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.zydis.disassemble_file",
                        "arguments": {
                            "path": str(patched_exe),
                            "address": inspected["entrypoint"],
                            "max_instructions": 4,
                        },
                    },
                )
                self.assertEqual(
                    [ins["mnemonic"] for ins in disasm["instructions"]],
                    ["nop", "nop", "nop", "nop"],
                )

                _, overwrite_err = client.call_err(
                    "umbra_call",
                    {
                        "id": "static.lief.patch",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "output_path": str(patched_exe),
                            "overwrite": False,
                            "patches": [
                                {
                                    "address": inspected["entrypoint"],
                                    "bytes": "90",
                                }
                            ],
                            "python_path": str(lief_py),
                        },
                    },
                )
                self.assertIn("overwrite", overwrite_err["error"]["message"].lower())

            pefile_py = (
                appdata / "uv" / "tools" / "pefile" / "Scripts" / "python.exe"
                if os.name == "nt"
                else Path.home() / ".local" / "share" / "uv" / "tools" / "pefile" / "bin" / "python"
            )
            if pefile_py.is_file():
                pe_info = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.pefile.inspect",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "python_path": str(pefile_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertTrue(pe_info["is_exe"])
                self.assertTrue(pe_info["imphash"])
                self.assertGreater(pe_info["section_count"], 0)

                notepad = Path(r"C:\Windows\System32\notepad.exe")
                res_target = notepad if notepad.is_file() else self.probe_exe
                res_info = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.pefile.resources",
                        "arguments": {
                            "path": str(res_target),
                            "include_preview_hex": True,
                            "limit": 50,
                            "python_path": str(pefile_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertIn("items", res_info)
                if res_target == notepad:
                    self.assertGreater(res_info["total"], 0)
                    self.assertEqual(
                        res_info["version_info"]["strings"].get("CompanyName"),
                        "Microsoft Corporation",
                    )

            binwalk_found = shutil.which("binwalk")
            if not binwalk_found:
                cargo_bw = Path.home() / ".cargo" / "bin" / ("binwalk.exe" if os.name == "nt" else "binwalk")
                if cargo_bw.is_file():
                    binwalk_found = str(cargo_bw)
            if binwalk_found:
                blob_path = self.workdir / "firmware_blob.bin"
                marker = b"umbra-binwalk-payload-check\n"
                blob_path.write_bytes(b"\x00" * 128 + gzip.compress(marker) + b"\xff" * 64)

                scan_res = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binwalk.scan",
                        "arguments": {
                            "path": str(blob_path),
                            "binwalk_path": binwalk_found,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertGreaterEqual(scan_res["total"], 1)
                self.assertTrue(
                    any(sig["name"] == "gzip" and sig["offset"] == 128 for sig in scan_res["signatures"])
                )

                extract_dir = self.workdir / "binwalk_extracted"
                extract_res = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.binwalk.extract",
                        "arguments": {
                            "path": str(blob_path),
                            "output_dir": str(extract_dir),
                            "matryoshka": True,
                            "binwalk_path": binwalk_found,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertGreaterEqual(len(extract_res["extractions"]), 1)
                self.assertGreaterEqual(extract_res["total_extracted_files"], 1)
                extracted_payloads = [
                    p.read_bytes() for p in extract_dir.rglob("*") if p.is_file()
                ]
                self.assertTrue(any(marker in data for data in extracted_payloads))
        finally:
            client.close()

    def test_system_observability_etw_and_procmon_via_global_catalogue(self):
        import ctypes
        import shutil

        client = McpClient()
        procmon_started = False
        try:
            client.initialize()

            cat = client.call_ok("umbra_help", {"category": "instrumentation"})
            self.assertEqual(
                {entry["id"] for entry in cat["tools"]},
                {
                    "instrumentation.dynamorio",
                    "instrumentation.etw",
                    "instrumentation.frida",
                    "instrumentation.procmon",
                    "instrumentation.qbdi",
                },
            )

            providers = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.etw.list_providers",
                    "arguments": {"filter": "Kernel-Process", "limit": 50},
                },
            )
            self.assertGreaterEqual(providers["total"], 1)
            self.assertTrue(
                any(
                    p["name"] == "Microsoft-Windows-Kernel-Process"
                    and p["guid"] == "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"
                    for p in providers["providers"]
                )
            )

            for mutating_id, args in [
                (
                    "instrumentation.procmon.capture",
                    {"output_path": str(self.workdir / "blocked.pml"), "duration_seconds": 1},
                ),
                (
                    "instrumentation.procmon.start",
                    {"output_path": str(self.workdir / "blocked_start.pml")},
                ),
                ("instrumentation.procmon.stop", {}),
                (
                    "instrumentation.procmon.export",
                    {
                        "input_path": str(self.probe_exe),
                        "output_path": str(self.workdir / "blocked.csv"),
                    },
                ),
            ]:
                _, err = client.call_err(
                    "umbra_read",
                    {"id": mutating_id, "arguments": args},
                )
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_call")

            _, missing_pm = client.call_err(
                "umbra_call",
                {
                    "id": "instrumentation.procmon.capture",
                    "arguments": {
                        "output_path": str(self.workdir / "missing.pml"),
                        "duration_seconds": 1,
                        "procmon_path": str(self.workdir / "__missing_procmon__.exe"),
                    },
                },
            )
            self.assertEqual(missing_pm["error"]["code"], "NOT_SUPPORTED")

            sample_csv = self.workdir / "synthetic_procmon.csv"
            sample_csv.write_text(
                "\n".join(
                    [
                        '"Time of Day","Process Name","PID","Event Class","Operation","Path","Result","Detail"',
                        '"05:50:00.1000000","probe_pdb.exe","4242","File System","CreateFile","C:\\Windows\\Temp\\alpha.txt","SUCCESS","Desired Access: Read Data"',
                        '"05:50:00.2000000","notepad.exe","5150","Registry","RegQueryValue","HKCU\\Software\\Microsoft\\Notepad\\Status","NAME NOT FOUND","Length: 144"',
                        '"05:50:00.3000000","probe_pdb.exe","4242","File System","WriteFile","C:\\Windows\\Temp\\beta.bin","SUCCESS","Offset: 0, Length: 64"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            _, missing_py = client.call_err(
                "umbra_read",
                {
                    "id": "instrumentation.procmon.inspect",
                    "arguments": {
                        "path": str(sample_csv),
                        "python_path": str(self.workdir / "__missing_pm_python__.exe"),
                    },
                },
            )
            self.assertEqual(missing_py["error"]["code"], "NOT_SUPPORTED")

            appdata = Path(os.environ.get("APPDATA", ""))
            procmon_py = (
                appdata / "uv" / "tools" / "procmon-parser" / "Scripts" / "python.exe"
                if os.name == "nt"
                else Path.home()
                / ".local"
                / "share"
                / "uv"
                / "tools"
                / "procmon-parser"
                / "bin"
                / "python"
            )
            python_override = str(procmon_py) if procmon_py.is_file() else None
            csv_inspect_args = {"path": str(sample_csv)}
            if python_override:
                csv_inspect_args["python_path"] = python_override
            csv_summary = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.procmon.inspect",
                    "arguments": csv_inspect_args,
                },
                timeout=max(REQUEST_TIMEOUT, 60.0),
            )
            self.assertEqual(csv_summary["source_format"], "csv")
            self.assertEqual(csv_summary["event_count"], 3)
            self.assertEqual(csv_summary["process_count"], 2)

            csv_events_args = {
                "path": str(sample_csv),
                "process_name": "probe_pdb",
                "path_contains": "beta.bin",
                "limit": 10,
            }
            if python_override:
                csv_events_args["python_path"] = python_override
            csv_events = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.procmon.events",
                    "arguments": csv_events_args,
                },
                timeout=max(REQUEST_TIMEOUT, 60.0),
            )
            self.assertEqual(csv_events["matched_total"], 1)
            self.assertEqual(csv_events["items"][0]["pid"], 4242)
            self.assertEqual(csv_events["items"][0]["operation"], "WriteFile")

            is_admin = bool(
                os.name == "nt" and ctypes.windll.shell32.IsUserAnAdmin()
            )
            local_app_data = Path(os.environ.get("LOCALAPPDATA", ""))
            procmon_exe = shutil.which("Procmon64.exe") or shutil.which("Procmon.exe")
            if not procmon_exe and local_app_data:
                winapps_pm = local_app_data / "Microsoft" / "WindowsApps" / "Procmon.exe"
                if winapps_pm.is_file():
                    procmon_exe = str(winapps_pm)

            if is_admin and procmon_exe and procmon_py.is_file():
                cap_pml = self.workdir / "live_capture.pml"
                cap_res = client.call_ok(
                    "umbra_call",
                    {
                        "id": "instrumentation.procmon.capture",
                        "arguments": {
                            "output_path": str(cap_pml),
                            "duration_seconds": 1,
                            "procmon_path": procmon_exe,
                            "timeout_ms": 60000,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 90.0),
                )
                self.assertEqual(cap_res["status"], "completed")
                self.assertTrue(cap_pml.is_file())
                self.assertGreater(cap_res["file_size_bytes"], 0)

                pml_summary = client.call_ok(
                    "umbra_read",
                    {
                        "id": "instrumentation.procmon.inspect",
                        "arguments": {
                            "path": str(cap_pml),
                            "python_path": str(procmon_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 90.0),
                )
                self.assertEqual(pml_summary["source_format"], "pml")
                self.assertGreater(pml_summary["event_count"], 0)
                self.assertGreater(pml_summary["process_count"], 0)

                pml_events = client.call_ok(
                    "umbra_read",
                    {
                        "id": "instrumentation.procmon.events",
                        "arguments": {
                            "path": str(cap_pml),
                            "limit": 10,
                            "python_path": str(procmon_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 90.0),
                )
                self.assertGreater(pml_events["matched_total"], 0)
                self.assertGreater(len(pml_events["items"]), 0)

                exported_csv = self.workdir / "live_exported.csv"
                export_res = client.call_ok(
                    "umbra_call",
                    {
                        "id": "instrumentation.procmon.export",
                        "arguments": {
                            "input_path": str(cap_pml),
                            "output_path": str(exported_csv),
                            "procmon_path": procmon_exe,
                            "timeout_ms": 90000,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 120.0),
                )
                self.assertEqual(export_res["status"], "exported")
                self.assertTrue(exported_csv.is_file())
                self.assertGreater(export_res["file_size_bytes"], 0)

                _, overwrite_err = client.call_err(
                    "umbra_call",
                    {
                        "id": "instrumentation.procmon.export",
                        "arguments": {
                            "input_path": str(cap_pml),
                            "output_path": str(exported_csv),
                            "overwrite": False,
                            "procmon_path": procmon_exe,
                        },
                    },
                )
                self.assertEqual(overwrite_err["error"]["code"], "INVALID_ARGUMENT")

                exp_summary = client.call_ok(
                    "umbra_read",
                    {
                        "id": "instrumentation.procmon.inspect",
                        "arguments": {
                            "path": str(exported_csv),
                            "python_path": str(procmon_py),
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 90.0),
                )
                self.assertEqual(exp_summary["source_format"], "csv")
                self.assertGreater(exp_summary["event_count"], 0)

                interactive_pml = self.workdir / "interactive_capture.pml"
                start_res = client.call_ok(
                    "umbra_call",
                    {
                        "id": "instrumentation.procmon.start",
                        "arguments": {
                            "output_path": str(interactive_pml),
                            "procmon_path": procmon_exe,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                procmon_started = True
                self.assertEqual(start_res["status"], "running")

                marker_file = self.workdir / "umbra_procmon_marker.txt"
                marker_file.write_text("procmon interactive trace check", encoding="utf-8")

                stop_res = client.call_ok(
                    "umbra_call",
                    {
                        "id": "instrumentation.procmon.stop",
                        "arguments": {"procmon_path": procmon_exe},
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                procmon_started = False
                self.assertEqual(stop_res["status"], "stopped")
                self.assertTrue(interactive_pml.is_file())
                self.assertGreater(stop_res["file_size_bytes"], 0)
        finally:
            if procmon_started:
                try:
                    client.call_raw("umbra_call", {"id": "instrumentation.procmon.stop", "arguments": {}})
                except Exception:
                    pass
            client.close()

    def test_ghidra_and_binja_static_analysis_via_global_catalogue(self):
        import textwrap

        client = McpClient()
        ghidra_sid = None
        binja_sid = None
        try:
            client.initialize()

            for mutating_id, args in [
                ("static.ghidra.open_program", {"path": str(self.probe_exe)}),
                ("static.ghidra.rename", {"address": "0x1000", "name": "foo"}),
                ("static.ghidra.save_program", {}),
                ("static.binja.open_binary", {"path": str(self.probe_exe)}),
                ("static.binja.rename", {"address": "0x1000", "name": "foo"}),
                (
                    "static.binja.save_database",
                    {"output_path": str(self.workdir / "blocked.bndb")},
                ),
            ]:
                _, err = client.call_err("umbra_read", {"id": mutating_id, "arguments": args})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_call")

            _, missing_gh = client.call_err(
                "umbra_call",
                {
                    "id": "static.ghidra.open_program",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "ghidra_install_dir": str(self.workdir / "__missing_ghidra__"),
                        "python_path": str(self.workdir / "__missing_pg__.exe"),
                    },
                },
            )
            self.assertEqual(missing_gh["error"]["code"], "NOT_SUPPORTED")

            _, missing_bn = client.call_err(
                "umbra_call",
                {
                    "id": "static.binja.open_binary",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "python_path": str(self.workdir / "__missing_bn__.exe"),
                    },
                },
            )
            self.assertEqual(missing_bn["error"]["code"], "NOT_SUPPORTED")

            appdata = Path(os.environ.get("APPDATA", ""))
            pg_py = (
                appdata / "uv" / "tools" / "pyghidra" / "Scripts" / "python.exe"
                if os.name == "nt"
                else Path.home() / ".local" / "share" / "uv" / "tools" / "pyghidra" / "bin" / "python"
            )
            ghidra_dir = None
            env_gh = os.environ.get("UMBRA_GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_INSTALL_DIR")
            if env_gh and Path(env_gh).is_dir():
                ghidra_dir = env_gh
            elif Path(r"C:\Dev\ghidra").is_dir():
                candidates = sorted(Path(r"C:\Dev\ghidra").glob("ghidra_*"))
                if candidates:
                    ghidra_dir = str(candidates[-1])

            if ghidra_dir and pg_py.is_file():
                opened = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.ghidra.open_program",
                        "arguments": {
                            "path": str(self.probe_exe),
                            "ghidra_install_dir": ghidra_dir,
                            "python_path": str(pg_py),
                            "timeout_ms": 120000,
                        },
                    },
                    timeout=max(REQUEST_TIMEOUT, 120.0),
                )
                ghidra_sid = opened["session_id"]
                self.assertGreater(opened["program_info"]["function_count"], 0)

                pinfo = client.call_ok(
                    "umbra_read",
                    {"id": "static.ghidra.program_info", "session_id": ghidra_sid, "arguments": {}},
                )
                self.assertIn("language_id", pinfo)

                _, gh_miss = client.call_err(
                    "umbra_read",
                    {
                        "id": "static.ghidra.function_at",
                        "session_id": ghidra_sid,
                        "arguments": {"address": "0x0"},
                    },
                )
                self.assertEqual(gh_miss["error"]["code"], "TARGET_ERROR")
                pinfo_after = client.call_ok(
                    "umbra_read",
                    {"id": "static.ghidra.program_info", "session_id": ghidra_sid, "arguments": {}},
                )
                self.assertEqual(pinfo_after["image_base"], pinfo["image_base"])

                fns = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.functions",
                        "session_id": ghidra_sid,
                        "arguments": {"limit": 50},
                    },
                )
                self.assertGreater(fns["total"], 0)
                real_fns = [
                    f for f in fns["functions"] if not f["is_external"] and not f["is_thunk"]
                ]
                self.assertGreater(len(real_fns), 0)
                target_addr = real_fns[0]["entry"]

                fn_at = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.function_at",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr},
                    },
                )
                self.assertEqual(fn_at["entry"], target_addr)

                decomp = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.decompile",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr},
                    },
                    timeout=max(REQUEST_TIMEOUT, 60.0),
                )
                self.assertIn("(", decomp["code"])

                disasm = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.disassemble",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr, "max_instructions": 5},
                    },
                )
                self.assertGreater(disasm["count"], 0)

                strs = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.strings",
                        "session_id": ghidra_sid,
                        "arguments": {"limit": 10},
                    },
                )
                self.assertGreaterEqual(strs["total"], 0)

                imps = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.imports",
                        "session_id": ghidra_sid,
                        "arguments": {"limit": 10},
                    },
                )
                self.assertGreater(imps["total"], 0)

                exps = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.exports",
                        "session_id": ghidra_sid,
                        "arguments": {"limit": 10},
                    },
                )
                self.assertIn("exports", exps)

                xto = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.xrefs_to",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr, "limit": 10},
                    },
                )
                self.assertIn("refs", xto)

                xfrom = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.xrefs_from",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr, "limit": 10},
                    },
                )
                self.assertIn("refs", xfrom)

                rbytes = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.read_bytes",
                        "session_id": ghidra_sid,
                        "arguments": {"address": pinfo["image_base"], "size": 2},
                    },
                )
                self.assertEqual(rbytes["data"], [0x4D, 0x5A])

                renamed = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.ghidra.rename",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr, "name": "umbra_ghidra_fn"},
                    },
                )
                self.assertEqual(renamed["name"], "umbra_ghidra_fn")

                commented = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.ghidra.set_comment",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr, "comment": "umbra ghidra note"},
                    },
                )
                self.assertEqual(commented["comment"], "umbra ghidra note")

                fn_after = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.ghidra.function_at",
                        "session_id": ghidra_sid,
                        "arguments": {"address": target_addr},
                    },
                )
                self.assertEqual(fn_after["name"], "umbra_ghidra_fn")
                self.assertEqual(fn_after["comment"], "umbra ghidra note")

                saved = client.call_ok(
                    "umbra_call",
                    {"id": "static.ghidra.save_program", "session_id": ghidra_sid, "arguments": {}},
                )
                self.assertEqual(saved["status"], "saved")

                closed = client.call_ok(
                    "umbra_call",
                    {"id": "static.ghidra.close_program", "session_id": ghidra_sid, "arguments": {}},
                )
                ghidra_sid = None
                self.assertEqual(closed["status"], "closed")

            mock_bn_dir = self.workdir / "mock_bn_api"
            mock_bn_dir.mkdir(parents=True, exist_ok=True)
            (mock_bn_dir / "binaryninja.py").write_text(
                textwrap.dedent(
                    """
                    import enum
                    import os

                    __version__ = "5.0.0-mock"

                    class SymbolType(enum.Enum):
                        FunctionSymbol = 1
                        ImportedFunctionSymbol = 2
                        ExternalSymbol = 3
                        DataSymbol = 4

                    class Symbol:
                        def __init__(self, sym_type, address, name, full_name=None, namespace="KERNEL32.dll"):
                            self.type = sym_type
                            self.address = address
                            self.name = name
                            self.full_name = full_name or name
                            class NS:
                                pass
                            ns = NS()
                            ns.name = namespace
                            self.namespace = ns

                    class _Named:
                        def __init__(self, name):
                            self.name = name

                    class _IL:
                        def __init__(self, lines):
                            self.lines = lines

                    class _Str:
                        def __init__(self, start, value):
                            self.start = start
                            self.value = value
                            self.length = len(value)
                            self.type = _Named("AsciiString")

                    class _Ref:
                        def __init__(self, address, fn):
                            self.address = address
                            self.function = fn

                    class _Seg:
                        start = 0x140000000
                        end = 0x140002000
                        length = 0x2000
                        readable = True
                        writable = False
                        executable = True

                    class _Sec:
                        start = 0x140001000
                        end = 0x140002000
                        length = 0x1000

                    class Function:
                        def __init__(self, start, name):
                            self.start = start
                            self.name = name
                            self.total_bytes = 16
                            self.highest_address = start + 16
                            self.calling_convention = _Named("win64")
                            self.parameter_vars = ["arg1"]
                            self.symbol = Symbol(SymbolType.FunctionSymbol, start, name)
                            self.pseudo_c = _IL([f"int64_t {name}(int64_t arg1) {{ return arg1 + 1; }}"])
                            self.hlil = _IL(["return arg1 + 1"])
                            self.mlil = _IL(["rax = rcx + 1"])
                            self.llil = _IL(["rax = rcx + 1"])
                            self.comments = {}

                        def set_comment_at(self, addr, comment):
                            self.comments[addr] = comment

                    class _FileRef:
                        def close(self):
                            pass

                    class MockBinaryView:
                        def __init__(self, path):
                            with open(path, "rb") as fh:
                                self._raw = fh.read(0x2000)
                            self.file = _FileRef()
                            self.view_type = "PE"
                            self.arch = _Named("x86_64")
                            self.platform = _Named("windows-x86_64")
                            self.entry_point = 0x140001000
                            self.start = 0x140000000
                            self.end = 0x140002000
                            self.length = 0x2000
                            self.segments = [_Seg()]
                            self.sections = {".text": _Sec()}
                            self.functions = [Function(0x140001000, "sub_140001000")]
                            self._symbols = [
                                Symbol(SymbolType.ImportedFunctionSymbol, 0x140002000, "ExitProcess", "KERNEL32!ExitProcess"),
                                Symbol(SymbolType.ExternalSymbol, 0x140001000, "entry"),
                            ]
                            self._comments = {}

                        def get_function_at(self, addr):
                            for f in self.functions:
                                if f.start == addr:
                                    return f
                            return None

                        def get_functions_containing(self, addr):
                            return [f for f in self.functions if f.start <= addr < f.highest_address]

                        def get_comment_at(self, addr):
                            fn = self.get_function_at(addr)
                            if fn and addr in fn.comments:
                                return fn.comments[addr]
                            return self._comments.get(addr, "")

                        def set_comment_at(self, addr, comment):
                            self._comments[addr] = comment

                        def get_disassembly(self, addr):
                            if addr == 0x140001000:
                                return "lea rax, [rcx + 1]"
                            if addr == 0x140001004:
                                return "ret"
                            return None

                        def get_instruction_length(self, addr):
                            if addr == 0x140001000:
                                return 4
                            if addr == 0x140001004:
                                return 1
                            return 0

                        def read(self, addr, size):
                            off = addr - self.start
                            if off < 0:
                                return b""
                            if off < len(self._raw):
                                return self._raw[off : off + size]
                            return bytes([0x90]) * size

                        def get_strings(self):
                            return [_Str(0x140001800, "mock_binja_string")]

                        def get_symbols(self):
                            return list(self._symbols)

                        def get_symbol_at(self, addr):
                            for s in self._symbols:
                                if s.address == addr:
                                    return s
                            return None

                        def define_user_symbol(self, sym):
                            self._symbols.append(sym)

                        def get_code_refs(self, addr):
                            return [_Ref(0x140001080, self.functions[0])]

                        def get_data_refs(self, addr):
                            return [0x140001900]

                        def get_code_refs_from(self, addr):
                            return [0x140001050]

                        def get_data_refs_from(self, addr):
                            return [0x140001800]

                        def create_database(self, out_path):
                            with open(out_path, "wb") as fh:
                                fh.write(b"BNDB_MOCK_DB")

                    def load(path, update_analysis=True):
                        return MockBinaryView(path)
                    """
                ).lstrip(),
                encoding="utf-8",
            )

            bn_py = pg_py if pg_py.is_file() else Path(sys.executable)
            bn_open = client.call_ok(
                "umbra_call",
                {
                    "id": "static.binja.open_binary",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "api_dir": str(mock_bn_dir),
                        "python_path": str(bn_py),
                    },
                },
            )
            binja_sid = bn_open["session_id"]
            self.assertEqual(bn_open["binaryninja_version"], "5.0.0-mock")
            self.assertEqual(bn_open["binary_info"]["architecture"], "x86_64")

            bn_info = client.call_ok(
                "umbra_read",
                {"id": "static.binja.binary_info", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_info["function_count"], 1)

            _, bn_miss = client.call_err(
                "umbra_read",
                {
                    "id": "static.binja.function_at",
                    "session_id": binja_sid,
                    "arguments": {"address": "0x0"},
                },
            )
            self.assertEqual(bn_miss["error"]["code"], "TARGET_ERROR")
            bn_info_after = client.call_ok(
                "umbra_read",
                {"id": "static.binja.binary_info", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_info_after["function_count"], 1)

            bn_fns = client.call_ok(
                "umbra_read",
                {"id": "static.binja.functions", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_fns["total"], 1)
            bn_addr = bn_fns["functions"][0]["start"]

            bn_fn_at = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binja.function_at",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr},
                },
            )
            self.assertEqual(bn_fn_at["name"], "sub_140001000")

            for level in ("pseudo_c", "hlil", "mlil", "llil"):
                dec = client.call_ok(
                    "umbra_read",
                    {
                        "id": "static.binja.decompile",
                        "session_id": binja_sid,
                        "arguments": {"address": bn_addr, "il_level": level},
                    },
                )
                self.assertEqual(dec["il_level"], level)
                self.assertTrue(dec["code"])

            bn_dis = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binja.disassemble",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr, "max_instructions": 4},
                },
            )
            self.assertEqual(bn_dis["count"], 2)

            bn_strs = client.call_ok(
                "umbra_read",
                {"id": "static.binja.strings", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_strs["strings"][0]["value"], "mock_binja_string")

            bn_imps = client.call_ok(
                "umbra_read",
                {"id": "static.binja.imports", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_imps["imports"][0]["name"], "KERNEL32!ExitProcess")

            bn_exps = client.call_ok(
                "umbra_read",
                {"id": "static.binja.exports", "session_id": binja_sid, "arguments": {}},
            )
            self.assertEqual(bn_exps["exports"][0]["name"], "entry")

            bn_xto = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binja.xrefs_to",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr},
                },
            )
            self.assertEqual(bn_xto["total"], 2)

            bn_xfrom = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binja.xrefs_from",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr},
                },
            )
            self.assertEqual(bn_xfrom["total"], 2)

            bn_bytes = client.call_ok(
                "umbra_read",
                {
                    "id": "static.binja.read_bytes",
                    "session_id": binja_sid,
                    "arguments": {"address": "0x140000000", "size": 2},
                },
            )
            self.assertEqual(bn_bytes["data"], [0x4D, 0x5A])

            bn_ren = client.call_ok(
                "umbra_call",
                {
                    "id": "static.binja.rename",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr, "name": "umbra_bn_main"},
                },
            )
            self.assertEqual(bn_ren["name"], "umbra_bn_main")

            bn_cmt = client.call_ok(
                "umbra_call",
                {
                    "id": "static.binja.set_comment",
                    "session_id": binja_sid,
                    "arguments": {"address": bn_addr, "comment": "mock bn comment"},
                },
            )
            self.assertEqual(bn_cmt["comment"], "mock bn comment")

            bndb_path = self.workdir / "mock_out.bndb"
            bn_save = client.call_ok(
                "umbra_call",
                {
                    "id": "static.binja.save_database",
                    "session_id": binja_sid,
                    "arguments": {"output_path": str(bndb_path)},
                },
            )
            self.assertTrue(bndb_path.is_file())
            self.assertGreater(bn_save["output_size"], 0)

            _, bn_ow_err = client.call_err(
                "umbra_call",
                {
                    "id": "static.binja.save_database",
                    "session_id": binja_sid,
                    "arguments": {"output_path": str(bndb_path), "overwrite": False},
                },
            )
            self.assertEqual(bn_ow_err["error"]["code"], "INVALID_ARGUMENT")

            bn_closed = client.call_ok(
                "umbra_call",
                {"id": "static.binja.close_binary", "session_id": binja_sid, "arguments": {}},
            )
            binja_sid = None
            self.assertEqual(bn_closed["status"], "closed")
        finally:
            if binja_sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "static.binja.close_binary", "session_id": binja_sid, "arguments": {}})
                except Exception:
                    pass
            if ghidra_sid is not None:
                try:
                    client.call_raw("umbra_call", {"id": "static.ghidra.close_program", "session_id": ghidra_sid, "arguments": {}})
                except Exception:
                    pass
            client.close()

    def test_capstone_and_iced_decoding_via_global_catalogue(self):
        client = McpClient()
        try:
            client.initialize()

            for read_id, args in [
                ("static.capstone.disassemble", {"bytes": "90", "arch": "x64"}),
                (
                    "static.iced.relocate",
                    {
                        "bytes": "90",
                        "source_address": "0x1000",
                        "target_address": "0x2000",
                    },
                ),
            ]:
                _, err = client.call_err("umbra_call", {"id": read_id, "arguments": args})
                self.assertEqual(err["error"]["code"], "WRONG_DISPATCHER")
                self.assertEqual(err["error"]["accepted_dispatcher"], "umbra_read")

            arm64 = client.call_ok(
                "umbra_read",
                {
                    "id": "static.capstone.disassemble",
                    "arguments": {
                        "bytes": "400580d2c0035fd6",
                        "arch": "arm64",
                        "address": "0x1000",
                        "detail": True,
                        "stop_at_ret": True,
                    },
                },
            )
            self.assertEqual(arm64["arch"], "arm64")
            self.assertEqual(arm64["instruction_count"], 2)
            self.assertTrue(arm64["stopped_at_ret"])
            self.assertEqual(arm64["instructions"][0]["mnemonic"], "mov")
            self.assertEqual(arm64["instructions"][1]["mnemonic"], "ret")
            self.assertIn("x0", arm64["instructions"][0]["regs_write"])

            thumb = client.call_ok(
                "umbra_read",
                {
                    "id": "static.capstone.disassemble",
                    "arguments": {
                        "bytes": "07207047",
                        "arch": "thumb",
                        "address": "0x2000",
                    },
                },
            )
            self.assertEqual([i["mnemonic"] for i in thumb["instructions"]], ["movs", "bx"])

            rv64 = client.call_ok(
                "umbra_read",
                {
                    "id": "static.capstone.disassemble",
                    "arguments": {
                        "bytes": "1305a00267800000",
                        "arch": "riscv64",
                        "address": "0x3000",
                    },
                },
            )
            self.assertEqual(rv64["instructions"][0]["mnemonic"], "addi")

            cs_file = client.call_ok(
                "umbra_read",
                {
                    "id": "static.capstone.disassemble_file",
                    "arguments": {"path": str(self.probe_exe), "max_instructions": 6},
                },
            )
            self.assertEqual(cs_file["arch"], "x64")
            self.assertEqual(cs_file["instruction_count"], 6)

            iced_intel = client.call_ok(
                "umbra_read",
                {
                    "id": "static.iced.analyze",
                    "arguments": {
                        "bytes": "4801d88b0520000000c3",
                        "arch": "x64",
                        "address": "0x140001000",
                        "syntax": "intel",
                        "include_semantics": True,
                        "stop_at_ret": True,
                    },
                },
            )
            self.assertTrue(iced_intel["stopped_at_ret"])
            self.assertEqual(iced_intel["instruction_count"], 3)
            self.assertIn("ZF", iced_intel["instructions"][0]["rflags"]["modified"])
            self.assertIn("CF", iced_intel["instructions"][0]["rflags"]["modified"])
            self.assertEqual(iced_intel["rip_targets"], ["0x140001029"])
            self.assertGreater(len(iced_intel["instructions"][1]["used_memory"]), 0)
            self.assertGreater(len(iced_intel["instructions"][0]["used_registers"]), 0)

            iced_gas = client.call_ok(
                "umbra_read",
                {
                    "id": "static.iced.analyze",
                    "arguments": {
                        "bytes": "4801d8",
                        "arch": "x64",
                        "syntax": "gas",
                        "include_semantics": False,
                    },
                },
            )
            self.assertEqual(iced_gas["syntax"], "gas")
            self.assertIn("%rbx", iced_gas["instructions"][0]["text"])

            iced_file = client.call_ok(
                "umbra_read",
                {
                    "id": "static.iced.analyze_file",
                    "arguments": {
                        "path": str(self.probe_exe),
                        "max_instructions": 6,
                        "syntax": "nasm",
                    },
                },
            )
            self.assertEqual(iced_file["syntax"], "nasm")
            self.assertEqual(iced_file["instruction_count"], 6)

            reloc = client.call_ok(
                "umbra_read",
                {
                    "id": "static.iced.relocate",
                    "arguments": {
                        "bytes": "488d05000100007401c3",
                        "source_address": "0x140001000",
                        "target_address": "0x140050000",
                    },
                },
            )
            self.assertEqual(reloc["relocated_size"], 14)

            re_analyzed = client.call_ok(
                "umbra_read",
                {
                    "id": "static.iced.analyze",
                    "arguments": {
                        "bytes": reloc["relocated_hex"],
                        "address": "0x140050000",
                    },
                },
            )
            self.assertEqual(re_analyzed["rip_targets"], ["0x140001107"])
            self.assertEqual(re_analyzed["branch_targets"], ["0x14000100a"])
        finally:
            client.close()

    def test_dynamorio_and_qbdi_instrumentation_via_global_catalogue(self):
        client = McpClient()
        temp_files = []
        temp_dirs = []
        try:
            for rejected_read in (
                "instrumentation.dynamorio.coverage",
                "instrumentation.dynamorio.trace",
                "instrumentation.dynamorio.run",
                "instrumentation.qbdi.trace_shellcode",
                "instrumentation.qbdi.trace_export",
                "instrumentation.qbdi.coverage",
            ):
                _, err_val = client.call_err("umbra_read", {"id": rejected_read, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_read)

            for rejected_call in (
                "instrumentation.dynamorio.parse_drcov",
                "instrumentation.qbdi.info",
            ):
                _, err_val = client.call_err("umbra_call", {"id": rejected_call, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_call)

            _, missing_dr = client.call_err(
                "umbra_call",
                {
                    "id": "instrumentation.dynamorio.run",
                    "arguments": {
                        "executable": str(self.probe_exe),
                        "drrun_path": str(self.workdir / "missing-drrun.exe"),
                    },
                },
            )
            self.assertEqual(missing_dr["error"]["code"], "NOT_SUPPORTED")

            _, missing_qbdi = client.call_err(
                "umbra_read",
                {
                    "id": "instrumentation.qbdi.info",
                    "arguments": {
                        "python_path": str(self.workdir / "missing-python.exe"),
                    },
                },
            )
            self.assertEqual(missing_qbdi["error"]["code"], "NOT_SUPPORTED")

            cov_out_dir = self.workdir / "dr_cov_logs"
            temp_dirs.append(cov_out_dir)
            dr_cov = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.dynamorio.coverage",
                    "arguments": {
                        "executable": str(self.probe_exe),
                        "output_dir": str(cov_out_dir),
                        "module_filter": "probe",
                    },
                },
            )
            self.assertEqual(dr_cov["exit_code"], 0)
            self.assertEqual(dr_cov["version"], 3)
            self.assertEqual(dr_cov["format"], "binary")
            self.assertGreater(dr_cov["total_basic_blocks"], 0)
            self.assertGreaterEqual(dr_cov["matched_modules"], 1)
            self.assertGreaterEqual(dr_cov["unique_basic_blocks"], 1)
            drcov_log = Path(dr_cov["log_path"])
            self.assertTrue(drcov_log.is_file())

            parsed_cov = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.dynamorio.parse_drcov",
                    "arguments": {
                        "log_path": str(drcov_log),
                        "module_filter": "probe",
                        "limit": 50,
                    },
                },
            )
            self.assertEqual(parsed_cov["unique_basic_blocks"], dr_cov["unique_basic_blocks"])
            self.assertGreaterEqual(len(parsed_cov["basic_blocks"]), 1)

            dr_trace = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.dynamorio.trace",
                    "arguments": {
                        "executable": str(self.probe_exe),
                        "simulator_type": "basic_counts",
                    },
                },
            )
            self.assertEqual(dr_trace["exit_code"], 0)
            self.assertEqual(dr_trace["simulator_type"], "basic_counts")
            self.assertGreater(dr_trace["metrics"].get("instructions", 0), 0)

            dr_run_dir = self.workdir / "dr_run_logs"
            temp_dirs.append(dr_run_dir)
            dr_run_dir.mkdir(parents=True, exist_ok=True)
            dr_run = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.dynamorio.run",
                    "arguments": {
                        "executable": str(self.probe_exe),
                        "tool": "drcov",
                        "tool_args": ["-logdir", str(dr_run_dir)],
                    },
                },
            )
            self.assertEqual(dr_run["exit_code"], 0)
            self.assertGreaterEqual(len(list(dr_run_dir.glob("drcov*.log"))), 1)

            qbdi_info = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.qbdi.info",
                    "arguments": {},
                },
            )
            self.assertTrue(qbdi_info["pyqbdi_version"])
            self.assertEqual(qbdi_info["pointer_bits"], 64)

            arith = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.qbdi.trace_shellcode",
                    "arguments": {
                        "code": "89c801d06bc003c3",
                        "args": [{"value": 7}, {"value": 5}],
                        "record_memory": False,
                    },
                },
            )
            self.assertTrue(arith["completed"])
            self.assertEqual(arith["return_value_int"], 36)
            self.assertEqual(arith["instructions_executed"], 4)
            self.assertTrue(any("imul" in ins["disassembly"] for ins in arith["trace"]))

            mem_sc = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.qbdi.trace_shellcode",
                    "arguments": {
                        "code": "8b0101d08901c3",
                        "memory_regions": [
                            {"name": "buf", "data": "0a000000", "size": 8, "writable": True}
                        ],
                        "args": [{"buffer": "buf"}, {"value": 32}],
                        "record_memory": True,
                    },
                },
            )
            self.assertTrue(mem_sc["completed"])
            self.assertEqual(mem_sc["return_value_int"], 42)
            self.assertGreaterEqual(len(mem_sc["memory_accesses"]), 2)
            self.assertTrue(mem_sc["allocated_buffers"][0]["hex"].startswith("2a000000"))

            kernel32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
            exp_trace = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.qbdi.trace_export",
                    "arguments": {
                        "library_path": str(kernel32),
                        "export_name": "lstrlenA",
                        "buffers": [
                            {"name": "text", "data": list(b"hello_umbra\x00"), "writable": False}
                        ],
                        "args": [{"buffer": "text"}],
                        "module_only": True,
                        "max_instructions": 2000,
                    },
                },
            )
            self.assertTrue(exp_trace["completed"])
            self.assertEqual(exp_trace["return_value_int"], 11)
            self.assertGreater(exp_trace["instructions_executed"], 0)
            self.assertGreaterEqual(len(exp_trace["memory_accesses"]), 1)

            qbdi_drcov = self.workdir / "qbdi_out.drcov"
            temp_files.append(qbdi_drcov)
            qbdi_cov = client.call_ok(
                "umbra_call",
                {
                    "id": "instrumentation.qbdi.coverage",
                    "arguments": {
                        "library_path": str(kernel32),
                        "export_name": "lstrlenA",
                        "buffers": [
                            {"name": "text", "data": list(b"umbra_cov\x00"), "writable": False}
                        ],
                        "args": [{"buffer": "text"}],
                        "output_drcov_path": str(qbdi_drcov),
                    },
                },
            )
            self.assertTrue(qbdi_cov["completed"])
            self.assertEqual(qbdi_cov["return_value_int"], 9)
            self.assertGreaterEqual(qbdi_cov["unique_basic_blocks"], 1)
            self.assertTrue(qbdi_drcov.is_file())

            _, overwrite_err = client.call_err(
                "umbra_call",
                {
                    "id": "instrumentation.qbdi.coverage",
                    "arguments": {
                        "code": "c3",
                        "output_drcov_path": str(qbdi_drcov),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(overwrite_err["error"]["code"], "INVALID_ARGUMENT")

            cross_parsed = client.call_ok(
                "umbra_read",
                {
                    "id": "instrumentation.dynamorio.parse_drcov",
                    "arguments": {"log_path": str(qbdi_drcov)},
                },
            )
            self.assertEqual(cross_parsed["version"], 2)
            self.assertGreaterEqual(cross_parsed["unique_basic_blocks"], 1)
        finally:
            client.close()
            for f in temp_files:
                f.unlink(missing_ok=True)
            for d in temp_dirs:
                shutil.rmtree(d, ignore_errors=True)

    def test_binary_comparison_binexport_bindiff_diaphora_via_global_catalogue(self):
        client = McpClient()
        comp_dir = self.workdir / "comparison_suite"
        comp_dir.mkdir(parents=True, exist_ok=True)
        try:
            for rejected_read in (
                "comparison.binexport.export",
                "comparison.bindiff.diff",
                "comparison.diaphora.export",
                "comparison.diaphora.diff",
            ):
                _, err_val = client.call_err("umbra_read", {"id": rejected_read, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_read)

            for rejected_call in (
                "comparison.binexport.inspect",
                "comparison.binexport.function_cfg",
                "comparison.bindiff.inspect",
                "comparison.bindiff.function_diff",
                "comparison.diaphora.inspect",
            ):
                _, err_val = client.call_err("umbra_call", {"id": rejected_call, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_call)

            v1_src = comp_dir / "patch_v1.rs"
            v2_src = comp_dir / "patch_v2.rs"
            v1_dll = comp_dir / "patch_v1.dll"
            v2_dll = comp_dir / "patch_v2.dll"
            v1_src.write_text(
                "\n".join(
                    [
                        "#[no_mangle]",
                        'pub extern "C" fn umbra_identical_fn(a: u64, b: u64) -> u64 {',
                        "    a.wrapping_add(b).wrapping_mul(3)",
                        "}",
                        "#[no_mangle]",
                        'pub extern "C" fn umbra_patched_fn(x: i32) -> i32 {',
                        "    x + 1",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            v2_src.write_text(
                "\n".join(
                    [
                        "#[no_mangle]",
                        'pub extern "C" fn umbra_identical_fn(a: u64, b: u64) -> u64 {',
                        "    a.wrapping_add(b).wrapping_mul(3)",
                        "}",
                        "#[no_mangle]",
                        'pub extern "C" fn umbra_patched_fn(x: i32) -> i32 {',
                        "    if x > 100 { x.saturating_mul(7) } else { x - 5 }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            for src, out_dll in ((v1_src, v1_dll), (v2_src, v2_dll)):
                proc = subprocess.run(
                    [
                        "rustc",
                        "--edition",
                        "2021",
                        "--crate-type",
                        "cdylib",
                        "-C",
                        "opt-level=2",
                        "-C",
                        "debuginfo=0",
                        str(src),
                        "-o",
                        str(out_dll),
                    ],
                    capture_output=True,
                    text=True,
                    creationflags=CREATE_NO_WINDOW,
                )
                if proc.returncode != 0:
                    raise AssertionError(f"Failed compiling {src}: {proc.stderr}")

            be1 = comp_dir / "v1.BinExport"
            be2 = comp_dir / "v2.BinExport"

            _, missing_py = client.call_err(
                "umbra_call",
                {
                    "id": "comparison.binexport.export",
                    "arguments": {
                        "binary_path": str(v1_dll),
                        "output_path": str(be1),
                        "python_path": str(self.workdir / "missing-py.exe"),
                    },
                },
            )
            self.assertEqual(missing_py["error"]["code"], "NOT_SUPPORTED")

            exp1 = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.binexport.export",
                    "arguments": {
                        "binary_path": str(v1_dll),
                        "output_path": str(be1),
                        "max_functions": 150,
                    },
                },
            )
            self.assertEqual(exp1["backend"], "builtin")
            self.assertGreaterEqual(exp1["functions"], 2)
            self.assertTrue(be1.is_file())

            _, ow_err = client.call_err(
                "umbra_call",
                {
                    "id": "comparison.binexport.export",
                    "arguments": {
                        "binary_path": str(v1_dll),
                        "output_path": str(be1),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(ow_err["error"]["code"], "INVALID_ARGUMENT")

            exp2 = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.binexport.export",
                    "arguments": {
                        "binary_path": str(v2_dll),
                        "output_path": str(be2),
                        "max_functions": 150,
                    },
                },
            )
            self.assertGreaterEqual(exp2["functions"], 2)

            be_info = client.call_ok(
                "umbra_read",
                {
                    "id": "comparison.binexport.inspect",
                    "arguments": {"binexport_path": str(be1), "filter": "umbra_", "limit": 20},
                },
            )
            self.assertGreaterEqual(be_info["matched_functions"], 2)

            cfg = client.call_ok(
                "umbra_read",
                {
                    "id": "comparison.binexport.function_cfg",
                    "arguments": {"binexport_path": str(be2), "name": "umbra_patched_fn"},
                },
            )
            self.assertGreaterEqual(cfg["total_basic_blocks"], 1)

            _, missing_bd = client.call_err(
                "umbra_call",
                {
                    "id": "comparison.bindiff.diff",
                    "arguments": {
                        "primary_path": str(be1),
                        "secondary_path": str(be2),
                        "bindiff_path": str(self.workdir / "missing-bindiff.exe"),
                    },
                },
            )
            self.assertEqual(missing_bd["error"]["code"], "NOT_SUPPORTED")

            bd_out = comp_dir / "bindiff_out"
            bd_diff = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.bindiff.diff",
                    "arguments": {
                        "primary_path": str(be1),
                        "secondary_path": str(be2),
                        "output_dir": str(bd_out),
                        "limit": 50,
                    },
                },
            )
            self.assertEqual(bd_diff["exit_code"], 0)
            self.assertIsNotNone(bd_diff["similarity"])
            self.assertGreaterEqual(bd_diff["identical_functions"] + bd_diff["changed_functions"], 1)
            bd_db_path = Path(bd_diff["bindiff_path"])
            self.assertTrue(bd_db_path.is_file())

            bd_inspect = client.call_ok(
                "umbra_read",
                {
                    "id": "comparison.bindiff.inspect",
                    "arguments": {"bindiff_path": str(bd_db_path), "name_filter": "umbra_"},
                },
            )
            self.assertGreaterEqual(len(bd_inspect["functions"]), 1)
            first_match = bd_inspect["functions"][0]

            fn_diff = client.call_ok(
                "umbra_read",
                {
                    "id": "comparison.bindiff.function_diff",
                    "arguments": {
                        "bindiff_path": str(bd_db_path),
                        "primary_address": first_match["address1"],
                    },
                },
            )
            self.assertGreaterEqual(fn_diff["total_basic_blocks"], 1)

            dia1 = comp_dir / "v1.sqlite"
            dia2 = comp_dir / "v2.sqlite"
            d1_res = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.diaphora.export",
                    "arguments": {"binary_path": str(v1_dll), "output_path": str(dia1), "max_functions": 100},
                },
            )
            self.assertGreaterEqual(d1_res["functions"], 2)
            d2_res = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.diaphora.export",
                    "arguments": {"binary_path": str(v2_dll), "output_path": str(dia2), "max_functions": 100},
                },
            )
            self.assertGreaterEqual(d2_res["functions"], 2)

            dia_diff_db = comp_dir / "out.diaphora"
            dia_diff = client.call_ok(
                "umbra_call",
                {
                    "id": "comparison.diaphora.diff",
                    "arguments": {
                        "primary_db": str(dia1),
                        "secondary_db": str(dia2),
                        "output_path": str(dia_diff_db),
                    },
                },
            )
            self.assertEqual(dia_diff["exit_code"], 0)
            self.assertTrue(dia_diff_db.is_file())
            total_matches = (
                dia_diff["counts"]["best"]
                + dia_diff["counts"]["partial"]
                + dia_diff["counts"]["unreliable"]
            )
            self.assertGreaterEqual(total_matches, 1)

            dia_inspect = client.call_ok(
                "umbra_read",
                {
                    "id": "comparison.diaphora.inspect",
                    "arguments": {"diff_db": str(dia_diff_db), "name_filter": "umbra_"},
                },
            )
            self.assertGreaterEqual(len(dia_inspect["matches"]), 1)
        finally:
            client.close()
            shutil.rmtree(comp_dir, ignore_errors=True)

    def test_memory_forensics_memprocfs_and_volatility_via_global_catalogue(self):
        client = McpClient()
        for_dir = self.workdir / "forensics_suite"
        for_dir.mkdir(parents=True, exist_ok=True)
        try:
            for rejected_call in (
                "forensics.memprocfs.info",
                "forensics.memprocfs.processes",
                "forensics.memprocfs.modules",
                "forensics.memprocfs.read_memory",
                "forensics.memprocfs.vfs_list",
                "forensics.memprocfs.vfs_read",
                "forensics.volatility.info",
                "forensics.volatility.plugins",
                "forensics.volatility.run_plugin",
            ):
                _, err_val = client.call_err("umbra_call", {"id": rejected_call, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_call)

            _, missing_mem = client.call_err(
                "umbra_read",
                {
                    "id": "forensics.memprocfs.info",
                    "arguments": {"python_path": str(self.workdir / "missing-py.exe")},
                },
            )
            self.assertEqual(missing_mem["error"]["code"], "NOT_SUPPORTED")

            _, missing_vol = client.call_err(
                "umbra_read",
                {
                    "id": "forensics.volatility.info",
                    "arguments": {"python_path": str(self.workdir / "missing-py.exe")},
                },
            )
            self.assertEqual(missing_vol["error"]["code"], "NOT_SUPPORTED")

            vol_info = client.call_ok(
                "umbra_read",
                {"id": "forensics.volatility.info", "arguments": {}},
            )
            self.assertTrue(vol_info["volatility3_version"])
            self.assertGreater(vol_info["plugin_count"], 50)

            vol_plugins = client.call_ok(
                "umbra_read",
                {
                    "id": "forensics.volatility.plugins",
                    "arguments": {"os_filter": "windows", "query": "pslist"},
                },
            )
            self.assertTrue(any(p["name"] == "windows.pslist.PsList" for p in vol_plugins["plugins"]))

            linux_raw = for_dir / "linux_banner.raw"
            raw_buf = bytearray(0x20000)
            banner = b"Linux version 6.6.0-umbra-forensics (gcc 13.2.0) #1 SMP\n\x00"
            raw_buf[0x2000:0x2000 + len(banner)] = banner
            linux_raw.write_bytes(bytes(raw_buf))

            _, blocked_dump = client.call_err(
                "umbra_read",
                {
                    "id": "forensics.volatility.run_plugin",
                    "arguments": {
                        "image_path": str(linux_raw),
                        "plugin": "banners.Banners",
                        "plugin_args": {"dump": True},
                    },
                },
            )
            self.assertEqual(blocked_dump["error"]["code"], "INVALID_ARGUMENT")

            banner_res = client.call_ok(
                "umbra_read",
                {
                    "id": "forensics.volatility.run_plugin",
                    "arguments": {
                        "image_path": str(linux_raw),
                        "plugin": "banners.Banners",
                    },
                },
            )
            self.assertGreaterEqual(banner_res["total_rows"], 1)
            self.assertIn("6.6.0-umbra-forensics", banner_res["rows"][0]["Banner"])

            mp_info = client.call_ok(
                "umbra_read",
                {"id": "forensics.memprocfs.info", "arguments": {}},
            )
            self.assertEqual(mp_info["source_opened"], False)
            self.assertIn("read_memory", mp_info["operations"])

            _, bad_flag = client.call_err(
                "umbra_read",
                {
                    "id": "forensics.memprocfs.info",
                    "arguments": {"extra_args": ["-mount", "Z:"]},
                },
            )
            self.assertEqual(bad_flag["error"]["code"], "INVALID_ARGUMENT")

            phys_raw = for_dir / "phys_32m.raw"
            marker = b"UMBRA_MEMPROCFS_OK"
            with open(phys_raw, "wb") as handle:
                handle.seek(0x2000000 - 1)
                handle.write(b"\x00")
                handle.seek(0x200)
                handle.write(marker)

            mp_open = client.call_ok(
                "umbra_read",
                {
                    "id": "forensics.memprocfs.info",
                    "arguments": {"dump_path": str(phys_raw)},
                },
            )
            self.assertTrue(mp_open["source_opened"])
            self.assertEqual(mp_open["mode"], "physical_leechcore")

            mp_read = client.call_ok(
                "umbra_read",
                {
                    "id": "forensics.memprocfs.read_memory",
                    "arguments": {
                        "dump_path": str(phys_raw),
                        "address": "0x200",
                        "size": len(marker),
                    },
                },
            )
            self.assertEqual(mp_read["mode"], "physical_leechcore")
            self.assertEqual(mp_read["bytes_read"], len(marker))
            self.assertEqual(mp_read["hex"], marker.hex())
        finally:
            client.close()
            shutil.rmtree(for_dir, ignore_errors=True)

    def test_symbols_llvm_pdb_and_dia_via_global_catalogue(self):
        client = McpClient()
        sym_dir = self.workdir / "symbols_suite"
        sym_dir.mkdir(parents=True, exist_ok=True)
        try:
            _, bad_read = client.call_err(
                "umbra_read",
                {"id": "symbols.llvm_pdb.export_stream", "arguments": {}},
            )
            self.assertEqual(bad_read["error"]["code"], "WRONG_DISPATCHER")

            for rejected_call in (
                "symbols.llvm_pdb.dump",
                "symbols.llvm_pdb.pretty",
                "symbols.llvm_pdb.explain",
                "symbols.dia.inspect",
                "symbols.dia.symbol_at",
                "symbols.dia.lines",
                "symbols.dia.search_symbols",
                "symbols.dia.resolve_type",
            ):
                _, err_val = client.call_err("umbra_call", {"id": rejected_call, "arguments": {}})
                self.assertEqual(err_val["error"]["code"], "WRONG_DISPATCHER", rejected_call)

            _, missing_llvm = client.call_err(
                "umbra_read",
                {
                    "id": "symbols.llvm_pdb.dump",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "llvm_pdbutil_path": str(self.workdir / "missing-pdbutil.exe"),
                    },
                },
            )
            self.assertEqual(missing_llvm["error"]["code"], "NOT_SUPPORTED")

            _, missing_dia = client.call_err(
                "umbra_read",
                {
                    "id": "symbols.dia.inspect",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "dia_dll_path": str(self.workdir / "missing-msdia140.dll"),
                    },
                },
            )
            self.assertEqual(missing_dia["error"]["code"], "NOT_SUPPORTED")

            dump_res = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.llvm_pdb.dump",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "sections": ["summary", "streams"],
                    },
                },
            )
            self.assertEqual(dump_res["exit_code"], 0)
            self.assertIn("Block Size", dump_res["output"])
            self.assertIn("Stream", dump_res["output"])

            pretty_res = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.llvm_pdb.pretty",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "classes": True,
                        "include_types": "UmbraPdbRecord",
                    },
                },
            )
            self.assertEqual(pretty_res["exit_code"], 0)
            self.assertIn("UmbraPdbRecord", pretty_res["output"])

            explain_res = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.llvm_pdb.explain",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "offset": 0,
                    },
                },
            )
            self.assertEqual(explain_res["exit_code"], 0)
            self.assertGreater(len(explain_res["output"].strip()), 0)

            stream_out = sym_dir / "pdb_stream_1.bin"
            export_res = client.call_ok(
                "umbra_call",
                {
                    "id": "symbols.llvm_pdb.export_stream",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "stream_index": 1,
                        "output_path": str(stream_out),
                    },
                },
            )
            self.assertEqual(export_res["exit_code"], 0)
            self.assertTrue(stream_out.is_file())
            self.assertGreater(export_res["file_size"], 0)

            _, ow_err = client.call_err(
                "umbra_call",
                {
                    "id": "symbols.llvm_pdb.export_stream",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "stream_index": 1,
                        "output_path": str(stream_out),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(ow_err["error"]["code"], "INVALID_ARGUMENT")

            dia_info = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.inspect",
                    "arguments": {"pdb_path": str(self.probe_pdb)},
                },
            )
            self.assertTrue(dia_info["guid"])
            self.assertGreater(dia_info["functions"], 0)
            self.assertGreater(dia_info["udts"], 0)
            self.assertGreater(dia_info["source_files"], 0)

            fn_search = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.search_symbols",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "kind": "function",
                        "query": "probe_pdb::main",
                        "limit": 20,
                    },
                },
            )
            self.assertGreaterEqual(fn_search["total"], 1)
            main_rva = fn_search["symbols"][0]["rva"]

            sym_at = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.symbol_at",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "rva": main_rva,
                    },
                },
            )
            self.assertTrue(sym_at["found"])
            self.assertIn("main", sym_at["name"])
            self.assertIsNotNone(sym_at["line"])
            self.assertIn("probe_pdb.rs", sym_at["line"]["source_file"])

            lines_rva = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.lines",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "rva": main_rva,
                        "length": 64,
                    },
                },
            )
            self.assertGreaterEqual(lines_rva["total"], 1)
            self.assertGreater(lines_rva["lines"][0]["line"], 0)

            lines_src = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.lines",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "source_file": "probe_pdb.rs",
                    },
                },
            )
            self.assertGreaterEqual(lines_src["total"], 1)

            udt_search = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.search_symbols",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "kind": "udt",
                        "query": "UmbraPdbRecord",
                    },
                },
            )
            self.assertGreaterEqual(udt_search["total"], 1)
            rec_name = next(
                s["name"] for s in udt_search["symbols"] if s["name"].endswith("UmbraPdbRecord")
            )
            resolved = client.call_ok(
                "umbra_read",
                {
                    "id": "symbols.dia.resolve_type",
                    "arguments": {
                        "pdb_path": str(self.probe_pdb),
                        "type_name": rec_name,
                    },
                },
            )
            self.assertEqual(resolved["size"], 16)
            fields = {f["name"]: f for f in resolved["fields"]}
            self.assertEqual(fields["value"]["offset"], 0)
            self.assertEqual(fields["marker"]["offset"], 8)
            self.assertEqual(fields["flags"]["offset"], 12)
        finally:
            client.close()
            shutil.rmtree(sym_dir, ignore_errors=True)

    def _inet_checksum(self, data: bytes) -> int:
        if len(data) % 2 == 1:
            data += b"\x00"
        total = 0
        for idx in range(0, len(data), 2):
            total += (data[idx] << 8) + data[idx + 1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    def _build_ipv4_packet(self, src_ip: bytes, dst_ip: bytes, proto: int, payload: bytes, ident: int) -> bytes:
        eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
        total_len = 20 + len(payload)
        ip_hdr_zero = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_len,
            ident,
            0x4000,
            64,
            proto,
            0,
            src_ip,
            dst_ip,
        )
        csum = self._inet_checksum(ip_hdr_zero)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_len,
            ident,
            0x4000,
            64,
            proto,
            csum,
            src_ip,
            dst_ip,
        )
        return eth + ip_hdr + payload

    def _build_tcp_frame(
        self,
        src_ip: bytes,
        dst_ip: bytes,
        src_port: int,
        dst_port: int,
        seq: int,
        ack: int,
        flags: int,
        payload: bytes,
        ident: int,
    ) -> bytes:
        tcp_zero = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq,
            ack,
            0x50,
            flags,
            65535,
            0,
            0,
        )
        pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, len(tcp_zero) + len(payload))
        csum = self._inet_checksum(pseudo + tcp_zero + payload)
        tcp_hdr = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq,
            ack,
            0x50,
            flags,
            65535,
            csum,
            0,
        )
        return self._build_ipv4_packet(src_ip, dst_ip, 6, tcp_hdr + payload, ident)

    def _build_udp_dns_frame(self, src_ip: bytes, dst_ip: bytes, ident: int) -> bytes:
        dns_qname = b"\x05probe\x05umbra\x05local\x00"
        dns_payload = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + dns_qname + struct.pack("!HH", 1, 1)
        udp_len = 8 + len(dns_payload)
        udp_zero = struct.pack("!HHHH", 55555, 53, udp_len, 0)
        pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, udp_len)
        csum = self._inet_checksum(pseudo + udp_zero + dns_payload)
        udp_hdr = struct.pack("!HHHH", 55555, 53, udp_len, csum)
        return self._build_ipv4_packet(src_ip, dst_ip, 17, udp_hdr + dns_payload, ident)

    def _write_network_probe_pcap(self, path: Path) -> None:
        client_ip = socket.inet_aton("192.0.2.10")
        server_ip = socket.inet_aton("192.0.2.20")
        dns_ip = socket.inet_aton("192.0.2.53")
        req_bytes = b"GET /umbra-probe HTTP/1.1\r\nHost: probe.umbra.local\r\nConnection: close\r\n\r\n"
        body_bytes = b"UMBRA_PCAP_PAYLOAD_42"
        resp_bytes = (
            f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body_bytes)}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            )
            + body_bytes
        )
        c_seq = 1000
        s_seq = 2000
        frames = [
            self._build_tcp_frame(client_ip, server_ip, 54321, 80, c_seq, 0, 0x02, b"", 1),
            self._build_tcp_frame(server_ip, client_ip, 80, 54321, s_seq, c_seq + 1, 0x12, b"", 2),
            self._build_tcp_frame(client_ip, server_ip, 54321, 80, c_seq + 1, s_seq + 1, 0x10, b"", 3),
            self._build_tcp_frame(client_ip, server_ip, 54321, 80, c_seq + 1, s_seq + 1, 0x18, req_bytes, 4),
            self._build_tcp_frame(
                server_ip,
                client_ip,
                80,
                54321,
                s_seq + 1,
                c_seq + 1 + len(req_bytes),
                0x18,
                resp_bytes,
                5,
            ),
            self._build_tcp_frame(
                client_ip,
                server_ip,
                54321,
                80,
                c_seq + 1 + len(req_bytes),
                s_seq + 1 + len(resp_bytes),
                0x11,
                b"",
                6,
            ),
            self._build_tcp_frame(
                server_ip,
                client_ip,
                80,
                54321,
                s_seq + 1 + len(resp_bytes),
                c_seq + 2 + len(req_bytes),
                0x11,
                b"",
                7,
            ),
            self._build_tcp_frame(
                client_ip,
                server_ip,
                54321,
                80,
                c_seq + 2 + len(req_bytes),
                s_seq + 2 + len(resp_bytes),
                0x10,
                b"",
                8,
            ),
            self._build_udp_dns_frame(client_ip, dns_ip, 9),
        ]
        chunks = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        for idx, frame in enumerate(frames):
            chunks.append(struct.pack("<IIII", 1700000000 + idx, idx * 1000, len(frame), len(frame)))
            chunks.append(frame)
        path.write_bytes(b"".join(chunks))

    def test_network_tshark_and_mitmproxy_via_global_catalogue(self):
        net_dir = Path(tempfile.mkdtemp(prefix="umbra_network_test_"))
        pcap_path = net_dir / "probe.pcap"
        objects_dir = net_dir / "carved_http"
        flow_path = net_dir / "capture.flow"
        har_path = net_dir / "capture.har"
        self._write_network_probe_pcap(pcap_path)

        class EchoHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps({"ok": True, "marker": "UMBRA_MITM_99", "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
        httpd_port = httpd.server_address[1]
        http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        http_thread.start()

        client = McpClient()
        active_session_id = None
        try:
            t_info = client.call_ok(
                "umbra_read",
                {"id": "network.tshark.info", "arguments": {"list_interfaces": True}},
            )
            self.assertIn("TShark", t_info["version"])
            self.assertTrue(Path(t_info["tshark_path"]).is_file())
            self.assertIn("interfaces", t_info)

            summary = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.summary",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "stats": ["phs", "conv_tcp", "dns"],
                    },
                },
            )
            self.assertEqual(summary["file_size_bytes"], pcap_path.stat().st_size)
            self.assertIn("phs", summary["stats"])
            self.assertIn("conv_tcp", summary["stats"])
            self.assertIsNotNone(summary["capinfos"])

            all_pkts = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.packets",
                    "arguments": {"pcap_path": str(pcap_path), "limit": 20},
                },
            )
            self.assertEqual(all_pkts["returned"], 9)
            self.assertFalse(all_pkts["has_more"])

            http_pkts = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.packets",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "display_filter": "http",
                        "fields": ["frame.number", "http.request.uri", "http.response.code"],
                        "limit": 10,
                    },
                },
            )
            self.assertEqual(http_pkts["returned"], 2)
            self.assertEqual(http_pkts["total"], 2)
            self.assertEqual(http_pkts["packets"][0].get("http.request.uri"), "/umbra-probe")
            self.assertEqual(http_pkts["packets"][1].get("http.response.code"), "200")

            detail_pkts = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.packets",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "display_filter": "dns",
                        "detail": True,
                        "limit": 5,
                    },
                },
            )
            self.assertTrue(detail_pkts["detail"])
            self.assertEqual(detail_pkts["returned"], 1)

            stream = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.follow_stream",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "protocol": "tcp",
                        "stream_index": 0,
                        "mode": "ascii",
                    },
                },
            )
            self.assertIn("GET /umbra-probe HTTP/1.1", stream["content"])
            self.assertIn("UMBRA_PCAP_PAYLOAD_42", stream["content"])

            convs = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.conversations",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "protocol": "tcp",
                        "kind": "conversations",
                    },
                },
            )
            self.assertGreaterEqual(convs["total"], 1)

            endpoints = client.call_ok(
                "umbra_read",
                {
                    "id": "network.tshark.conversations",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "protocol": "ip",
                        "kind": "endpoints",
                    },
                },
            )
            self.assertGreaterEqual(endpoints["total"], 3)

            carved = client.call_ok(
                "umbra_call",
                {
                    "id": "network.tshark.export_objects",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "protocol": "http",
                        "output_dir": str(objects_dir),
                    },
                },
            )
            self.assertGreaterEqual(carved["count"], 1)
            carved_contents = [
                Path(f["path"]).read_bytes() for f in carved["files"]
            ]
            self.assertTrue(any(b"UMBRA_PCAP_PAYLOAD_42" in data for data in carved_contents))

            _, guard_err = client.call_err(
                "umbra_call",
                {
                    "id": "network.tshark.export_objects",
                    "arguments": {
                        "pcap_path": str(pcap_path),
                        "protocol": "http",
                        "output_dir": str(objects_dir),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(guard_err["error"]["code"], "INVALID_ARGUMENT")

            for bad_tshark_call in ("network.tshark.export_objects", "network.tshark.capture"):
                _, wd_err = client.call_err(
                    "umbra_read",
                    {"id": bad_tshark_call, "arguments": {}},
                )
                self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, missing_tshark = client.call_err(
                "umbra_read",
                {
                    "id": "network.tshark.info",
                    "arguments": {"tshark_path": str(net_dir / "missing_tshark.exe")},
                },
            )
            self.assertEqual(missing_tshark["error"]["code"], "NOT_SUPPORTED")

            m_info = client.call_ok("umbra_read", {"id": "network.mitmproxy.info", "arguments": {}})
            self.assertIsNotNone(m_info["mitmdump"])
            self.assertIsNotNone(m_info["python"])
            self.assertEqual(m_info["active_sessions"], 0)

            started = client.call_ok(
                "umbra_call",
                {
                    "id": "network.mitmproxy.start",
                    "arguments": {
                        "save_path": str(flow_path),
                        "listen_host": "127.0.0.1",
                        "mode": "regular",
                        "timeout_ms": 20000,
                    },
                },
            )
            active_session_id = started["session_id"]
            listen_port = started["listen_port"]
            self.assertGreater(listen_port, 0)

            sessions = client.call_ok(
                "umbra_read",
                {"id": "network.mitmproxy.sessions", "arguments": {}},
            )
            self.assertEqual(sessions["count"], 1)
            self.assertEqual(sessions["sessions"][0]["session_id"], active_session_id)
            self.assertTrue(sessions["sessions"][0]["running"])

            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{listen_port}"})
            )
            with opener.open(f"http://127.0.0.1:{httpd_port}/echo?tag=umbra", timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                proxied_body = resp.read().decode("utf-8")
            self.assertIn("UMBRA_MITM_99", proxied_body)

            stopped = client.call_ok(
                "umbra_call",
                {
                    "id": "network.mitmproxy.stop",
                    "arguments": {"session_id": active_session_id, "timeout_ms": 15000},
                },
            )
            active_session_id = None
            self.assertTrue(stopped["graceful"])
            self.assertEqual(stopped["exit_code"], 0)
            self.assertGreater(stopped["file_size_bytes"], 0)

            flows_all = client.call_ok(
                "umbra_read",
                {
                    "id": "network.mitmproxy.inspect_flows",
                    "arguments": {"flow_path": str(flow_path)},
                },
            )
            self.assertGreaterEqual(flows_all["total"], 1)

            flows_filtered = client.call_ok(
                "umbra_read",
                {
                    "id": "network.mitmproxy.inspect_flows",
                    "arguments": {"flow_path": str(flow_path), "filter": "~u /echo"},
                },
            )
            self.assertEqual(flows_filtered["total"], 1)
            target_flow_id = flows_filtered["flows"][0]["id"]
            self.assertEqual(flows_filtered["flows"][0]["status_code"], 200)

            detail_idx = client.call_ok(
                "umbra_read",
                {
                    "id": "network.mitmproxy.flow_detail",
                    "arguments": {"flow_path": str(flow_path), "index": 0, "include_hex": True},
                },
            )
            self.assertEqual(detail_idx["id"], target_flow_id)
            self.assertIn("UMBRA_MITM_99", detail_idx["response"]["body"]["text"])
            self.assertIn("hex", detail_idx["response"]["body"])

            detail_id = client.call_ok(
                "umbra_read",
                {
                    "id": "network.mitmproxy.flow_detail",
                    "arguments": {"flow_path": str(flow_path), "flow_id": target_flow_id},
                },
            )
            self.assertEqual(detail_id["id"], target_flow_id)

            _, xor_err = client.call_err(
                "umbra_read",
                {
                    "id": "network.mitmproxy.flow_detail",
                    "arguments": {
                        "flow_path": str(flow_path),
                        "flow_id": target_flow_id,
                        "index": 0,
                    },
                },
            )
            self.assertEqual(xor_err["error"]["code"], "INVALID_ARGUMENT")

            exported = client.call_ok(
                "umbra_call",
                {
                    "id": "network.mitmproxy.export_har",
                    "arguments": {
                        "flow_path": str(flow_path),
                        "output_path": str(har_path),
                    },
                },
            )
            self.assertEqual(exported["exported_flows"], 1)
            har_doc = json.loads(har_path.read_text(encoding="utf-8"))
            self.assertEqual(har_doc["log"]["version"], "1.2")
            self.assertEqual(len(har_doc["log"]["entries"]), 1)

            _, har_guard = client.call_err(
                "umbra_call",
                {
                    "id": "network.mitmproxy.export_har",
                    "arguments": {
                        "flow_path": str(flow_path),
                        "output_path": str(har_path),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(har_guard["error"]["code"], "INVALID_ARGUMENT")

            for bad_mitm_call in (
                "network.mitmproxy.start",
                "network.mitmproxy.stop",
                "network.mitmproxy.export_har",
            ):
                _, wd_err = client.call_err(
                    "umbra_read",
                    {"id": bad_mitm_call, "arguments": {}},
                )
                self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, missing_mitm = client.call_err(
                "umbra_read",
                {
                    "id": "network.mitmproxy.info",
                    "arguments": {
                        "mitmdump_path": str(net_dir / "missing_mitmdump.exe"),
                        "python_path": str(net_dir / "missing_python.exe"),
                    },
                },
            )
            self.assertEqual(missing_mitm["error"]["code"], "NOT_SUPPORTED")
        finally:
            if active_session_id:
                try:
                    client.call_raw(
                        "umbra_call",
                        {
                            "id": "network.mitmproxy.stop",
                            "arguments": {"session_id": active_session_id, "timeout_ms": 5000},
                        },
                        timeout=10,
                    )
                except Exception:
                    pass
            httpd.shutdown()
            httpd.server_close()
            client.close()
            shutil.rmtree(net_dir, ignore_errors=True)

    def test_fuzzing_winafl_aflpp_and_cape_via_global_catalogue(self):
        fuzz_dir = Path(tempfile.mkdtemp(prefix="umbra_fuzzing_test_"))
        cape_report_path = fuzz_dir / "cape_report.json"
        sample_file = fuzz_dir / "sample.bin"
        sample_bytes = b"UMBRA_SANDBOX_SAMPLE"
        sample_file.write_bytes(sample_bytes)
        sample_sha = hashlib.sha256(sample_bytes).hexdigest()
        dropped_sha = "e" * 64

        cape_report = {
            "info": {
                "id": 101,
                "category": "file",
                "package": "exe",
                "score": 9.2,
                "duration": 18,
            },
            "malscore": 9.2,
            "detections": [{"family": "UmbraProbeFamily"}],
            "target": {
                "category": "file",
                "file": {
                    "name": "sample.bin",
                    "size": len(sample_bytes),
                    "sha256": sample_sha,
                },
            },
            "signatures": [
                {
                    "name": "creates_service_marker",
                    "severity": 3,
                    "description": "Synthetic CAPE signature",
                    "ttps": [{"ttp": "T1543.003"}],
                }
            ],
            "behavior": {
                "processes": [
                    {
                        "process_id": 1200,
                        "parent_id": 440,
                        "process_name": "sample.bin",
                        "command_line": "sample.bin --probe",
                    }
                ],
                "summary": {
                    "mutexes": ["Global\\UmbraCapeMutex"],
                    "write_keys": ["HKCU\\Software\\UmbraTest\\Run"],
                    "write_files": ["C:\\Temp\\umbra_drop.dat"],
                },
            },
            "network": {
                "domains": [{"domain": "beacon.umbra.invalid", "ip": "198.51.100.77"}],
                "hosts": [{"ip": "198.51.100.77"}],
                "http": [{"host": "beacon.umbra.invalid", "uri": "http://beacon.umbra.invalid/checkin"}],
            },
            "dropped": [{"name": "umbra_drop.dat", "sha256": dropped_sha}],
        }
        cape_report_path.write_text(json.dumps(cape_report), encoding="utf-8")

        afl_c = fuzz_dir / "probe_aflpp.c"
        afl_bin = fuzz_dir / "probe_aflpp"
        afl_c.write_text(
            "\n".join(
                [
                    "#include <stdio.h>",
                    "#include <stdlib.h>",
                    "int main(int argc, char **argv) {",
                    "    unsigned char buf[64];",
                    "    size_t n = 0;",
                    "    FILE *fp = stdin;",
                    "    if (argc > 1) {",
                    "        fp = fopen(argv[1], \"rb\");",
                    "        if (!fp) return 1;",
                    "    }",
                    "    n = fread(buf, 1, sizeof(buf), fp);",
                    "    if (fp != stdin) fclose(fp);",
                    "    if (n >= 4 && buf[0] == 'U' && buf[1] == 'M' && buf[2] == 'B' && buf[3] == 'R') {",
                    "        return 0;",
                    "    }",
                    "    return 2;",
                    "}",
                ]
            ),
            encoding="utf-8",
        )
        wsl_afl_c = "/mnt/" + afl_c.drive[0].lower() + afl_c.as_posix()[2:]
        wsl_afl_bin = "/mnt/" + afl_bin.drive[0].lower() + afl_bin.as_posix()[2:]
        compiled_afl = subprocess.run(
            ["wsl.exe", "--", "afl-cc", "-O2", wsl_afl_c, "-o", wsl_afl_bin],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        if compiled_afl.returncode != 0:
            raise AssertionError(f"Failed compiling AFL++ harness: {compiled_afl.stderr}")

        afl_in = fuzz_dir / "afl_in"
        afl_out = fuzz_dir / "afl_out"
        afl_in.mkdir()
        afl_seed = afl_in / "seed"
        afl_seed.write_bytes(b"UMBR_PADDING_0123456789")
        afl_tmin_out = fuzz_dir / "afl_tmin.out"

        win_c = fuzz_dir / "probe_winafl.c"
        win_exe = fuzz_dir / "probe_winafl.exe"
        win_c.write_text(
            "\n".join(
                [
                    "#include <stdio.h>",
                    "__declspec(dllexport) __declspec(noinline)",
                    "int fuzz_target(const char *path) {",
                    "    unsigned char buf[64];",
                    "    FILE *fp = fopen(path, \"rb\");",
                    "    if (!fp) return 1;",
                    "    size_t n = fread(buf, 1, sizeof(buf), fp);",
                    "    fclose(fp);",
                    "    if (n >= 2 && buf[0] == 'U' && buf[1] == 'M') return 0;",
                    "    return 2;",
                    "}",
                    "int main(int argc, char **argv) {",
                    "    if (argc < 2) return 1;",
                    "    return fuzz_target(argv[1]);",
                    "}",
                ]
            ),
            encoding="utf-8",
        )
        clang_exe = shutil.which("clang")
        if clang_exe:
            comp_win = subprocess.run(
                [clang_exe, "-O2", str(win_c), "-o", str(win_exe)],
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
            )
            if comp_win.returncode != 0:
                raise AssertionError(f"Failed compiling WinAFL harness: {comp_win.stderr}")
        else:
            raise AssertionError("clang.exe not found in PATH")

        win_in = fuzz_dir / "win_in"
        win_out = fuzz_dir / "win_out"
        win_dbg_logs = fuzz_dir / "win_dbg_logs"
        win_in.mkdir()
        (win_in / "seed.bin").write_bytes(b"UMBRA_SEED")

        observed_auth = []

        class CapeMockHandler(http.server.BaseHTTPRequestHandler):
            def _send_json(self, code, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                observed_auth.append(self.headers.get("Authorization"))
                if self.path == "/apiv2/cuckoo/status/":
                    self._send_json(200, {"version": "2.4", "tasks": {"total": 5, "pending": 0}})
                elif self.path == "/apiv2/tasks/view/101/":
                    self._send_json(200, {"data": {"id": 101, "status": "reported"}})
                elif self.path == f"/apiv2/tasks/search/sha256/{sample_sha}/":
                    self._send_json(200, {"data": [{"id": 101, "status": "reported"}]})
                elif self.path == "/apiv2/tasks/get/report/101/json/":
                    self._send_json(200, cape_report)
                else:
                    self._send_json(404, {"detail": "not found"})

            def do_POST(self):
                observed_auth.append(self.headers.get("Authorization"))
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/apiv2/tasks/create/file/":
                    self._send_json(200, {"data": {"task_ids": [101]}})
                elif self.path == "/apiv2/tasks/create/url/":
                    self._send_json(200, {"data": {"task_ids": [102]}})
                else:
                    self._send_json(404, {"detail": "not found"})

            def log_message(self, format, *args):
                return

        cape_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CapeMockHandler)
        cape_url = f"http://127.0.0.1:{cape_srv.server_address[1]}"
        threading.Thread(target=cape_srv.serve_forever, daemon=True).start()

        client = McpClient()
        try:
            rep = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.inspect_report",
                    "arguments": {"report_path": str(cape_report_path)},
                },
            )
            self.assertEqual(rep["info"]["malscore"], 9.2)
            self.assertEqual(rep["detections"][0]["family"], "UmbraProbeFamily")
            self.assertEqual(rep["signatures"][0]["name"], "creates_service_marker")
            self.assertEqual(rep["processes"][0]["process_name"], "sample.bin")
            self.assertIn("T1543.003", rep["ttps"])

            iocs = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.extract_iocs",
                    "arguments": {"report_path": str(cape_report_path)},
                },
            )
            self.assertIn("beacon.umbra.invalid", iocs["domains"])
            self.assertIn("198.51.100.77", iocs["hosts"])
            self.assertIn("http://beacon.umbra.invalid/checkin", iocs["urls"])
            self.assertIn("Global\\UmbraCapeMutex", iocs["mutexes"])
            self.assertIn("HKCU\\Software\\UmbraTest\\Run", iocs["registry_keys"])
            self.assertIn(dropped_sha, iocs["sha256"])

            cape_status = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.status",
                    "arguments": {"base_url": cape_url, "api_token": "umbra-test-token"},
                },
            )
            self.assertEqual(cape_status["http_status"], 200)
            self.assertEqual(cape_status["status"]["version"], "2.4")

            sub_file = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.cape.submit_file",
                    "arguments": {
                        "file_path": str(sample_file),
                        "package": "exe",
                        "base_url": cape_url,
                        "api_token": "umbra-test-token",
                    },
                },
            )
            self.assertEqual(sub_file["submission"]["data"]["task_ids"], [101])

            sub_url = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.cape.submit_url",
                    "arguments": {
                        "url": "https://example.invalid/payload",
                        "base_url": cape_url,
                        "api_token": "umbra-test-token",
                    },
                },
            )
            self.assertEqual(sub_url["submission"]["data"]["task_ids"], [102])

            t_id = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.task_status",
                    "arguments": {"task_id": 101, "base_url": cape_url, "api_token": "umbra-test-token"},
                },
            )
            self.assertEqual(t_id["result"]["data"]["status"], "reported")

            t_sha = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.task_status",
                    "arguments": {"sha256": sample_sha, "base_url": cape_url, "api_token": "umbra-test-token"},
                },
            )
            self.assertEqual(t_sha["result"]["data"][0]["id"], 101)

            live_rep = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.cape.get_report",
                    "arguments": {"task_id": 101, "base_url": cape_url, "api_token": "umbra-test-token"},
                },
            )
            self.assertEqual(live_rep["task_id"], 101)
            self.assertEqual(live_rep["info"]["malscore"], 9.2)
            self.assertTrue(all(a == "Token umbra-test-token" for a in observed_auth))

            _, cape_xor = client.call_err(
                "umbra_read",
                {
                    "id": "fuzzing.cape.task_status",
                    "arguments": {"task_id": 101, "sha256": sample_sha, "base_url": cape_url},
                },
            )
            self.assertEqual(cape_xor["error"]["code"], "INVALID_ARGUMENT")

            _, cape_missing_url = client.call_err(
                "umbra_read",
                {"id": "fuzzing.cape.status", "arguments": {}},
            )
            self.assertEqual(cape_missing_url["error"]["code"], "NOT_SUPPORTED")

            afl_info = client.call_ok("umbra_read", {"id": "fuzzing.aflpp.info", "arguments": {}})
            self.assertTrue(afl_info["use_wsl"])
            self.assertIsNotNone(afl_info["tools"]["afl-fuzz"])

            showmap = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.aflpp.showmap",
                    "arguments": {
                        "target_path": str(afl_bin),
                        "input_file": str(afl_seed),
                        "target_args": ["@@"],
                    },
                },
            )
            self.assertGreaterEqual(showmap["unique_edges"], 1)

            afl_fuzzed = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.aflpp.fuzz",
                    "arguments": {
                        "input_dir": str(afl_in),
                        "output_dir": str(afl_out),
                        "target_path": str(afl_bin),
                        "target_args": ["@@"],
                        "duration_seconds": 3,
                        "exec_timeout_ms": 2000,
                    },
                },
            )
            self.assertGreater(afl_fuzzed["fuzzer_stats"]["execs_done"], 0)

            afl_insp = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.aflpp.inspect_output",
                    "arguments": {"output_dir": str(afl_out), "artifact_kind": "queue"},
                },
            )
            self.assertGreaterEqual(afl_insp["counts"]["queue"], 1)

            _, afl_guard = client.call_err(
                "umbra_call",
                {
                    "id": "fuzzing.aflpp.fuzz",
                    "arguments": {
                        "input_dir": str(afl_in),
                        "output_dir": str(afl_out),
                        "target_path": str(afl_bin),
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(afl_guard["error"]["code"], "INVALID_ARGUMENT")

            afl_min = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.aflpp.minimize",
                    "arguments": {
                        "mode": "tmin",
                        "input_path": str(afl_seed),
                        "output_path": str(afl_tmin_out),
                        "target_path": str(afl_bin),
                        "target_args": ["@@"],
                    },
                },
            )
            self.assertTrue(afl_tmin_out.is_file())
            self.assertLessEqual(afl_min["output_bytes"], afl_min["input_bytes"])

            _, afl_missing = client.call_err(
                "umbra_read",
                {
                    "id": "fuzzing.aflpp.info",
                    "arguments": {"aflpp_dir": str(fuzz_dir / "missing_aflpp"), "use_wsl": False},
                },
            )
            self.assertEqual(afl_missing["error"]["code"], "NOT_SUPPORTED")

            win_info = client.call_ok("umbra_read", {"id": "fuzzing.winafl.info", "arguments": {}})
            self.assertTrue(Path(win_info["afl_fuzz"]).is_file())
            self.assertTrue(Path(win_info["winafl_dll"]).is_file())

            win_dbg = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.winafl.debug_target",
                    "arguments": {
                        "target_path": str(win_exe),
                        "target_args": [str(win_in / "seed.bin")],
                        "target_module": "probe_winafl.exe",
                        "target_method": "fuzz_target",
                        "coverage_modules": ["probe_winafl.exe"],
                        "fuzz_iterations": 3,
                        "nargs": 1,
                        "callconv": "ms64",
                        "log_dir": str(win_dbg_logs),
                    },
                },
            )
            self.assertTrue(win_dbg["log_path"])
            self.assertIn("Everything appears to be running normally.", win_dbg["log_excerpt"])

            win_fuzzed = client.call_ok(
                "umbra_call",
                {
                    "id": "fuzzing.winafl.fuzz",
                    "arguments": {
                        "input_dir": str(win_in),
                        "output_dir": str(win_out),
                        "target_path": str(win_exe),
                        "target_args": ["@@"],
                        "target_module": "probe_winafl.exe",
                        "target_method": "fuzz_target",
                        "coverage_modules": ["probe_winafl.exe"],
                        "fuzz_iterations": 20,
                        "nargs": 1,
                        "duration_seconds": 6,
                        "exec_timeout_ms": 5000,
                    },
                },
            )
            self.assertGreater(win_fuzzed["fuzzer_stats"]["execs_done"], 0)

            win_insp = client.call_ok(
                "umbra_read",
                {
                    "id": "fuzzing.winafl.inspect_output",
                    "arguments": {"output_dir": str(win_out), "artifact_kind": "queue"},
                },
            )
            self.assertGreaterEqual(win_insp["counts"]["queue"], 1)

            _, win_guard = client.call_err(
                "umbra_call",
                {
                    "id": "fuzzing.winafl.fuzz",
                    "arguments": {
                        "input_dir": str(win_in),
                        "output_dir": str(win_out),
                        "target_path": str(win_exe),
                        "target_module": "probe_winafl.exe",
                        "target_method": "fuzz_target",
                        "overwrite": False,
                    },
                },
            )
            self.assertEqual(win_guard["error"]["code"], "INVALID_ARGUMENT")

            for bad_read_call in (
                "fuzzing.winafl.debug_target",
                "fuzzing.winafl.fuzz",
                "fuzzing.winafl.minimize",
                "fuzzing.aflpp.showmap",
                "fuzzing.aflpp.fuzz",
                "fuzzing.aflpp.minimize",
                "fuzzing.cape.submit_file",
                "fuzzing.cape.submit_url",
            ):
                _, wd_err = client.call_err("umbra_read", {"id": bad_read_call, "arguments": {}})
                self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, win_missing = client.call_err(
                "umbra_read",
                {
                    "id": "fuzzing.winafl.info",
                    "arguments": {"winafl_dir": str(fuzz_dir / "missing_winafl")},
                },
            )
            self.assertEqual(win_missing["error"]["code"], "NOT_SUPPORTED")
        finally:
            cape_srv.shutdown()
            cape_srv.server_close()
            client.close()
            shutil.rmtree(fuzz_dir, ignore_errors=True)

    def test_solver_smt_sat_algebra_and_mba_via_global_catalogue(self):
        solver_dir = Path(tempfile.mkdtemp(prefix="umbra_solver_test_"))
        client = McpClient()
        try:
            smt_info = client.call_ok("umbra_read", {"id": "solver.smt.info", "arguments": {}})
            self.assertIn("bitwuzla_version", smt_info)
            self.assertIn("z3_version", smt_info)

            bv_solve = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.smt.solve",
                    "arguments": {
                        "smt2": "(set-logic QF_BV)(declare-fun x () (_ BitVec 32))(assert (= (bvadd (bvxor x #x12345678) #x00000010) #xaabbccdd))(check-sat)(get-model)",
                        "backend": "auto",
                    },
                },
            )
            self.assertEqual(bv_solve["backend"], "bitwuzla")
            self.assertEqual(bv_solve["status"], "sat")
            x_val = int(bv_solve["model"]["x"]["decimal"])
            self.assertEqual(((x_val ^ 0x12345678) + 0x10) & 0xFFFFFFFF, 0xAABBCCDD)

            z3_multi = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.smt.solve",
                    "arguments": {
                        "smt2": "(set-logic QF_LIA)(declare-const a Int)(declare-const b Int)(assert (>= a 1))(assert (>= b 1))(assert (= (+ a b) 4))",
                        "backend": "auto",
                        "max_models": 5,
                    },
                },
            )
            self.assertEqual(z3_multi["backend"], "z3")
            self.assertEqual(z3_multi["status"], "sat")
            self.assertEqual(len(z3_multi["models"]), 3)

            z3_core = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.smt.solve",
                    "arguments": {
                        "smt2": "(declare-const x Int)(assert (! (> x 5) :named gt5))(assert (! (< x 3) :named lt3))",
                        "get_unsat_core": True,
                    },
                },
            )
            self.assertEqual(z3_core["status"], "unsat")
            self.assertEqual(set(z3_core["unsat_core"]), {"gt5", "lt3"})

            z3_opt = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.smt.optimize",
                    "arguments": {
                        "smt2": "(declare-const x Int)(declare-const y Int)(assert (>= x 2))(assert (>= y 3))(assert (>= (+ x y) 10))(minimize (+ (* 2 x) y))",
                    },
                },
            )
            self.assertEqual(z3_opt["status"], "sat")
            self.assertEqual(z3_opt["objectives"][0]["value"]["decimal"], "12")

            sat_info = client.call_ok("umbra_read", {"id": "solver.sat.info", "arguments": {}})
            self.assertIn("cadical", sat_info["pysat_solvers"])
            self.assertTrue(sat_info["cryptominisat_available"])

            dimacs_sat = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.sat.solve_cnf",
                    "arguments": {
                        "dimacs": "p cnf 3 3\n1 2 0\n-1 3 0\n-2 -3 0\n",
                        "solver": "cadical",
                        "max_models": 4,
                    },
                },
            )
            self.assertEqual(dimacs_sat["status"], "sat")
            self.assertGreaterEqual(len(dimacs_sat["models"]), 1)
            for mdl in dimacs_sat["models"]:
                vals = {abs(lit): (lit > 0) for lit in mdl}
                self.assertTrue(vals[1] or vals[2])
                self.assertTrue((not vals[1]) or vals[3])
                self.assertTrue((not vals[2]) or (not vals[3]))

            xor_sat = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.sat.solve_cnf",
                    "arguments": {
                        "clauses": [[1]],
                        "xor_clauses": [
                            {"lits": [1, 2, 3], "rhs": True},
                            {"lits": [2, 3], "rhs": False},
                        ],
                    },
                },
            )
            self.assertEqual(xor_sat["backend"], "cryptominisat")
            self.assertEqual(xor_sat["status"], "sat")
            xmap = {abs(l): (l > 0) for l in xor_sat["model"]}
            self.assertTrue(xmap[1])
            self.assertEqual(xmap[2], xmap[3])

            maxsat_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.sat.maxsat",
                    "arguments": {
                        "hard_clauses": [[-1, -2]],
                        "soft_clauses": [
                            {"clause": [1], "weight": 2},
                            {"clause": [2], "weight": 5},
                        ],
                    },
                },
            )
            self.assertEqual(maxsat_res["status"], "optimal")
            self.assertEqual(maxsat_res["cost"], 2)
            self.assertIn(2, maxsat_res["model"])

            cpsat_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.sat.cp_sat",
                    "arguments": {
                        "variables": [
                            {"name": "p0", "lb": 0, "ub": 3},
                            {"name": "p1", "lb": 0, "ub": 3},
                            {"name": "p2", "lb": 0, "ub": 3},
                            {"name": "p3", "lb": 0, "ub": 3},
                            {"name": "m0", "lb": 0, "ub": 1},
                        ],
                        "constraints": [
                            {"kind": "all_different", "vars": ["p0", "p1", "p2", "p3"]},
                            {"kind": "linear", "terms": [{"var": "p0", "coeff": 1}, {"var": "p1", "coeff": 2}], "op": "==", "rhs": 7},
                            {"kind": "mod_eq", "target": "m0", "expr": "p0", "modulus": 2},
                            {"kind": "linear", "terms": [{"var": "m0", "coeff": 1}], "op": "==", "rhs": 1},
                        ],
                        "max_solutions": 4,
                    },
                },
            )
            self.assertIn(cpsat_res["status"], ("OPTIMAL", "FEASIBLE"))
            self.assertGreaterEqual(len(cpsat_res["solutions"]), 1)
            for s in cpsat_res["solutions"]:
                self.assertEqual(len({s["p0"], s["p1"], s["p2"], s["p3"]}), 4)
                self.assertEqual(s["p0"] + 2 * s["p1"], 7)

            alg_info = client.call_ok("umbra_read", {"id": "solver.algebra.info", "arguments": {}})
            self.assertTrue(alg_info["rust_gf2_fast_path"])

            gf2_lin = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.solve_linear",
                    "arguments": {
                        "matrix": [[1, 1, 0], [0, 1, 1]],
                        "rhs": [1, 0],
                        "modulus": 2,
                        "include_nullspace": True,
                    },
                },
            )
            self.assertEqual(gf2_lin["backend"], "rust-gf2")
            self.assertTrue(gf2_lin["consistent"])
            self.assertEqual(gf2_lin["nullspace_basis"], [["1", "1", "1"]])

            fp_lin = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.solve_linear",
                    "arguments": {
                        "matrix": [[2, 3], [5, 7]],
                        "rhs": [1, 4],
                        "modulus": 17,
                    },
                },
            )
            self.assertTrue(fp_lin["consistent"])
            x0, x1 = [int(v) for v in fp_lin["solution"]]
            self.assertEqual((2 * x0 + 3 * x1) % 17, 1)
            self.assertEqual((5 * x0 + 7 * x1) % 17, 4)

            mod32_lin = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.solve_linear",
                    "arguments": {
                        "matrix": [[2, 4], [1, 3]],
                        "rhs": [6, 4],
                        "modulus": 1 << 32,
                    },
                },
            )
            self.assertTrue(mod32_lin["consistent"])
            mx0, mx1 = [int(v) for v in mod32_lin["solution"]]
            self.assertEqual((2 * mx0 + 4 * mx1) % (1 << 32), 6)
            self.assertEqual((mx0 + 3 * mx1) % (1 << 32), 4)

            lll_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.lattice",
                    "arguments": {
                        "operation": "lll",
                        "basis": [[1, 17, 23], [0, 29, 41], [0, 0, 53]],
                    },
                },
            )
            self.assertEqual(len(lll_res["basis"]), 3)

            cvp_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.lattice",
                    "arguments": {
                        "operation": "cvp_babai",
                        "basis": [[100, 0], [0, 100]],
                        "target": [203, 98],
                    },
                },
            )
            self.assertEqual(cvp_res["closest_vector"], ["200", "100"])

            fac_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.number_theory",
                    "arguments": {"operation": "factor", "n": 2**32 - 1},
                },
            )
            self.assertEqual(
                [(int(f["prime"]), f["exponent"]) for f in fac_res["factors"]],
                [(3, 1), (5, 1), (17, 1), (257, 1), (65537, 1)],
            )

            crt_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.number_theory",
                    "arguments": {
                        "operation": "crt",
                        "remainders": [3, 1],
                        "moduli": [6, 4],
                    },
                },
            )
            self.assertTrue(crt_res["consistent"])
            self.assertEqual(crt_res["solution"], "9")
            self.assertEqual(crt_res["modulus"], "12")

            dlog_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.number_theory",
                    "arguments": {
                        "operation": "discrete_log",
                        "base": 5,
                        "target": pow(5, 73, 1000003),
                        "modulus": 1000003,
                    },
                },
            )
            self.assertEqual(dlog_res["exponent"], "73")

            roots_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.poly",
                    "arguments": {
                        "operation": "roots_mod",
                        "coeffs": [6, -5, 1],
                        "modulus": 35,
                    },
                },
            )
            for root_str in ("2", "3"):
                self.assertIn(root_str, roots_res["roots"])

            n_rsa = 1000000007 * 1000000009
            r_secret = 12345
            pad_a = 1000000000000000000
            c_rsa = pow(pad_a + r_secret, 3, n_rsa)
            c0 = (pad_a**3 - c_rsa) % n_rsa
            c1 = (3 * (pad_a**2)) % n_rsa
            c2 = (3 * pad_a) % n_rsa
            cop_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.poly",
                    "arguments": {
                        "operation": "coppersmith_small_roots",
                        "coeffs": [c0, c1, c2, 1],
                        "modulus": str(n_rsa),
                        "bound_x": 100000,
                    },
                },
            )
            self.assertIn(str(r_secret), cop_res["roots"])

            lcg_m = 2**31 - 1
            lcg_a = 48271
            lcg_c = 12345
            lcg_seq = [42]
            for _ in range(7):
                lcg_seq.append((lcg_a * lcg_seq[-1] + lcg_c) % lcg_m)
            lcg_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.prng",
                    "arguments": {
                        "kind": "lcg",
                        "outputs": lcg_seq[:6],
                        "predict_count": 2,
                    },
                },
            )
            self.assertTrue(lcg_res["verified"])
            self.assertEqual([int(x) for x in lcg_res["predictions"]], lcg_seq[6:8])

            import random as py_random

            rng = py_random.Random(0x1337BEEF)
            mt_outs = [rng.getrandbits(32) for _ in range(626)]
            mt_res = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.algebra.prng",
                    "arguments": {
                        "kind": "mt19937",
                        "outputs": mt_outs[:624],
                        "predict_count": 2,
                    },
                },
            )
            self.assertEqual([int(x) for x in mt_res["predictions"]], mt_outs[624:626])

            mba_info = client.call_ok("umbra_read", {"id": "solver.mba.info", "arguments": {}})
            self.assertIn("bitwuzla_version", mba_info)

            mba_simp = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.mba.simplify",
                    "arguments": {
                        "expression": "(x ^ y) + 2 * (x & y)",
                        "bit_width": 64,
                    },
                },
            )
            self.assertTrue(mba_simp["verified"])
            self.assertIn(mba_simp["simplified"], ("x + y", "y + x"))

            mba_simp3 = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.mba.simplify",
                    "arguments": {
                        "expression": "((x & y) + (x | y)) - y + 5",
                        "bit_width": 32,
                    },
                },
            )
            self.assertTrue(mba_simp3["verified"])
            self.assertEqual(mba_simp3["simplified"], "5 + x")

            mba_eq_true = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.mba.equivalent",
                    "arguments": {
                        "expr_a": "(x ^ y) + 2 * (x & y)",
                        "expr_b": "x + y",
                        "bit_width": 32,
                    },
                },
            )
            self.assertTrue(mba_eq_true["equivalent"])

            mba_eq_false = client.call_ok(
                "umbra_read",
                {
                    "id": "solver.mba.equivalent",
                    "arguments": {
                        "expr_a": "(x ^ y) + (x & y)",
                        "expr_b": "x + y",
                        "bit_width": 8,
                    },
                },
            )
            self.assertFalse(mba_eq_false["equivalent"])
            self.assertIsNotNone(mba_eq_false["counterexample"])

            _, wd_err = client.call_err(
                "umbra_call",
                {"id": "solver.smt.solve", "arguments": {"smt2": "(check-sat)"}},
            )
            self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, missing_py = client.call_err(
                "umbra_read",
                {
                    "id": "solver.smt.info",
                    "arguments": {"python_path": str(solver_dir / "missing_python.exe")},
                },
            )
            self.assertEqual(missing_py["error"]["code"], "NOT_SUPPORTED")
        finally:
            client.close()
            shutil.rmtree(solver_dir, ignore_errors=True)

    def test_yaxpeax_decoding_via_global_catalogue(self):
        client = McpClient()
        try:
            x64 = client.call_ok(
                "umbra_read",
                {
                    "id": "static.yaxpeax.disassemble",
                    "arguments": {
                        "bytes": "4831c0c390",
                        "arch": "x64",
                        "address": "0x140001000",
                        "stop_at_ret": True,
                    },
                },
            )
            self.assertEqual(x64["instruction_count"], 2)
            self.assertTrue(x64["stopped_at_ret"])
            self.assertTrue(x64["instructions"][1]["is_ret"])

            x86 = client.call_ok(
                "umbra_read",
                {
                    "id": "static.yaxpeax.disassemble",
                    "arguments": {"bytes": "5589e5c3", "arch": "x86", "address": "0x401000"},
                },
            )
            self.assertEqual(x86["bitness"], 32)
            self.assertEqual(x86["instruction_count"], 3)

            x16 = client.call_ok(
                "umbra_read",
                {
                    "id": "static.yaxpeax.disassemble",
                    "arguments": {"bytes": "b83412c3", "arch": "x16", "address": "0x7c00"},
                },
            )
            self.assertEqual(x16["bitness"], 16)
            self.assertEqual(x16["instruction_count"], 2)

            file_res = client.call_ok(
                "umbra_read",
                {
                    "id": "static.yaxpeax.disassemble_file",
                    "arguments": {"path": str(EXE), "max_instructions": 4},
                },
            )
            self.assertEqual(file_res["instruction_count"], 4)

            _, wd_err = client.call_err(
                "umbra_call",
                {"id": "static.yaxpeax.disassemble", "arguments": {"bytes": "90"}},
            )
            self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")
        finally:
            client.close()

    def test_android_jadx_and_apktool_via_global_catalogue(self):
        work = Path(tempfile.mkdtemp(prefix="umbra_android_test_"))
        proj = work / "proj"
        smali_dir = proj / "smali" / "com" / "umbra"
        smali_dir.mkdir(parents=True)
        (proj / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.umbra.probe">\n'
            '    <uses-permission android:name="android.permission.INTERNET" />\n'
            '    <application android:label="UmbraProbe" android:debuggable="true">\n'
            '        <activity android:name=".MainActivity" android:exported="true" />\n'
            '    </application>\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (proj / "apktool.yml").write_text(
            "version: 3.0.3\n"
            "apkFileName: probe.apk\n"
            "usesFramework:\n"
            "  ids:\n"
            "  - 1\n"
            "sdkInfo:\n"
            "  minSdkVersion: 24\n"
            "  targetSdkVersion: 34\n"
            "versionInfo:\n"
            "  versionCode: 1\n"
            "  versionName: 1.0\n",
            encoding="utf-8",
        )
        (smali_dir / "Probe.smali").write_text(
            ".class public Lcom/umbra/Probe;\n"
            ".super Ljava/lang/Object;\n"
            ".method public static magic()I\n"
            "    .locals 1\n"
            "    const/16 v0, 0x2a\n"
            "    return v0\n"
            ".end method\n",
            encoding="utf-8",
        )
        apk_out = work / "probe.apk"
        dec_dir = work / "decoded"
        jadx_dir = work / "jadx_out"

        client = McpClient()
        try:
            j_info = client.call_ok("umbra_read", {"id": "android.jadx.info", "arguments": {}})
            self.assertEqual(j_info["version"], "1.5.7")
            a_info = client.call_ok("umbra_read", {"id": "android.apktool.info", "arguments": {}})
            self.assertEqual(a_info["version"], "3.0.3")

            built = client.call_ok(
                "umbra_call",
                {
                    "id": "android.apktool.build",
                    "arguments": {"project_dir": str(proj), "output_apk": str(apk_out)},
                },
            )
            self.assertTrue(apk_out.is_file())
            self.assertGreater(built["size_bytes"], 0)

            _, build_guard = client.call_err(
                "umbra_call",
                {
                    "id": "android.apktool.build",
                    "arguments": {"project_dir": str(proj), "output_apk": str(apk_out), "overwrite": False},
                },
            )
            self.assertEqual(build_guard["error"]["code"], "INVALID_ARGUMENT")

            decoded = client.call_ok(
                "umbra_call",
                {
                    "id": "android.apktool.decode",
                    "arguments": {"apk_path": str(apk_out), "output_dir": str(dec_dir)},
                },
            )
            self.assertTrue(decoded["has_manifest"])
            self.assertGreaterEqual(decoded["smali_files"], 1)

            manifest = client.call_ok(
                "umbra_read",
                {"id": "android.apktool.inspect_manifest", "arguments": {"path": str(dec_dir)}},
            )
            self.assertEqual(manifest["package"], "com.umbra.probe")
            self.assertTrue(manifest["debuggable"])
            self.assertIn("android.permission.INTERNET", manifest["permissions"])
            self.assertEqual(manifest["activities"][0]["exported"], True)

            insp = client.call_ok(
                "umbra_read",
                {"id": "android.jadx.inspect", "arguments": {"path": str(apk_out)}},
            )
            self.assertTrue(insp["has_android_manifest"])
            self.assertGreaterEqual(len(insp["dex_entries"]), 1)

            decomp = client.call_ok(
                "umbra_call",
                {
                    "id": "android.jadx.decompile",
                    "arguments": {"input_path": str(apk_out), "output_dir": str(jadx_dir), "threads": 2},
                },
            )
            self.assertGreaterEqual(decomp["counts"]["source_files"], 1)

            hits = client.call_ok(
                "umbra_read",
                {"id": "android.jadx.search", "arguments": {"directory": str(jadx_dir), "query": "magic"}},
            )
            self.assertGreaterEqual(hits["total_matches"], 1)

            for bad_read in ("android.jadx.decompile", "android.apktool.decode", "android.apktool.build"):
                _, wd_err = client.call_err("umbra_read", {"id": bad_read, "arguments": {}})
                self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, miss_jadx = client.call_err(
                "umbra_read",
                {"id": "android.jadx.info", "arguments": {"jadx_path": str(work / "missing.bat")}},
            )
            self.assertEqual(miss_jadx["error"]["code"], "NOT_SUPPORTED")

            _, miss_apk = client.call_err(
                "umbra_read",
                {"id": "android.apktool.info", "arguments": {"apktool_path": str(work / "missing.jar")}},
            )
            self.assertEqual(miss_apk["error"]["code"], "NOT_SUPPORTED")
        finally:
            client.close()
            shutil.rmtree(work, ignore_errors=True)

    def test_unity_il2cpp_and_assetripper_via_global_catalogue(self):
        work = Path(tempfile.mkdtemp(prefix="umbra_unity_test_"))
        meta_path = work / "global-metadata.dat"
        meta = bytearray(256)
        struct.pack_into("<II", meta, 0, 0xFAB11BAF, 39)
        sample = b"Assembly-CSharp\x00GameManager\x00\x00"
        struct.pack_into("<II", meta, 24, 200, len(sample))
        meta[200 : 200 + len(sample)] = sample
        meta_path.write_bytes(meta)

        dump_dir = work / "il2cpp_out" / "Dump0"
        dump_dir.mkdir(parents=True)
        (dump_dir / "script.json").write_text(
            json.dumps({
                "ScriptMethod": [
                    {"Address": 4660, "Name": "GameManager$$CheckKey", "Signature": "bool CheckKey()"}
                ],
                "ScriptMetadata": [],
            }),
            encoding="utf-8",
        )
        (dump_dir / "stringliteral.json").write_text(
            json.dumps([{"value": "UMBRA_UNITY_OK", "address": "0x200"}]),
            encoding="utf-8",
        )
        (dump_dir / "dump.cs").write_text(
            "public class GameManager {\n    public int secret; // 0x67676767\n}\n",
            encoding="utf-8",
        )

        bundle_path = work / "test.bundle"
        bundle = (
            b"UnityFS\x00"
            + struct.pack(">I", 8)
            + b"5.x.x\x00"
            + b"2022.3.10f1\x00"
            + struct.pack(">QIII", 1024, 32, 64, 0x43)
        )
        bundle_path.write_bytes(bundle)

        client = McpClient()
        try:
            c_info = client.call_ok("umbra_read", {"id": "unity.cpp2il.info", "arguments": {}})
            self.assertIn("2022.1.0", c_info["stdout"] + c_info["stderr"])
            d_info = client.call_ok("umbra_read", {"id": "unity.il2cppdumper.info", "arguments": {}})
            self.assertGreater(d_info["size_bytes"], 0)
            rs_info = client.call_ok("umbra_read", {"id": "unity.il2cpp_dumper_rs.info", "arguments": {}})
            self.assertTrue(rs_info["version"])
            ar_info = client.call_ok("umbra_read", {"id": "unity.assetripper.info", "arguments": {}})
            self.assertTrue(ar_info["version"])

            md = client.call_ok(
                "umbra_read",
                {"id": "unity.cpp2il.inspect_metadata", "arguments": {"path": str(meta_path)}},
            )
            self.assertEqual(md["version"], 39)
            self.assertIn("GameManager", md["sample_strings"])

            summary = client.call_ok(
                "umbra_read",
                {"id": "unity.il2cpp_dumper_rs.query_dump", "arguments": {"dump_dir": str(work / "il2cpp_out"), "kind": "summary"}},
            )
            self.assertEqual(summary["counts"]["methods"], 1)
            self.assertEqual(summary["suspicious_0x67676767_offsets"], 1)

            methods = client.call_ok(
                "umbra_read",
                {"id": "unity.il2cppdumper.query_dump", "arguments": {"dump_dir": str(dump_dir), "kind": "methods", "query": "checkkey"}},
            )
            self.assertEqual(methods["total"], 1)

            b_info = client.call_ok(
                "umbra_read",
                {"id": "unity.assetripper.inspect", "arguments": {"path": str(bundle_path)}},
            )
            self.assertEqual(b_info["signature"], "UnityFS")
            self.assertEqual(b_info["generator_version"], "2022.3.10f1")

            dir_info = client.call_ok(
                "umbra_read",
                {"id": "unity.assetripper.inspect", "arguments": {"path": str(work)}},
            )
            self.assertTrue(dir_info["has_global_metadata"])

            for bad_read in (
                "unity.cpp2il.dump",
                "unity.il2cppdumper.dump",
                "unity.il2cpp_dumper_rs.dump",
                "unity.assetripper.export",
            ):
                _, wd_err = client.call_err("umbra_read", {"id": bad_read, "arguments": {}})
                self.assertEqual(wd_err["error"]["code"], "WRONG_DISPATCHER")

            _, miss_ar = client.call_err(
                "umbra_read",
                {"id": "unity.assetripper.info", "arguments": {"executable": str(work / "missing_ar.exe")}},
            )
            self.assertEqual(miss_ar["error"]["code"], "NOT_SUPPORTED")

            stripped = McpClient({"PATH": r"C:\NonExistent"})
            try:
                afl_stripped = stripped.call_ok("umbra_read", {"id": "fuzzing.aflpp.info", "arguments": {}})
                self.assertTrue(afl_stripped["use_wsl"])
                self.assertIsNotNone(afl_stripped["tools"]["afl-fuzz"])
            finally:
                stripped.close()
        finally:
            client.close()
            shutil.rmtree(work, ignore_errors=True)

    def test_native_unity_il2cpp_engine_and_ida_bridge_via_global_catalogue(self):
        work = Path(tempfile.mkdtemp(prefix="umbra_native_il2cpp_"))
        try:
            def u16(v):
                return struct.pack("<H", v)

            def u32(v):
                return struct.pack("<I", v)

            def i32(v):
                return struct.pack("<i", v)

            def u64(v):
                return struct.pack("<Q", v)

            pool = bytearray()

            def add_str(s):
                off = len(pool)
                pool.extend(s.encode("ascii") + b"\0")
                return off

            add_str("")
            img_m = add_str("mscorlib.dll")
            img_g = add_str("Assembly-CSharp.dll")
            ns_s = add_str("System")
            ns_g = add_str("Game.Core")
            t_o = add_str("Object")
            t_p = add_str("PlayerController")
            m_u = add_str("Update")
            m_c = add_str("CheckLicense")
            f_h = add_str("health")
            f_b = add_str("badField")
            p_k = add_str("key")

            s1 = b"UMBRA_NATIVE_SECRET"
            s_data = bytearray(s1)
            s_lits = u32(len(s1)) + u32(0)

            fields = u32(f_h) + i32(0) + u32(0x04000001) + u32(f_b) + i32(0) + u32(0x04000002)
            params = u32(p_k) + u32(0x08000001) + i32(0)
            methods = (
                u32(m_u) + i32(1) + i32(1) + i32(0) + i32(-1) + u32(0x06000001) + u16(6) + u16(0) + u16(0) + u16(0)
                + u32(m_c) + i32(1) + i32(2) + i32(0) + i32(-1) + u32(0x06000002) + u16(6) + u16(0) + u16(0) + u16(1)
            )
            t0 = bytearray(88)
            t0[0:4] = u32(t_o)
            t0[4:8] = u32(ns_s)
            t0[12:16] = i32(-1)
            t0[16:20] = i32(-1)
            t0[32:36] = i32(-1)
            t0[36:40] = i32(-1)
            t0[84:88] = u32(0x02000001)

            t1 = bytearray(88)
            t1[0:4] = u32(t_p)
            t1[4:8] = u32(ns_g)
            t1[12:16] = i32(-1)
            t1[16:20] = i32(0)
            t1[32:36] = i32(0)
            t1[36:40] = i32(0)
            t1[64:66] = u16(2)
            t1[68:70] = u16(2)
            t1[84:88] = u32(0x02000002)

            i0 = bytearray(40)
            i0[0:4] = u32(img_m)
            i0[4:8] = i32(0)
            i0[8:12] = i32(0)
            i0[12:16] = u32(1)
            i0[20:24] = u32(1)

            i1 = bytearray(40)
            i1[0:4] = u32(img_g)
            i1[4:8] = i32(1)
            i1[8:12] = i32(1)
            i1[12:16] = u32(1)
            i1[20:24] = u32(2)

            meta = bytearray(256)
            meta[0:4] = u32(0xFAB11BAF)
            meta[4:8] = u32(29)

            def app(chunk, hdr_off):
                off = len(meta)
                meta.extend(chunk)
                meta[hdr_off:hdr_off + 4] = u32(off)
                meta[hdr_off + 4:hdr_off + 8] = u32(len(chunk))

            app(s_lits, 8)
            app(s_data, 16)
            app(pool, 24)
            app(methods, 48)
            app(params, 88)
            app(fields, 96)
            app(t0 + t1, 160)
            app(i0 + i1, 168)
            meta_path = work / "global-metadata.dat"
            meta_path.write_bytes(meta)

            image_base = 0x18000000
            text_rva, rdata_rva, xcu_rva = 0x1000, 0x2000, 0x3000
            text_va, rdata_va = image_base + text_rva, image_base + rdata_rva
            m_update_va, m_check_va, stub_va = text_va, text_va + 0x20, text_va + 0x40

            rdata = bytearray(0x400)
            rdata[0x00:0x0d] = b"mscorlib.dll\0"
            rdata[0x10:0x24] = b"Assembly-CSharp.dll\0"
            rdata[0x48:0x4c] = u32(0x00120000)
            rdata[0x58:0x5c] = u32(0x00010000)
            rdata[0x68:0x6c] = u32(0x00020000)
            rdata[0x70:0x88] = u64(rdata_va + 0x40) + u64(rdata_va + 0x50) + u64(rdata_va + 0x60)
            rdata[0x90:0x98] = u32(0x10) + u32(0x67676767)
            rdata[0xa8:0xb0] = u64(rdata_va + 0x90)
            rdata[0xc0:0xd0] = u64(m_update_va) + u64(m_check_va)
            rdata[0xe0:0xe8] = u64(rdata_va + 0x00)
            rdata[0x100:0x118] = u64(rdata_va + 0x10) + u64(2) + u64(rdata_va + 0xc0)
            rdata[0x120:0x130] = u64(rdata_va + 0xe0) + u64(rdata_va + 0x100)
            code_reg_va, meta_reg_va = rdata_va + 0x180, rdata_va + 0x280
            rdata[0x180 + 15 * 8:0x180 + 17 * 8] = u64(2) + u64(rdata_va + 0x120)
            rdata[0x280 + 6 * 8:0x280 + 8 * 8] = u64(3) + u64(rdata_va + 0x70)
            rdata[0x280 + 10 * 8:0x280 + 13 * 8] = u64(2) + u64(rdata_va + 0xa0) + u64(2)

            text = bytearray(b"\x90" * 0x200)
            text[0:6] = b"\xe8" + i32(m_check_va - (m_update_va + 5)) + b"\xc3"
            text[0x20:0x26] = b"\xb8\x01\x00\x00\x00\xc3"
            text[0x40:0x53] = (
                b"\x48\x8d\x0d" + i32(code_reg_va - (stub_va + 7))
                + b"\x48\x8d\x15" + i32(meta_reg_va - (stub_va + 14))
                + b"\xe9" + i32(m_check_va - (stub_va + 19))
            )
            xcu = bytearray(0x200)
            xcu[0:8] = u64(stub_va)

            pe = bytearray(0x400)
            pe[0:2] = b"MZ"
            pe[0x3c:0x40] = u32(0x80)
            c = 0x80
            pe[c:c + 4] = b"PE\0\0"
            pe[c + 4:c + 6] = u16(0x8664)
            pe[c + 6:c + 8] = u16(3)
            pe[c + 20:c + 22] = u16(0xf0)
            pe[c + 22:c + 24] = u16(0x2022)
            o = c + 24
            pe[o:o + 2] = u16(0x020b)
            pe[o + 16:o + 20] = u32(text_rva)
            pe[o + 24:o + 32] = u64(image_base)
            pe[o + 32:o + 36] = u32(0x1000)
            pe[o + 36:o + 40] = u32(0x200)
            pe[o + 56:o + 60] = u32(0x4000)
            pe[o + 60:o + 64] = u32(0x400)
            pe[o + 108:o + 112] = u32(16)

            def sec(idx, name, vsize, rva, rsz, rptr, chars):
                s = o + 0xf0 + idx * 40
                pe[s:s + 8] = name
                pe[s + 8:s + 12] = u32(vsize)
                pe[s + 12:s + 16] = u32(rva)
                pe[s + 16:s + 20] = u32(rsz)
                pe[s + 20:s + 24] = u32(rptr)
                pe[s + 36:s + 40] = u32(chars)

            sec(0, b".text\0\0\0", 0x200, text_rva, 0x200, 0x400, 0x60000020)
            sec(1, b".rdata\0\0", 0x400, rdata_rva, 0x400, 0x600, 0x40000040)
            sec(2, b".CRT$XCU", 0x200, xcu_rva, 0x200, 0xa00, 0x40000040)
            pe.extend(text + rdata + xcu)
            bin_path = work / "GameAssembly.dll"
            bin_path.write_bytes(pe)
            bin_sha = hashlib.sha256(pe).hexdigest()

            mock_src = work / "mock_ida.rs"
            mock_exe = work / "umbra-ida-host.exe"
            mock_log = work / "mock_ida.log"
            mock_src.write_text(MOCK_IDA_HOST_SOURCE, encoding="utf-8")
            compiled = subprocess.run(
                ["rustc", "--edition=2021", str(mock_src), "-o", str(mock_exe)],
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
            )
            if compiled.returncode != 0:
                raise AssertionError(f"Failed compiling mock IDA host: {compiled.stderr}")

            client = McpClient(
                {
                    "UMBRA_IDA_HOST": str(mock_exe),
                    "UMBRA_MOCK_IDA_LOG": str(mock_log),
                    "UMBRA_TEST_IDA_SHA256": bin_sha,
                    "UMBRA_TEST_IDA_IMAGE_BASE": f"0x{image_base:x}",
                }
            )
            try:
                for bad_read in (
                    "unity.il2cpp.open",
                    "unity.il2cpp.close",
                    "unity.il2cpp.export",
                    "unity.il2cpp.apply_to_ida",
                ):
                    _, wd = client.call_err("umbra_read", {"id": bad_read, "arguments": {}})
                    self.assertEqual(wd["error"]["code"], "WRONG_DISPATCHER")

                opened = client.call_ok(
                    "umbra_call",
                    {
                        "id": "unity.il2cpp.open",
                        "arguments": {"binary_path": str(bin_path), "metadata_path": str(meta_path)},
                    },
                )
                sid = opened["session_id"]
                self.assertEqual(opened["registrations"]["provenance"], "codegen_register_iced")
                self.assertEqual(opened["binary_identity"]["sha256"], bin_sha)
                self.assertEqual(opened["counts"]["resolved_methods"], 2)
                self.assertEqual(opened["counts"]["suspicious_field_offsets_rejected"], 1)

                sessions = client.call_ok("umbra_read", {"id": "unity.il2cpp.sessions", "arguments": {}})
                self.assertEqual(sessions["count"], 1)

                insp = client.call_ok("umbra_read", {"id": "unity.il2cpp.inspect", "arguments": {"session_id": sid}})
                self.assertEqual(insp["metadata"]["version"], 29)
                self.assertGreaterEqual(len(insp["sections"]), 3)

                asms = client.call_ok("umbra_read", {"id": "unity.il2cpp.assemblies", "arguments": {"session_id": sid}})
                self.assertEqual(asms["total"], 2)

                types = client.call_ok(
                    "umbra_read",
                    {"id": "unity.il2cpp.types", "arguments": {"session_id": sid, "query": "player"}},
                )
                self.assertEqual(types["total"], 1)
                self.assertEqual(types["types"][0]["full_name"], "Game.Core.PlayerController")

                layout = client.call_ok(
                    "umbra_read",
                    {
                        "id": "unity.il2cpp.type_layout",
                        "arguments": {"session_id": sid, "full_name": "Game.Core.PlayerController"},
                    },
                )
                self.assertEqual(layout["fields"][0]["offset"], "0x10")
                self.assertIsNone(layout["fields"][1]["offset"])
                self.assertEqual(layout["fields"][1]["provenance"], "unresolved")
                self.assertEqual(layout["fields"][1]["suspicious_raw"], "0x67676767")

                methods = client.call_ok(
                    "umbra_read",
                    {"id": "unity.il2cpp.methods", "arguments": {"session_id": sid, "query": "check"}},
                )
                self.assertEqual(methods["total"], 1)

                rev = client.call_ok(
                    "umbra_read",
                    {
                        "id": "unity.il2cpp.method_at",
                        "arguments": {"session_id": sid, "address": f"0x{m_check_va + 2:x}", "from": "va"},
                    },
                )
                self.assertEqual(rev["full_name"], "Game.Core.PlayerController::CheckLicense")

                strs = client.call_ok(
                    "umbra_read",
                    {"id": "unity.il2cpp.strings", "arguments": {"session_id": sid, "query": "native_secret"}},
                )
                self.assertEqual(strs["total_matches"], 1)
                self.assertEqual(strs["strings"][0]["value"], "UMBRA_NATIVE_SECRET")

                dis = client.call_ok(
                    "umbra_read",
                    {
                        "id": "unity.il2cpp.disassemble_method",
                        "arguments": {"session_id": sid, "name": "Update", "stop_at_ret": True},
                    },
                )
                self.assertEqual(dis["decoder"], "iced-x86")
                self.assertEqual(
                    dis["instructions"][0]["target_method"],
                    "Game.Core.PlayerController::CheckLicense",
                )

                exp_dir = work / "export"
                exp = client.call_ok(
                    "umbra_call",
                    {
                        "id": "unity.il2cpp.export",
                        "arguments": {
                            "session_id": sid,
                            "output_dir": str(exp_dir),
                            "namespace": "Game.Core",
                        },
                    },
                )
                self.assertEqual(exp["types_exported"], 1)
                self.assertTrue((exp_dir / "il2cpp.h").is_file())
                self.assertTrue((exp_dir / "script.json").is_file())
                _, exp_guard = client.call_err(
                    "umbra_call",
                    {
                        "id": "unity.il2cpp.export",
                        "arguments": {"session_id": sid, "output_dir": str(exp_dir), "overwrite": False},
                    },
                )
                self.assertEqual(exp_guard["error"]["code"], "INVALID_ARGUMENT")

                ida_open = client.call_ok(
                    "umbra_call",
                    {
                        "id": "static.ida.open_database",
                        "arguments": {"path": str(bin_path), "disable_python": True},
                    },
                )
                ida_sid = ida_open["session_id"]
                applied = client.call_ok(
                    "umbra_call",
                    {
                        "id": "unity.il2cpp.apply_to_ida",
                        "arguments": {
                            "session_id": sid,
                            "ida_session_id": ida_sid,
                            "namespace": "Game.Core",
                            "apply_signatures": True,
                        },
                    },
                )
                self.assertEqual(applied["identity_status"], "verified_sha256")
                self.assertEqual(applied["types_declared"], 1)
                self.assertEqual(applied["methods_renamed"], 2)
                self.assertEqual(applied["signatures_applied"], 2)
                self.assertEqual(applied["comments_set"], 2)
                client.call_ok(
                    "umbra_call",
                    {"id": "static.ida.close_database", "session_id": ida_sid, "arguments": {"save": False}},
                )

                bad_client = McpClient(
                    {
                        "UMBRA_IDA_HOST": str(mock_exe),
                        "UMBRA_MOCK_IDA_LOG": str(mock_log),
                        "UMBRA_TEST_IDA_SHA256": "0" * 64,
                        "UMBRA_TEST_IDA_IMAGE_BASE": f"0x{image_base:x}",
                    }
                )
                try:
                    bo = bad_client.call_ok(
                        "umbra_call",
                        {
                            "id": "unity.il2cpp.open",
                            "arguments": {"binary_path": str(bin_path), "metadata_path": str(meta_path)},
                        },
                    )
                    bi = bad_client.call_ok(
                        "umbra_call",
                        {
                            "id": "static.ida.open_database",
                            "arguments": {"path": str(bin_path), "disable_python": True},
                        },
                    )
                    _, mismatch_err = bad_client.call_err(
                        "umbra_call",
                        {
                            "id": "unity.il2cpp.apply_to_ida",
                            "arguments": {
                                "session_id": bo["session_id"],
                                "ida_session_id": bi["session_id"],
                                "allow_unverified": True,
                            },
                        },
                    )
                    self.assertEqual(mismatch_err["error"]["code"], "INVALID_ARGUMENT")
                    bad_client.call_ok(
                        "umbra_call",
                        {
                            "id": "static.ida.close_database",
                            "session_id": bi["session_id"],
                            "arguments": {"save": False},
                        },
                    )
                finally:
                    bad_client.close()

                client.call_ok("umbra_call", {"id": "unity.il2cpp.close", "arguments": {"session_id": sid}})
            finally:
                client.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
