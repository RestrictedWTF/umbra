import collections
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import time
import unittest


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
                    r#"{{"id":{id},"result":{{"address":"0x140005010","total":1,"offset":0,"xrefs":[{{"from":"0x140001234","to":"0x140005010","is_code":false,"xref_type":"Data_Offset","type_name":"Data_Offset","function":{} ,"function_start":"0x140001200"}}],"next_offset":null}}}}"#,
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
                    r#"{{"id":{id},"result":{{"name":{},"start":"0x140001200","end":"0x140001280","pseudocode":{},"total_lines":8,"returned_lines":8,"truncated":false}}}}"#,
                    json_escape(&func_name),
                    json_escape(&pseudocode)
                )
            }
            "callers" => {
                format!(
                    r#"{{"id":{id},"result":{{"name":{},"start":"0x140001200","total":1,"callers":[{{"address":"0x140001040","function":"main","function_start":"0x140001000"}}]}}}}"#,
                    json_escape(&func_name)
                )
            }
            "rename" => {
                if let Some(next) = parse_string_field(trimmed, "new_name") {
                    func_name = next;
                }
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001200","new_name":{},"renamed":true}}}}"#,
                    json_escape(&func_name)
                )
            }
            "set_comment" => {
                comment_text = parse_string_field(trimmed, "comment").unwrap_or_default();
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001234","repeatable":false,"comment":{},"updated":true}}}}"#,
                    json_escape(&comment_text)
                )
            }
            "get_comment" => {
                format!(
                    r#"{{"id":{id},"result":{{"address":"0x140001234","regular":{},"repeatable":null,"function_comment":null}}}}"#,
                    json_escape(&comment_text)
                )
            }
            "execute_python" => {
                if !python_enabled {
                    format!(
                        r#"{{"id":{id},"error":{{"code":"not_supported","message":"Python execution is disabled for this IDA session"}}}}"#
                    )
                } else {
                    format!(r#"{{"id":{id},"result":{{"stdout":"","stderr":"","value":null}}}}"#)
                }
            }
            "save_database" => {
                saved_count += 1;
                format!(
                    r#"{{"id":{id},"result":{{"saved":true,"save_count":{saved_count},"path":{}}}}}"#,
                    json_escape(&(db_path.clone() + ".i64"))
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

    def call_raw(self, name, arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        return self.unpack(result)

    def call_ok(self, name, arguments):
        raw, value = self.call_raw(name, arguments)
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


class GlobalCatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="umbra-global-mcp-")
        cls.workdir = Path(cls.tempdir.name)
        cls.mock_host = compile_mock_ida_host(cls.workdir)
        cls.sample_bin = cls.workdir / "sample.exe"
        cls.sample_bin.write_bytes(b"MZ" + b"\x00" * 126)

    @classmethod
    def tearDownClass(cls):
        cls.tempdir.cleanup()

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
            self.assertEqual(cat_names, {"native", "static", "instrumentation", "replay", "symbols"})
            tool_ids = {entry["id"] for entry in root["tools"]}
            self.assertIn("static.ida", tool_ids)
            self.assertIn("native.dbgeng", tool_ids)
            self.assertNotIn("arguments_schema", json.dumps(root))

            page_two = client.call_ok("umbra_help", {"category": "static"})
            self.assertEqual(page_two["category"], "static")
            self.assertEqual({entry["id"] for entry in page_two["tools"]}, {"static.ida", "static.zydis"})
            self.assertNotIn("arguments_schema", json.dumps(page_two))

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
                },
            )
            self.assertNotIn("arguments_schema", json.dumps(ambig))

            ambig_by_id = client.call_ok("umbra_help", {"id": "read_memory"})
            self.assertTrue(ambig_by_id["ambiguous"])
            self.assertEqual(len(ambig_by_id["candidates"]), 4)
            self.assertNotIn("arguments_schema", json.dumps(ambig_by_id))

            exact = client.call_ok("umbra_help", {"id": "static.ida.strings"})
            self.assertEqual(exact["id"], "static.ida.strings")
            self.assertEqual(exact["dispatcher"], "umbra_read")
            self.assertIn("arguments_schema", exact)
            self.assertIn("effects", exact)
            self.assertIn("prerequisites", exact)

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
            self.assertGreaterEqual(len(hits), 1)
            self.assertEqual(hits[0]["id"], "static.ida.strings")
            self.assertEqual(hits[0]["dispatcher"], "umbra_read")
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
            self.assertEqual(callers["callers"][0]["function"], "main")

            renamed = client.call_ok(
                "umbra_call",
                {
                    "id": "static.ida.rename",
                    "session_id": session_id,
                    "arguments": {"address": fn_start, "new_name": "verify_license_string"},
                },
            )
            self.assertTrue(renamed["renamed"])

            commented = client.call_ok(
                "umbra_call",
                {
                    "id": "static.ida.set_comment",
                    "session_id": session_id,
                    "arguments": {"address": ref_addr, "comment": "Validates license key"},
                },
            )
            self.assertTrue(commented["updated"])

            fn_after = client.call_ok(
                "umbra_read",
                {"id": "static.ida.function_at", "session_id": session_id, "arguments": {"address": ref_addr}},
            )
            self.assertEqual(fn_after["name"], "verify_license_string")

            comment_after = client.call_ok(
                "umbra_read",
                {"id": "static.ida.get_comment", "session_id": session_id, "arguments": {"address": ref_addr}},
            )
            self.assertEqual(comment_after["regular"], "Validates license key")

            saved = client.call_ok(
                "umbra_call",
                {"id": "static.ida.save_database", "session_id": session_id, "arguments": {}},
            )
            self.assertTrue(saved["saved"])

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


if __name__ == "__main__":
    unittest.main()
