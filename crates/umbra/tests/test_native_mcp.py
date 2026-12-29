import collections
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
EXE = Path(os.environ.get("UMBRA_EXE", ROOT / "target/debug/umbra.exe"))
REQUEST_TIMEOUT = float(os.environ.get("UMBRA_TEST_TIMEOUT", "30"))
MODERN_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOL = "2025-11-25"
PROTOCOL = os.environ.get("UMBRA_TEST_PROTOCOL", MODERN_PROTOCOL)
META_PREFIX = "io.modelcontextprotocol/"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
OPERATIONS = {
    "attach", "detach", "read_memory", "write_memory", "get_registers",
    "stack_trace", "list_modules", "list_threads", "list_processes",
    "set_breakpoint", "remove_breakpoint", "list_breakpoints", "lookup_symbol",
    "resolve_type", "disassemble", "poll_events", "break", "resume", "status",
    "launch", "terminate", "step", "run_until", "register_write", "thread_select",
    "process_select", "memory_query", "memory_search", "memory_export", "dump_write",
    "symbols_reload", "symbols_path", "symbol_at", "breakpoint_create", "breakpoint_update", "open_dump",
    "list_sessions", "restart", "wait", "cancel", "last_event", "exception_filters", "exception_filter_set",
    "kernel_attach", "kernel_drivers", "kernel_handles", "command",
}
TARGET_SOURCE = r'''
use std::io::{self, Write};
use std::time::Duration;

#[no_mangle]
pub static mut UMBRA_BUFFER: [u8; 32] = *b"UmbraNativeProbe0123456789abcdef";

#[no_mangle]
pub static mut UMBRA_WATCH: u64 = 0;

#[repr(C)]
pub struct UmbraProbeRecord {
    pub value: u64,
    pub marker: u32,
}

#[no_mangle]
pub static UMBRA_RECORD: UmbraProbeRecord = UmbraProbeRecord { value: 7, marker: 11 };

#[no_mangle]
#[inline(never)]
pub extern "C" fn umbra_probe(value: u64) -> u64 {
    std::hint::black_box(value.wrapping_add(1))
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn umbra_dormant(value: u64) -> u64 {
    std::hint::black_box(value.wrapping_sub(1))
}

fn main() {
    std::hint::black_box(std::ptr::addr_of!(UMBRA_RECORD));
    println!("{{\"pid\":{},\"buffer\":{},\"watch\":{},\"function\":{},\"dormant\":{}}}",
        std::process::id(), std::ptr::addr_of!(UMBRA_BUFFER) as usize,
        std::ptr::addr_of!(UMBRA_WATCH) as usize, umbra_probe as usize, umbra_dormant as usize);
    io::stdout().flush().unwrap();
    loop {
        unsafe {
            let pointer = std::ptr::addr_of_mut!(UMBRA_WATCH);
            let value = std::ptr::read_volatile(pointer);
            std::ptr::write_volatile(pointer, umbra_probe(value));
        }
        std::thread::sleep(Duration::from_millis(10));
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
    return environment, directory


class RuntimeEnvironmentTests(unittest.TestCase):
    def test_uppercase_program_files_precedes_system_runtime_on_path(self):
        with tempfile.TemporaryDirectory(prefix="umbra-runtime-env-") as temporary:
            directory = Path(temporary)
            system_runtime = directory / "system32"
            system_runtime.mkdir()
            (system_runtime / "dbgeng.dll").touch()
            debugger_runtime = directory / "program-files/Windows Kits/10/Debuggers/x64"
            debugger_runtime.mkdir(parents=True)
            (debugger_runtime / "dbgeng.dll").touch()
            for variable in ("PROGRAMFILES(X86)", "PROGRAMFILES"):
                with self.subTest(variable=variable):
                    copied_environment = {
                        variable: str(directory / "program-files"),
                        "PATH": str(system_runtime),
                    }
                    with mock.patch.object(os.environ, "copy", return_value=copied_environment), mock.patch(
                        __name__ + ".EXE", directory / "bin/umbra.exe"
                    ):
                        environment, selected = runtime_environment()
                    self.assertEqual(selected, debugger_runtime.resolve())
                    self.assertEqual(environment["UMBRA_DBGENG_DIR"], str(debugger_runtime.resolve()))
                    self.assertEqual(environment["PATH"].split(os.pathsep), [str(debugger_runtime.resolve()), str(system_runtime)])


def wait_or_terminate_process(pid, terminate=False):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x100001, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:
            return
        raise AssertionError(f"OpenProcess({pid}) failed: {error}")
    try:
        if terminate and kernel.WaitForSingleObject(handle, 0) == 258:
            if not kernel.TerminateProcess(handle, 1):
                raise AssertionError(f"TerminateProcess({pid}) failed: {ctypes.get_last_error()}")
        result = kernel.WaitForSingleObject(handle, 5000)
        if result != 0:
            raise AssertionError(f"Process {pid} still alive: wait result {result}")
    finally:
        kernel.CloseHandle(handle)


class McpError(AssertionError):
    def __init__(self, error):
        self.error = error
        super().__init__(json.dumps(error))


class McpClient:
    def __init__(self, environment_overrides=None, protocol=PROTOCOL, startup=True, discover=True):
        if not EXE.is_file():
            raise AssertionError(f"Umbra executable missing: {EXE}; build it or set UMBRA_EXE")
        if protocol not in (MODERN_PROTOCOL, LEGACY_PROTOCOL):
            raise AssertionError(f"Unsupported UMBRA_TEST_PROTOCOL: {protocol}")
        self.protocol = protocol
        self.discovery = None
        self.messages = queue.Queue()
        self.stderr = collections.deque(maxlen=100)
        self.identifier = 0
        self.responses = {}
        self.outstanding = {}
        self.closed = False
        self.force_killed = False
        environment, _ = runtime_environment()
        environment.update(environment_overrides or {})
        self.process = subprocess.Popen(
            [str(EXE)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="strict", bufsize=1,
            env=environment, creationflags=CREATE_NO_WINDOW,
        )
        self.threads = [
            threading.Thread(target=self._read_stdout, daemon=True),
            threading.Thread(target=self._read_stderr, daemon=True),
        ]
        for thread in self.threads:
            thread.start()
        try:
            if startup:
                if self.protocol == LEGACY_PROTOCOL:
                    self.initialize()
                elif discover:
                    self.discovery = self.request("server/discover", {})
        except BaseException:
            self.close()
            raise

    def initialize(self):
        self.protocol = LEGACY_PROTOCOL
        result = self.request("initialize", {
            "protocolVersion": LEGACY_PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "umbra-native-integration", "version": "1"},
        })
        if result.get("protocolVersion") != LEGACY_PROTOCOL:
            raise AssertionError(f"Unexpected negotiated protocol: {result}")
        self.notify("notifications/initialized", {})
        return result

    @staticmethod
    def modern_metadata():
        return {
            META_PREFIX + "protocolVersion": MODERN_PROTOCOL,
            META_PREFIX + "clientInfo": {"name": "umbra-native-integration", "version": "1"},
            META_PREFIX + "clientCapabilities": {},
        }

    def _read_stdout(self):
        try:
            for line in self.process.stdout:
                try:
                    value = json.loads(line)
                    if not isinstance(value, dict) or value.get("jsonrpc") != "2.0":
                        raise ValueError("expected a JSON-RPC 2.0 object")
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

    def start_request(self, method, params, inline_metadata=True):
        params = dict(params)
        if inline_metadata and self.protocol == MODERN_PROTOCOL and method != "initialize":
            params.setdefault("_meta", self.modern_metadata())
        self.identifier += 1
        identifier = self.identifier
        metadata = params.get("_meta")
        version = metadata.get(META_PREFIX + "protocolVersion", self.protocol) if isinstance(metadata, dict) else self.protocol
        self.outstanding[identifier] = (method, version)
        self._send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        return identifier

    def response(self, identifier, timeout=REQUEST_TIMEOUT):
        deadline = time.monotonic() + timeout
        while True:
            if identifier in self.responses:
                message = self.responses.pop(identifier)
                method, version = self.outstanding.pop(identifier)
                if "error" in message:
                    raise McpError(message["error"])
                result = message["result"]
                if method != "initialize":
                    if version == MODERN_PROTOCOL and result.get("resultType") != "complete":
                        raise AssertionError(f"Missing modern completion discriminator: {message}")
                    if version == LEGACY_PROTOCOL and "resultType" in result:
                        raise AssertionError(f"Modern discriminator in legacy response: {message}")
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"MCP request {identifier} timed out; stderr={list(self.stderr)}")
            try:
                message = self.messages.get(timeout=remaining)
            except queue.Empty:
                raise AssertionError(f"MCP request {identifier} timed out; stderr={list(self.stderr)}") from None
            if isinstance(message, BaseException):
                raise AssertionError(f"{message}; process_exit={self.process.poll()}; stderr={list(self.stderr)}") from message
            if "id" not in message:
                continue
            response_id = message["id"]
            if response_id not in self.outstanding or response_id in self.responses:
                raise AssertionError(f"Unexpected MCP response id: {message}")
            self.responses[response_id] = message

    def request(self, method, params, timeout=REQUEST_TIMEOUT, inline_metadata=True):
        return self.response(self.start_request(method, params, inline_metadata), timeout)

    @staticmethod
    def tool_result(result):
        if result.get("isError"):
            raise McpError(result)
        if "structuredContent" in result:
            value = result["structuredContent"]
        else:
            content = [item["text"] for item in result.get("content", []) if item.get("type") == "text"]
            if len(content) != 1:
                raise AssertionError(f"Expected one native result: {result}")
            try:
                value = json.loads(content[0])
            except ValueError:
                value = content[0]
        if isinstance(value, dict) and "error" in value:
            raise McpError(value)
        return value

    def call(self, name, arguments):
        return self.tool_result(self.request("tools/call", {"name": name, "arguments": arguments}))

    def native(self, operation, arguments=None, session_id=None):
        params = {"tool": "dbgeng", "operation": operation, "arguments": arguments or {}}
        if session_id is not None:
            params["session_id"] = session_id
        return self.call("native_call", params)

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
            self.force_killed = True
            self.process.kill()
            self.process.wait(timeout=5)
        for thread in self.threads:
            thread.join(timeout=2)
        for stream in (self.process.stdout, self.process.stderr):
            stream.close()
        invalid = []
        while not self.messages.empty():
            message = self.messages.get_nowait()
            if isinstance(message, BaseException) and not isinstance(message, EOFError):
                invalid.append(str(message))
        if invalid:
            raise AssertionError(f"Invalid MCP stdout during teardown: {invalid}")


class ProtocolLifecycleTests(unittest.TestCase):
    def client(self, **options):
        client = McpClient(protocol=MODERN_PROTOCOL, **options)
        self.addCleanup(client.close)
        return client

    def assert_rejected(self, client, method, params, code):
        with self.assertRaises(McpError) as caught:
            client.request(method, params, inline_metadata=False)
        self.assertEqual(caught.exception.error["code"], code)
        return caught.exception.error

    def test_eof_before_lifecycle_selection_is_clean(self):
        for discover in (False, True):
            with self.subTest(discover=discover):
                client = self.client(discover=discover)
                client.close()
                self.assertFalse(client.force_killed, list(client.stderr))
                self.assertEqual(client.process.returncode, 0, list(client.stderr))

    def test_discovery_advertises_identity_versions_capabilities_and_cache_defaults(self):
        client = self.client()
        discovery = client.discovery
        self.assertEqual(discovery["ttlMs"], 0)
        self.assertEqual(discovery["cacheScope"], "private")
        versions = discovery["supportedVersions"]
        self.assertIn(MODERN_PROTOCOL, versions)
        self.assertIn(LEGACY_PROTOCOL, versions)
        self.assertEqual(len(versions), len(set(versions)))
        self.assertIn("tools", discovery["capabilities"])
        self.assertNotIn("tasks", discovery["capabilities"])
        info = discovery["_meta"][META_PREFIX + "serverInfo"]
        self.assertEqual(info["name"], "umbra")
        self.assertEqual(info["version"], "0.1.0")
        self.assertNotIn("serverInfo", discovery)
        self.assertEqual(client.request("server/discover", {}), discovery)
        tools = client.request("tools/list", {})
        self.assertEqual(tools["ttlMs"], 0)
        self.assertEqual(tools["cacheScope"], "public")
        self.assertEqual(client.native("list_sessions")["sessions"], [])

    def test_modern_tool_call_works_without_discovery_or_initialize(self):
        client = self.client(discover=False)
        self.assertEqual(client.identifier, 0)
        self.assertIn("dbgeng", json.dumps(client.call("native_help", {})))
        self.assertEqual(client.identifier, 1)
        self.assertEqual(client.native("list_sessions")["sessions"], [])

    def test_discover_probe_can_select_legacy_initialize(self):
        client = self.client()
        initialized = client.initialize()
        self.assertEqual(initialized["serverInfo"], client.discovery["_meta"][META_PREFIX + "serverInfo"])
        self.assertEqual(initialized["capabilities"], client.discovery["capabilities"])
        self.assertIn("dbgeng", json.dumps(client.call("native_help", {})))
        self.assertEqual(client.native("list_sessions")["sessions"], [])

    def test_client_identity_is_optional_modern_metadata(self):
        client = self.client(startup=False)
        metadata = client.modern_metadata()
        del metadata[META_PREFIX + "clientInfo"]
        result = client.request("tools/call", {
            "name": "native_help", "arguments": {}, "_meta": metadata,
        }, inline_metadata=False)
        self.assertIn("dbgeng", json.dumps(client.tool_result(result)))

    def test_missing_or_malformed_metadata_rejects_bootstrap_and_recovers(self):
        valid = McpClient.modern_metadata()
        invalid = [None, {}]
        for key, malformed in (("protocolVersion", 20260728), ("clientCapabilities", "wrong")):
            omitted = dict(valid)
            del omitted[META_PREFIX + key]
            invalid.append(omitted)
            invalid.append({**valid, META_PREFIX + key: malformed})
        for metadata in invalid:
            with self.subTest(metadata=metadata):
                client = self.client(startup=False)
                params = {
                    "name": "native_call", "arguments": {
                        "tool": "dbgeng", "operation": "launch",
                        "arguments": {"command_line": "umbra-metadata-rejection-never-launch.exe"},
                    },
                }
                if metadata is not None:
                    params["_meta"] = metadata
                error = self.assert_rejected(client, "tools/call", params, -32602)
                self.assertIn("_meta", error["message"])
                self.assertEqual(client.native("list_sessions")["sessions"], [])
                client.close()

    def test_malformed_discovery_can_recover_with_legacy_initialize(self):
        client = self.client(startup=False)
        self.assert_rejected(client, "server/discover", {"_meta": {}}, -32602)
        client.initialize()
        self.assertEqual(client.native("list_sessions")["sessions"], [])

    def test_unsupported_version_rejects_bootstrap_and_recovers(self):
        client = self.client(startup=False)
        metadata = {**client.modern_metadata(), META_PREFIX + "protocolVersion": "2099-01-01"}
        error = self.assert_rejected(client, "tools/call", {
            "name": "native_call", "arguments": {
                "tool": "dbgeng", "operation": "launch",
                "arguments": {"command_line": "umbra-metadata-rejection-never-launch.exe"},
            }, "_meta": metadata,
        }, -32022)
        self.assertEqual(error["data"]["requested"], "2099-01-01")
        self.assertIn(MODERN_PROTOCOL, error["data"]["supported"])
        self.assertIn(LEGACY_PROTOCOL, error["data"]["supported"])
        self.assertEqual(client.native("list_sessions")["sessions"], [])


class NativeCatalogueTests(unittest.TestCase):
    def setUp(self):
        self.client = McpClient()
        self.addCleanup(self.client.close)

    def test_catalogue_only_server_exits_cleanly_at_eof(self):
        result = self.client.call("umbra_help", {"category": "symbols"})
        self.assertEqual(result["category"], "symbols")
        self.client.close()
        self.assertFalse(self.client.force_killed, list(self.client.stderr))
        self.assertEqual(self.client.process.returncode, 0)

    def test_initial_tools_keep_native_operation_schemas_out(self):
        tools = self.client.request("tools/list", {})["tools"]
        names = {tool["name"] for tool in tools}
        self.assertIn("native_help", names)
        self.assertIn("native_call", names)
        self.assertNotIn("debug_read_memory", names)
        self.assertNotIn("debug_attach", names)
        native = [tool for tool in tools if tool["name"] in {"native_help", "native_call"}]
        for tool in native:
            schema = json.dumps(tool["inputSchema"])
            self.assertNotIn("oneOf", schema)
            self.assertNotIn("anyOf", schema)
            self.assertLess(len(schema), 5000)

    def test_discovery_survives_an_unavailable_explicit_runtime(self):
        with tempfile.TemporaryDirectory(prefix="umbra-missing-runtime-") as temporary:
            missing = Path(temporary) / "absent-debugging-tools"
            self.assertFalse(missing.exists())
            client = McpClient({"UMBRA_DBGENG_DIR": str(missing)})
            try:
                self.assertIn("dbgeng", json.dumps(client.call("native_help", {})))
                leaf = client.call("native_help", {"tool": "dbgeng", "operation": "attach"})
                self.assertIn("pid", json.dumps(leaf["arguments_schema"]))
                with self.assertRaisesRegex(McpError, "NOT_SUPPORTED"):
                    client.native("attach", {"pid": os.getpid()})
                self.assertEqual(client.native("list_sessions")["sessions"], [])
            finally:
                client.close()

    def test_help_discovers_tool_operations_and_one_leaf_schema(self):
        root = self.client.call("native_help", {})
        self.assertIn("dbgeng", json.dumps(root))
        discovered = []
        offset = 0
        while True:
            tool = self.client.call("native_help", {"tool": "dbgeng", "offset": offset, "limit": 10})
            discovered.extend(entry["operation"] for entry in tool["operations"])
            next_offset = tool["next_offset"]
            if next_offset is None:
                break
            self.assertGreater(next_offset, offset)
            offset = next_offset
        self.assertEqual(set(discovered), OPERATIONS)
        self.assertEqual(tool["total"], 47)
        self.assertEqual(len(discovered), tool["total"])
        self.assertEqual(len(discovered), len(set(discovered)))
        for operation in OPERATIONS:
            with self.subTest(operation=operation):
                self.assertIn(operation, discovered)
        leaf = self.client.call("native_help", {"tool": "dbgeng", "operation": "read_memory"})
        serialized = json.dumps(leaf)
        self.assertIn("address", serialized)
        self.assertIn("size", serialized)
        self.assertNotIn("breakpoint_update", serialized)
        command = self.client.call("native_help", {"tool": "dbgeng", "operation": "command"})
        self.assertTrue(command["mutates_state"])

    def test_external_backends_discover_without_starting_workers(self):
        root = self.client.call("native_help", {})
        self.assertEqual({entry["name"] for entry in root["tools"]}, {"dbgeng", "gdb", "lldb", "x64dbg"})
        for backend in ("gdb", "lldb", "x64dbg"):
            with self.subTest(backend=backend):
                page = self.client.call("native_help", {"tool": backend, "limit": 100})
                names = [entry["operation"] for entry in page["operations"]]
                self.assertEqual(len(names), page["total"])
                self.assertEqual(len(names), len(set(names)))
                self.assertIn("launch", names)
                self.assertIn("detach", names)
                self.assertNotIn("command", names)
                self.assertNotIn("arguments_schema", page["operations"][0])
                leaf = self.client.call("native_help", {"tool": backend, "operation": "launch"})
                self.assertIn("program", json.dumps(leaf["arguments_schema"]))
                result = self.client.call("native_call", {"tool": backend, "operation": "list_sessions", "arguments": {}})
                self.assertEqual(result["sessions"], [])
                with self.assertRaisesRegex(McpError, "INVALID_ARGUMENT"):
                    self.client.call("native_call", {"tool": backend, "operation": "attach", "arguments": {"pid": 0}})

    def test_unknown_tools_operations_and_arguments_return_errors(self):
        for params in ({"tool": "missing"}, {"tool": "dbgeng", "operation": "missing"}):
            with self.subTest(params=params), self.assertRaises(McpError):
                self.client.call("native_help", params)
        for params in (
            {"tool": "missing", "operation": "status", "arguments": {}},
            {"tool": "dbgeng", "operation": "missing", "arguments": {}},
            {"tool": "dbgeng", "operation": "attach", "arguments": {"pid": "wrong"}},
            {"tool": "dbgeng", "operation": "read_memory", "arguments": {"address": "0x1", "size": 1}},
        ):
            with self.subTest(params=params), self.assertRaises(McpError):
                self.client.call("native_call", params)
        for operation, arguments in (("attach", {"pid": 1}), ("launch", {"command_line": "unused.exe"})):
            for identifier in ("", " ", "bad\x00id", "x" * 257):
                with self.subTest(operation=operation, identifier=repr(identifier)), self.assertRaisesRegex(McpError, "INVALID_ARGUMENT"):
                    self.client.native(operation, arguments, identifier)
        self.assertEqual(self.client.native("list_sessions")["sessions"], [])


class NativeRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "nt":
            raise unittest.SkipTest("Native DbgEng tests require Windows x64")
        _, directory = runtime_environment()
        if directory is None:
            raise unittest.SkipTest("DbgEng runtime absent; install Windows Debugging Tools or set UMBRA_DBGENG_DIR")
        compiler = shutil.which("rustc")
        if compiler is None:
            raise unittest.SkipTest("Rust compiler absent; disposable native fixture requires rustc")
        cls.temporary = tempfile.TemporaryDirectory(prefix="umbra-native-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        source = cls.directory / "umbra_native_target.rs"
        source.write_text(TARGET_SOURCE, encoding="utf-8")
        cls.target_exe = cls.directory / "umbra_native_target.exe"
        completed = subprocess.run(
            [compiler, "--edition=2021", "-g", "-C", "opt-level=0", str(source), "-o", str(cls.target_exe)],
            capture_output=True, text=True, timeout=90, creationflags=CREATE_NO_WINDOW,
        )
        if completed.returncode:
            raise AssertionError(f"Fixture compilation failed: {completed.stdout}\n{completed.stderr}")

    def setUp(self):
        self.start_target(self.target_exe)
        self.client = McpClient()
        self.addCleanup(self.client.close)
        attached = self.client.native("attach", {"pid": self.target.pid})
        self.session = attached["session_id"]
        self.assertTrue(self.session)
        status = self.call("status")
        self.assertEqual(status["state"], "stopped")
        self.assertEqual(status["pid"], self.target.pid)
        self.assertEqual(status["architecture"], "x64")
        _, runtime = runtime_environment()
        self.assertTrue(Path(status["runtime_path"]).samefile(runtime / "dbgeng.dll"), status["runtime_path"])

    def test_rejected_modern_metadata_cannot_mutate_target_and_session_recovers(self):
        if self.client.protocol == LEGACY_PROTOCOL:
            self.client.close()
            self.client = McpClient(protocol=MODERN_PROTOCOL, discover=False)
            self.addCleanup(self.client.close)
            self.session = self.client.native("attach", {"pid": self.target.pid})["session_id"]
        address = hex(self.fixture["buffer"])
        original = self.call("read_memory", address=address, size=32)["data"]
        valid = self.client.modern_metadata()
        missing_version = dict(valid)
        del missing_version[META_PREFIX + "protocolVersion"]
        missing_capabilities = dict(valid)
        del missing_capabilities[META_PREFIX + "clientCapabilities"]
        invalid = [
            (None, -32602),
            ({}, -32602),
            (missing_version, -32602),
            (missing_capabilities, -32602),
            ({**valid, META_PREFIX + "protocolVersion": 20260728}, -32602),
            ({**valid, META_PREFIX + "clientCapabilities": "wrong"}, -32602),
            ({**valid, META_PREFIX + "protocolVersion": "2099-01-01"}, -32022),
        ]
        for metadata, code in invalid:
            with self.subTest(metadata=metadata):
                params = {"name": "native_call", "arguments": {
                    "tool": "dbgeng", "operation": "write_memory", "session_id": self.session,
                    "arguments": {"address": address, "data": [0] * 32},
                }}
                if metadata is not None:
                    params["_meta"] = metadata
                with self.assertRaises(McpError) as caught:
                    self.client.request("tools/call", params, inline_metadata=False)
                self.assertEqual(caught.exception.error["code"], code)
                self.assertEqual(self.call("read_memory", address=address, size=32)["data"], original)
                self.assertEqual(self.call("status")["state"], "stopped")
                self.assertEqual([entry["id"] for entry in self.client.native("list_sessions")["sessions"]], [self.session])
        self.call("write_memory", address=address, data=[90])
        self.assertEqual(self.call("read_memory", address=address, size=1)["data"], [90])
        self.call("write_memory", address=address, data=original)
        self.assertEqual(self.call("read_memory", address=address, size=32)["data"], original)

    def start_target(self, executable, register_cleanup=True):
        self.target = subprocess.Popen(
            [str(executable)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, creationflags=CREATE_NO_WINDOW,
        )
        if register_cleanup:
            self.addCleanup(self.close_target)
        lines = queue.Queue()
        reader = threading.Thread(target=lambda: lines.put(self.target.stdout.readline()), daemon=True)
        reader.start()
        try:
            self.fixture = json.loads(lines.get(timeout=10))
        except queue.Empty:
            self.fail("Native fixture did not report its PID and addresses")
        reader.join(timeout=1)
        self.assertEqual(self.fixture["pid"], self.target.pid)

    def close_target(self):
        if self.target.poll() is None:
            self.target.kill()
        self.target.wait(timeout=5)
        self.target.stdout.close()
        self.target.stderr.close()

    def call(self, operation, **arguments):
        return self.client.native(operation, arguments, self.session)

    def registers(self):
        result = self.call("get_registers")
        return {entry["name"].lower(): entry["value"] for entry in result["registers"]}

    def await_breakpoint(self, address):
        deadline = time.monotonic() + 12
        observed = []
        while time.monotonic() < deadline:
            result = self.call("poll_events")
            observed.extend(result if isinstance(result, list) else result.get("events", []))
            matches = []
            for event in observed:
                if "Breakpoint" in event:
                    actual = event["Breakpoint"]["address"]
                    if (int(actual, 0) if isinstance(actual, str) else actual) == address:
                        matches.append(event)
            if matches:
                self.assertEqual(len(matches), 1, f"Unexpected duplicate breakpoint events: {observed}")
                return matches[0]
            time.sleep(0.05)
        self.fail(f"No live breakpoint at {hex(address)}: {observed}; status={self.call('status')}")

    def test_memory_roundtrip_bounds_query_search_and_export(self):
        address = self.fixture["buffer"]
        initial = self.call("read_memory", address=hex(address), size=32)
        expected = b"UmbraNativeProbe0123456789abcdef"
        self.assertEqual(bytes(initial["data"]), expected)
        changed = bytes([0x31, 0x41, 0x59, 0x26])
        written = self.call("write_memory", address=str(address), data=changed.hex())
        self.assertEqual(written["bytes_written"], len(changed))
        read = self.call("read_memory", address=address, size=4)
        self.assertEqual(bytes(read["data"]), changed)
        query = self.call("memory_query", address=hex(address))
        base = int(query["base_address"], 0)
        self.assertLessEqual(base, address)
        self.assertGreater(base + query["region_size"], address)
        search = self.call("memory_search", address=hex(address), size=32, pattern=list(changed), max_results=4)
        self.assertEqual(search["matches"], [hex(address)])
        self.assertEqual(search["bytes_searched"], 32)
        self.assertTrue(search["complete"])
        export = self.directory / f"memory-{self.target.pid}.bin"
        self.call("memory_export", address=hex(address), size=32, path=str(export))
        self.assertEqual(export.read_bytes(), changed + expected[4:])
        for arguments in (
            {"address": "0x0", "size": 16},
            {"address": hex(address), "size": 0xFFFFFFFF},
            {"address": "0xffffffffffffffff", "size": 2},
        ):
            with self.subTest(arguments=arguments), self.assertRaises(McpError):
                self.call("read_memory", **arguments)
        self.assertEqual(bytes(self.call("read_memory", address=address, size=4)["data"]), changed)

    def test_inspection_symbols_disassembly_and_selection(self):
        registers = self.registers()
        self.assertIn("rip", registers)
        command = self.call("command", command="r rip")
        self.assertTrue(command["success"])
        output = command["output"].lower().replace("`", "").replace("0x", "")
        self.assertIn("rip", output)
        self.assertIn(hex(int(registers["rip"].replace("`", ""), 16))[2:], output)
        with self.assertRaisesRegex(McpError, "INVALID_ARGUMENT"):
            self.call("command", command="!analyze -v")
        self.assertEqual(self.registers(), registers)
        self.assertTrue(self.call("stack_trace", max_frames=8)["frames"])
        modules = self.call("list_modules")["modules"]
        self.assertTrue(any("umbra_native_target" in entry["name"].lower() for entry in modules))
        target_module = next(entry for entry in modules if "umbra_native_target" in entry["name"].lower())
        self.assertEqual(target_module["name"].lower(), "umbra_native_target")
        self.assertTrue(Path(target_module["image_name"]).samefile(self.target_exe))
        image = self.target_exe.read_bytes()
        pe = int.from_bytes(image[0x3C:0x40], "little")
        self.assertEqual(image[pe:pe + 4], b"PE\0\0")
        self.assertEqual(target_module["size"], int.from_bytes(image[pe + 80:pe + 84], "little"))
        self.assertEqual(target_module["checksum"], int.from_bytes(image[pe + 88:pe + 92], "little"))
        self.assertEqual(target_module["timestamp"], int.from_bytes(image[pe + 8:pe + 12], "little"))
        self.assertEqual(bytes(self.call("read_memory", address=target_module["base_address"], size=2)["data"]), b"MZ")
        threads = self.call("list_threads")["threads"]
        self.assertTrue(threads)
        self.assertEqual(self.call("thread_select", tid=threads[0]["tid"])["tid"], threads[0]["tid"])
        processes = self.call("list_processes")["processes"]
        self.assertIn(self.target.pid, [process["pid"] for process in processes])
        self.assertEqual(self.call("process_select", pid=self.target.pid)["pid"], self.target.pid)
        self.call("symbols_path", path=str(self.directory))
        self.assertEqual(str(self.directory).lower(), self.call("symbols_path")["path"].lower())
        self.call("symbols_reload", module=Path(target_module["image_name"]).name)
        symbol = self.call("lookup_symbol", symbol="umbra_native_target!umbra_probe")
        self.assertIn(hex(self.fixture["function"]).lower(), json.dumps(symbol).lower())
        self.assertIn("umbra_probe", json.dumps(self.call("symbol_at", address=hex(self.fixture["function"]))))
        instructions = self.call("disassemble", address=hex(self.fixture["function"]), count=5)["instructions"]
        self.assertTrue(instructions)
        self.assertEqual(int(instructions[0]["address"], 0), self.fixture["function"])
        for count in (0, 4097, 0xFFFFFFFF):
            with self.subTest(count=count), self.assertRaisesRegex(McpError, "INVALID_ARGUMENT"):
                self.call("disassemble", address=hex(self.fixture["function"]), count=count)
        layout = self.call("resolve_type", type_name="umbra_native_target!umbra_native_target::UmbraProbeRecord")["types"][0]
        self.assertEqual(layout["size"], 16)
        fields = {field["name"]: field for field in layout["fields"]}
        self.assertEqual(fields["value"]["offset"], 0)
        self.assertEqual(fields["value"]["size"], 8)
        self.assertEqual(fields["marker"]["offset"], 8)
        self.assertEqual(fields["marker"]["size"], 4)
        with self.assertRaises(McpError):
            self.call("resolve_type", type_name="umbra_native_target!UmbraMissingType")

    def test_live_breakpoint_step_register_write_and_run_until(self):
        breakpoint = self.call("set_breakpoint", address=hex(self.fixture["function"]))
        identifier = breakpoint["id"]
        listed = self.call("list_breakpoints")["breakpoints"]
        self.assertIn(identifier, [entry["id"] for entry in listed])
        self.call("poll_events")
        self.call("resume")
        self.await_breakpoint(self.fixture["function"])
        event = self.call("last_event")
        self.assertEqual(event["details"]["breakpoint_id"], identifier)
        self.assertTrue(event["description"])
        registers = self.registers()
        self.assertEqual(int(registers["rip"], 16), self.fixture["function"])
        self.call("remove_breakpoint", id=identifier)
        original = registers["rax"]
        self.call("register_write", name="rax", value="0x12345678")
        self.assertEqual(int(self.registers()["rax"], 16), 0x12345678)
        self.call("register_write", name="rax", value="0x" + original.removeprefix("0x"))
        before = self.registers()["rip"]
        self.call("step", mode="into", timeout_ms=5000)
        self.assertNotEqual(self.registers()["rip"], before)
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"])
        self.assertEqual(self.call("list_breakpoints")["breakpoints"], [])

    def test_exception_filters_update_and_restore(self):
        filters = self.call("exception_filters")["filters"]
        self.assertTrue(filters)
        original = next(item for item in filters if item["code"] == 0xC0000005)
        execution_names = ("break", "second_chance", "output", "ignore")
        continuation_names = ("handled", "not_handled")
        self.assertIn(original["execution"], range(len(execution_names)))
        self.assertIn(original["continuation"], range(len(continuation_names)))
        execution = (original["execution"] + 1) % len(execution_names)
        continuation = 1 - original["continuation"]
        try:
            self.call("exception_filter_set", code=original["code"],
                      execution=execution_names[execution], continuation=continuation_names[continuation])
            changed = next(item for item in self.call("exception_filters")["filters"] if item["code"] == original["code"])
            self.assertEqual(changed["execution"], execution)
            self.assertEqual(changed["continuation"], continuation)
        finally:
            self.call("exception_filter_set", code=original["code"],
                      execution=execution_names[original["execution"]],
                      continuation=continuation_names[original["continuation"]])
        restored = next(item for item in self.call("exception_filters")["filters"] if item["code"] == original["code"])
        self.assertEqual(restored, original)

    def test_wait_and_run_until_timeouts_recover_readable_session(self):
        self.call("resume")
        started = time.monotonic()
        with self.assertRaisesRegex(McpError, "TIMEOUT"):
            self.call("wait", timeout_ms=100)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.call("status")["state"], "stopped")
        self.assertIn("rip", self.registers())
        before = self.call("list_breakpoints")["breakpoints"]
        started = time.monotonic()
        with self.assertRaisesRegex(McpError, "TIMEOUT"):
            self.call("run_until", address=hex(self.fixture["dormant"]), timeout_ms=100)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.call("list_breakpoints")["breakpoints"], before)
        self.assertEqual(self.call("status")["state"], "stopped")
        self.assertEqual(bytes(self.call("read_memory", address=hex(self.fixture["buffer"]), size=32)["data"]),
                         b"UmbraNativeProbe0123456789abcdef")
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"])

    def test_cancel_interrupts_an_inflight_wait(self):
        self.call("resume")
        pending = self.client.start_request("tools/call", {"name": "native_call", "arguments": {
            "tool": "dbgeng", "operation": "wait", "session_id": self.session,
            "arguments": {"timeout_ms": 10000},
        }})
        time.sleep(0.2)
        started = time.monotonic()
        cancelled = self.call("cancel")
        self.assertEqual(cancelled["state"], "stopped")
        with self.assertRaisesRegex(McpError, "execution cancelled"):
            self.client.tool_result(self.client.response(pending, timeout=5))
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("rip", self.registers())
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"])

    def test_idle_cancel_does_not_cancel_the_next_step(self):
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        instruction = self.call("disassemble", address=hex(self.fixture["function"]), count=1)["instructions"][0]
        cancelled = self.call("cancel")
        self.assertEqual(cancelled["state"], "stopped")
        self.call("step", mode="into", timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"] + instruction["length"])

    def test_break_interrupts_an_inflight_wait_without_cancelling_it(self):
        self.call("resume")
        pending = self.client.start_request("tools/call", {"name": "native_call", "arguments": {
            "tool": "dbgeng", "operation": "wait", "session_id": self.session,
            "arguments": {"timeout_ms": 10000},
        }})
        time.sleep(0.2)
        started = time.monotonic()
        self.call("break")
        stopped = self.client.tool_result(self.client.response(pending, timeout=5))
        self.assertEqual(stopped["state"], "stopped")
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("rip", self.registers())
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"])

    def test_step_over_call_out_and_to_branch(self):
        function = self.fixture["function"]
        self.call("run_until", address=hex(function), timeout_ms=5000)
        instructions = self.call("disassemble", address=hex(function), count=32)["instructions"]
        call = next(item for item in instructions if item["mnemonic"].lower() == "call")
        call_address = int(call["address"], 0)
        self.call("run_until", address=hex(call_address), timeout_ms=5000)
        self.call("step", mode="over", timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), call_address + call["length"])
        frame = self.call("stack_trace", max_frames=4)["frames"][0]
        return_address = int(frame["return_address"], 16)
        self.assertNotEqual(return_address, 0)
        self.call("step", mode="out", timeout_ms=5000)
        self.assertEqual(int(self.registers()["rip"], 16), return_address)
        self.assertEqual(self.call("list_breakpoints")["breakpoints"], [])
        self.call("run_until", address=hex(function), timeout_ms=5000)
        self.call("step", mode="branch", timeout_ms=5000)
        pointer = int(self.registers()["rip"], 16)
        self.assertEqual(call["bytes"][0], 0xE8, call)
        displacement = int.from_bytes(bytes(call["bytes"][1:5]), "little", signed=True)
        self.assertEqual(pointer, call_address + call["length"] + displacement)
        frame = self.call("stack_trace", max_frames=2)["frames"][0]
        self.assertEqual(int(frame["return_address"], 16), call_address + call["length"])

    def test_conditional_breakpoint_skips_nonmatching_register_values(self):
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        initial = int(self.registers()["rcx"], 16)
        expected = initial + 3
        breakpoint = self.call("breakpoint_create", address=hex(self.fixture["function"]),
                               condition={"register": "rcx", "equals": hex(expected)})
        self.call("poll_events")
        self.call("resume")
        self.await_breakpoint(self.fixture["function"])
        registers = self.registers()
        self.assertEqual(int(registers["rcx"], 16), expected)
        self.assertEqual(int(registers["rip"], 16), self.fixture["function"])
        self.assertEqual(self.call("last_event")["details"]["breakpoint_id"], breakpoint["id"])
        self.call("remove_breakpoint", id=breakpoint["id"])

    def test_conditional_one_shot_survives_rejected_hits_and_removes_on_match(self):
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        expected = int(self.registers()["rcx"], 16) + 3
        breakpoint = self.call("breakpoint_create", address=hex(self.fixture["function"]), one_shot=True,
                               condition={"register": "rcx", "equals": hex(expected)})
        self.assertIn(breakpoint["id"], [item["id"] for item in self.call("list_breakpoints")["breakpoints"]])
        self.call("poll_events")
        self.call("resume")
        self.await_breakpoint(self.fixture["function"])
        self.assertEqual(int(self.registers()["rcx"], 16), expected)
        self.assertEqual(int(self.registers()["rip"], 16), self.fixture["function"])
        self.assertNotIn(breakpoint["id"], [item["id"] for item in self.call("list_breakpoints")["breakpoints"]])

    def test_server_shutdown_detaches_and_preserves_attached_target(self):
        self.call("resume")
        self.client.close()
        self.assertFalse(self.client.force_killed, f"Server shutdown timed out: {list(self.client.stderr)}")
        self.assertEqual(self.client.process.returncode, 0)
        self.assertIsNone(self.target.poll())
        self.client = McpClient()
        self.addCleanup(self.client.close)
        attached = self.client.native("attach", {"pid": self.target.pid})
        self.session = attached["session_id"]
        self.assertEqual(self.call("status")["pid"], self.target.pid)

    def test_watchpoint_update_break_and_detach_preserve_target(self):
        breakpoint = self.call("breakpoint_create", address=hex(self.fixture["watch"]), kind="write", data_size=8)
        identifier = breakpoint["id"]
        self.call("breakpoint_update", id=identifier, enabled=False, pass_count=2)
        entry = next(item for item in self.call("list_breakpoints")["breakpoints"] if item["id"] == identifier)
        self.assertFalse(entry["enabled"])
        self.assertEqual(entry["pass_count"], 2)
        self.call("breakpoint_update", id=identifier, enabled=True, pass_count=1)
        self.call("poll_events")
        self.call("resume")
        self.await_breakpoint(self.fixture["watch"])
        self.call("remove_breakpoint", id=identifier)
        self.call("resume")
        self.call("break")
        self.assertIn("rip", self.registers())
        self.call("detach")
        time.sleep(0.1)
        self.assertIsNone(self.target.poll())
        with self.assertRaises(McpError):
            self.call("get_registers")

    def test_dump_roundtrip(self):
        dump = self.directory / f"target-{self.target.pid}.dmp"
        self.call("dump_write", path=str(dump), full=True)
        self.assertTrue(dump.is_file())
        self.assertGreater(dump.stat().st_size, 1024)
        self.call("detach")
        opened = self.client.native("open_dump", {"path": str(dump)})
        dump_session = opened["session_id"]
        memory = self.client.native("read_memory", {"address": hex(self.fixture["buffer"]), "size": 32}, dump_session)
        self.assertEqual(bytes(memory["data"]), b"UmbraNativeProbe0123456789abcdef")
        self.client.native("detach", {}, dump_session)

    def test_launch_restart_terminate_and_session_registry_cleanup(self):
        self.assertEqual([entry["id"] for entry in self.client.native("list_sessions")["sessions"]], [self.session])
        with self.assertRaisesRegex(McpError, "NOT_SUPPORTED"):
            self.call("restart")
        self.call("detach")
        self.assertEqual(self.client.native("list_sessions")["sessions"], [])
        launched = self.client.native("launch", {"command_line": f'"{self.target_exe}"', "directory": str(self.directory)})
        launch_session = launched["session_id"]
        pid = launched["pid"]
        self.addCleanup(wait_or_terminate_process, pid, True)
        self.addCleanup(self.client.close)
        processes = self.client.native("list_processes", {}, launch_session)["processes"]
        self.assertTrue(processes)
        self.assertIn(pid, [process["pid"] for process in processes])
        self.assertNotEqual(pid, self.target.pid)
        self.assertEqual([entry["id"] for entry in self.client.native("list_sessions")["sessions"]], [launch_session])
        self.client.native("resume", {}, launch_session)
        restarted = self.client.native("restart", {}, launch_session)
        new_pid = restarted["pid"]
        self.addCleanup(wait_or_terminate_process, new_pid, True)
        self.assertEqual(restarted["session_id"], launch_session)
        self.assertEqual(restarted["state"], "stopped")
        self.assertNotEqual(new_pid, pid)
        wait_or_terminate_process(pid)
        self.assertEqual([entry["id"] for entry in self.client.native("list_sessions")["sessions"]], [launch_session])
        self.assertEqual(self.client.native("status", {}, launch_session)["pid"], new_pid)
        self.client.native("terminate", {}, launch_session)
        wait_or_terminate_process(new_pid)
        self.assertEqual(self.client.native("status", {}, launch_session)["state"], "no_target")
        self.client.native("detach", {}, launch_session)
        self.assertEqual(self.client.native("list_sessions")["sessions"], [])

    def test_server_shutdown_detaches_and_preserves_launched_target(self):
        self.call("detach")
        launched = self.client.native("launch", {"command_line": f'"{self.target_exe}"', "directory": str(self.directory)})
        pid = launched["pid"]
        self.addCleanup(wait_or_terminate_process, pid, True)
        self.client.native("resume", {}, launched["session_id"])
        self.client.close()
        self.assertFalse(self.client.force_killed, f"Server shutdown timed out: {list(self.client.stderr)}")
        self.assertEqual(self.client.process.returncode, 0)
        self.client = McpClient()
        self.addCleanup(self.client.close)
        attached = self.client.native("attach", {"pid": pid})
        self.session = attached["session_id"]
        self.assertEqual(self.call("status")["pid"], pid)
        self.call("terminate")
        wait_or_terminate_process(pid)
        self.call("detach")

    def test_x86_effective_architecture_registers_memory_and_breakpoint(self):
        compiler = shutil.which("rustc")
        target = "i686-pc-windows-msvc"
        libraries = subprocess.run([compiler, "--print", "target-libdir", "--target", target],
                                   capture_output=True, text=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        self.assertEqual(libraries.returncode, 0, f"Cannot inspect x86 compiler libraries: {libraries.stderr}")
        if not list(Path(libraries.stdout.strip()).glob("libstd-*.rlib")):
            self.skipTest(f"Rust target {target} absent; install it with rustup target add {target}")
        executable = self.directory / "umbra_native_target_x86.exe"
        completed = subprocess.run(
            [compiler, "--edition=2021", "-g", "-C", "opt-level=0", "--target", target,
             str(self.directory / "umbra_native_target.rs"), "-o", str(executable)],
            capture_output=True, text=True, timeout=90, creationflags=CREATE_NO_WINDOW,
        )
        self.assertEqual(completed.returncode, 0, f"x86 fixture compilation failed: {completed.stdout}\n{completed.stderr}")
        self.call("detach")
        self.close_target()
        self.start_target(executable, register_cleanup=False)
        attached = self.client.native("attach", {"pid": self.target.pid})
        self.session = attached["session_id"]
        status = self.call("status")
        self.assertEqual(status["architecture"], "x86")
        registers = self.registers()
        self.assertIn("eip", registers)
        self.assertNotIn("rip", registers)
        self.assertEqual(bytes(self.call("read_memory", address=hex(self.fixture["buffer"]), size=32)["data"]),
                         b"UmbraNativeProbe0123456789abcdef")
        instructions = self.call("disassemble", address=hex(self.fixture["function"]), count=4)["instructions"]
        self.assertTrue(instructions)
        self.assertEqual(int(instructions[0]["address"], 0), self.fixture["function"])
        self.call("run_until", address=hex(self.fixture["function"]), timeout_ms=5000)
        self.assertEqual(int(self.registers()["eip"], 16), self.fixture["function"])
        self.assertEqual(self.call("list_breakpoints")["breakpoints"], [])


if __name__ == "__main__":
    unittest.main()
