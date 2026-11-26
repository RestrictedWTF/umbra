import argparse
import datetime
import json
import math
import os
from pathlib import Path
import re
import sys
import time


ROOT = Path(__file__).resolve().parents[3]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def address(value):
    if isinstance(value, int):
        return value
    return int(value.replace("`", ""), 0)


class KernelValidation:
    def __init__(self, options, transport):
        self.options = options
        self.transport = transport
        self.client = None
        self.session = None
        self.breakpoints = set()
        self.deadline = time.monotonic() + options.lifecycle_timeout
        self.phase = "startup"
        self.report = {
            "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "protocol": options.protocol,
            "executable": str(transport.EXE),
            "break_symbol": options.break_symbol,
            "status": "running",
            "steps": [],
        }

    def redact(self, value):
        encoded = json.dumps(value, ensure_ascii=False)
        encoded = encoded.replace(json.dumps(self.options.connection)[1:-1], "<guest-connection>")
        encoded = re.sub(r"(?i)\b(key|password|token|secret)=[^\s,;\"\\]+", r"\1=<redacted>", encoded)
        return json.loads(encoded)

    def save(self):
        self.options.report.write_text(json.dumps(self.redact(self.report), indent=2) + "\n", encoding="utf-8")

    def request(self, method, params):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "Lifecycle deadline expired")
        return self.client.request(method, params, timeout=min(self.options.call_timeout, remaining))

    def call(self, operation, arguments=None, expected_timeout=False, session=True, expected_error_code=None):
        arguments = arguments or {}
        entry = {"phase": self.phase, "operation": operation, "arguments": arguments, "status": "pending"}
        self.report["steps"].append(entry)
        self.save()
        print(f"{self.phase}: {operation}", flush=True)
        started = time.monotonic()
        params = {"tool": "dbgeng", "operation": operation, "arguments": arguments}
        if session:
            require(self.session is not None, "No attached guest session")
            params["session_id"] = self.session
        try:
            result = self.client.tool_result(self.request("tools/call", {"name": "native_call", "arguments": params}))
            entry["result"] = result
            require(not expected_timeout, "Finite idle wait returned successfully instead of timing out")
            require(expected_error_code is None, f"Operation succeeded instead of returning {expected_error_code}")
            entry["status"] = "passed"
            return result
        except self.transport.McpError as error:
            entry["error"] = str(error)
            details = error.error.get("structuredContent", error.error).get("error", {})
            if expected_timeout and isinstance(details, dict) and details.get("code") == "TIMEOUT":
                entry["status"] = "expected_timeout"
                return None
            if expected_error_code is not None and isinstance(details, dict) and details.get("code") == expected_error_code:
                entry["status"] = "expected_error"
                return None
            entry["status"] = "failed"
            raise
        except BaseException as error:
            entry["error"] = str(error)
            entry["status"] = "failed"
            raise
        finally:
            entry["elapsed_seconds"] = round(time.monotonic() - started, 3)
            self.save()

    def stopped(self):
        result = self.call("status")
        require(result["target_type"] == "kernel", f"Expected kernel target: {result}")
        require(result["architecture"] == "x64", f"Expected x64 guest: {result}")
        require(result["state"] == "stopped", f"Expected stopped guest: {result}")
        require(address(result["instruction_pointer"]) > 0, "No stopped instruction pointer")
        return result

    def registers(self):
        values = {entry["name"].lower(): entry["value"] for entry in self.call("get_registers")["registers"]}
        require("rip" in values and "rsp" in values, "x64 RIP/RSP registers missing")
        return values

    def events(self):
        result = self.call("poll_events")
        events = result if isinstance(result, list) else result["events"]
        require(not any("EventsDropped" in event for event in events), f"Lost debugger events: {events}")
        return events

    def quiet_running(self):
        status = self.call("status")
        require(status["state"] == "running", "Guest stopped during idle execution")
        require(status["instruction_pointer"] is None, "Running status exposed a stale instruction pointer")
        events = self.events()
        require(not any(any(kind in event for kind in ("Breakpoint", "Exception", "ExitProcess")) for event in events),
                f"Unexpected stop during idle execution: {events}")

    def timeout_recovery(self, operation, arguments):
        self.call(operation, arguments, expected_timeout=True)
        require(self.report["steps"][-1]["elapsed_seconds"] >= arguments["timeout_ms"] / 1000 * 0.8,
                "Execution returned before its requested timeout")
        self.stopped()
        last = self.call("last_event")
        require(last["event_type"] == 2 and last["details"]["code"] == 0x80000003,
                "Timeout recovery did not report the requested break exception")
        events = self.events()
        require(any(event.get("Exception", {}).get("code") == 0x80000003 for event in events),
                f"Timeout recovery did not produce a new break exception callback: {events}")
        require(not any("Breakpoint" in event for event in events), f"Unexpected breakpoint during recovery: {events}")
        require(all(event["Exception"]["code"] == 0x80000003 for event in events if "Exception" in event),
                f"Unrelated exception during timeout recovery: {events}")

    def attach(self):
        result = self.call("kernel_attach", {"connection": self.options.connection}, session=False)
        self.session = result["session_id"]
        self.stopped()

    def detach(self):
        self.call("detach")
        self.session = None
        require(not self.call("list_sessions", session=False)["sessions"], "Detached session remains registered")

    def configure_symbols(self):
        self.phase = "symbols"
        if self.options.symbols:
            self.call("symbols_path", {"path": self.options.symbols})
            self.call("symbols_reload", {"module": "nt"})

    def read_u64(self, pointer):
        data = self.call("read_memory", {"address": hex(pointer), "size": 8})["data"]
        require(len(data) == 8, "Kernel readiness pointer read was incomplete")
        return int.from_bytes(bytes(data), "little")

    def boot_snapshot(self, initial_process, process_head, fields):
        snapshot = {"ready": False}
        system = self.read_u64(initial_process)
        snapshot["system_process"] = hex(system)
        if system == 0:
            snapshot["reason"] = "System process pointer is not initialized"
            return snapshot
        pid = self.read_u64(system + fields["UniqueProcessId"]["offset"])
        require(pid == 4, f"Initial System process has unexpected PID {pid}")
        table = self.read_u64(system + fields["ObjectTable"]["offset"])
        snapshot["system_object_table"] = hex(table)
        if table == 0:
            snapshot["reason"] = "System handle table is not initialized"
            return snapshot
        current = self.read_u64(process_head)
        visited = set()
        system_link = system + fields["ActiveProcessLinks"]["offset"]
        while current not in (0, process_head, system_link):
            require(current not in visited, "Active process list has a cycle outside its head")
            require(len(visited) < 100000, "Active process list exceeded its traversal bound")
            visited.add(current)
            current = self.read_u64(current)
        if current != system_link:
            snapshot["reason"] = "System process is not in the active process list"
            return snapshot
        modules = self.call("list_modules")["modules"]
        kernel = next((item for item in modules if item["name"].lower() in ("nt", "ntoskrnl", "ntkrnlmp")), None)
        require(kernel is not None, "Kernel image absent during boot readiness probe")
        drivers = self.call("kernel_drivers")["drivers"]
        require(all(address(item["base_address"]) > 0 and item["size"] > 0 and item["name"] for item in drivers),
                "Invalid kernel driver record during boot readiness probe")
        handles = self.call("kernel_handles", {"pid": 4})["handles"]
        require(all(item["process_id"] == 4 and address(item["object"]) > 0 and item["object_type"]
                    and not item["object_type"].startswith("<invalid") for item in handles),
                "Invalid System handle record during boot readiness probe")
        snapshot.update(module_count=len(modules), driver_count=len(drivers), system_handle_count=len(handles))
        if not any(address(item["base_address"]) != address(kernel["base_address"]) for item in drivers):
            snapshot["reason"] = "No driver beyond the kernel image is loaded"
        elif not handles:
            snapshot["reason"] = "System handle table is empty"
        else:
            snapshot["ready"] = True
        return snapshot

    def settle_boot(self):
        self.phase = "boot_settle"
        roots = []
        for name in ("nt!PsInitialSystemProcess", "nt!PsActiveProcessHead"):
            symbols = self.call("lookup_symbol", {"symbol": name})["symbols"]
            require(len(symbols) == 1 and address(symbols[0]["address"]) > 0, f"Invalid boot readiness symbol: {name}")
            roots.append(address(symbols[0]["address"]))
        layout = self.call("resolve_type", {"type_name": "nt!_EPROCESS"})["types"]
        require(len(layout) == 1 and layout[0]["size"] > 0, "Invalid boot readiness EPROCESS layout")
        fields = {field["name"]: field for field in layout[0]["fields"]}
        for name in ("UniqueProcessId", "ObjectTable", "ActiveProcessLinks"):
            require(name in fields and 0 <= fields[name]["offset"] <= layout[0]["size"] - 8,
                    f"Invalid boot readiness EPROCESS field: {name}")
        self.report["boot_attempts"] = []
        while True:
            self.stopped()
            snapshot = self.boot_snapshot(*roots, fields)
            self.report["boot_attempts"].append(snapshot)
            self.save()
            if snapshot["ready"]:
                return
            require(time.monotonic() < self.deadline, f"Guest boot did not become ready: {snapshot}")
            self.events()
            self.call("resume")
            time.sleep(min(5, max(0, self.deadline - time.monotonic())))
            require(time.monotonic() < self.deadline, f"Guest boot did not become ready: {snapshot}")
            self.quiet_running()
            self.call("break")

    def inspect(self):
        self.phase = "inspection"
        state = self.stopped()
        registers = self.registers()
        require(int(registers["rip"].replace("`", ""), 16) == address(state["instruction_pointer"]),
                "Status instruction pointer differs from RIP")
        require(self.call("stack_trace", {"max_frames": 16})["frames"], "Empty kernel stack")
        modules = self.call("list_modules")["modules"]
        kernel = next((item for item in modules if item["name"].lower() in ("nt", "ntoskrnl", "ntkrnlmp")), None)
        require(kernel is not None, "Kernel image absent from module list")
        drivers = self.call("kernel_drivers")["drivers"]
        require(drivers, "Empty kernel driver list")
        require(any(address(item["base_address"]) == address(kernel["base_address"]) for item in drivers),
                "Kernel driver list and module list disagree on kernel base")
        require(all(address(item["base_address"]) > 0 and item["size"] > 0 and item["name"] for item in drivers),
                "Invalid kernel driver record")
        symbols = self.call("lookup_symbol", {"symbol": self.options.break_symbol})["symbols"]
        require(len(symbols) == 1, "Breakpoint symbol did not resolve uniquely")
        routine = address(symbols[0]["address"])
        require(address(kernel["base_address"]) <= routine < address(kernel["base_address"]) + kernel["size"],
                "Breakpoint routine lies outside the kernel image")
        self.call("lookup_symbol", {"symbol": "nt!PsActiveProcessHead"})
        layout = self.call("resolve_type", {"type_name": "nt!_EPROCESS"})["types"]
        require(len(layout) == 1 and layout[0]["size"] > 0, "Invalid EPROCESS type layout")
        fields = {field["name"]: field for field in layout[0]["fields"]}
        for name in ("ActiveProcessLinks", "UniqueProcessId", "ObjectTable"):
            require(name in fields and 0 <= fields[name]["offset"] < layout[0]["size"], f"Invalid EPROCESS field: {name}")
        for pointer in (address(state["instruction_pointer"]), routine):
            memory = self.call("read_memory", {"address": hex(pointer), "size": 32})["data"]
            require(len(memory) == 32, "Kernel memory read was incomplete")
            instructions = self.call("disassemble", {"address": hex(pointer), "count": 4})["instructions"]
            require(instructions and address(instructions[0]["address"]) == pointer, "Invalid kernel disassembly start")
            require(len(instructions) <= 4, "Kernel disassembly exceeded its instruction count")
            decoded = []
            for instruction in instructions:
                length = instruction["length"]
                require(1 <= length <= 15 and len(instruction["bytes"]) == length,
                        "Invalid x64 instruction length or byte count")
                require(address(instruction["address"]) == pointer + len(decoded),
                        "Kernel disassembly addresses are not contiguous")
                decoded.extend(instruction["bytes"])
            if len(decoded) > len(memory):
                remaining = len(decoded) - len(memory)
                tail = self.call("read_memory", {"address": hex(pointer + len(memory)), "size": remaining})["data"]
                require(len(tail) == remaining, "Kernel instruction tail read was incomplete")
                memory.extend(tail)
            require(decoded == memory[:len(decoded)], "Disassembly bytes differ from memory")
        handles = self.call("kernel_handles", {"pid": self.options.handle_pid})["handles"]
        require(handles, "Empty selected process kernel handle table")
        require(all(item["process_id"] == self.options.handle_pid and address(item["object"]) > 0 for item in handles),
                "Invalid handle owner or object address")
        require(all(item["object_type"] and not item["object_type"].startswith("<invalid") for item in handles),
                "Kernel handle object types could not be decoded")
        return routine

    def execution(self, routine):
        self.phase = "breakpoint_callback"
        require(not self.call("list_breakpoints")["breakpoints"], "Fresh session has pre-existing breakpoints")
        breakpoint = self.call("set_breakpoint", {"address": hex(routine)})
        identifier = breakpoint["id"]
        self.breakpoints.add(identifier)
        require(identifier in [item["id"] for item in self.call("list_breakpoints")["breakpoints"]],
                "Created breakpoint is missing")
        self.events()
        self.call("resume")
        self.call("wait", {"timeout_ms": self.options.event_timeout_ms})
        events = self.events()
        hits = [event["Breakpoint"] for event in events if "Breakpoint" in event]
        require(len(hits) == 1 and address(hits[0]["address"]) == routine, f"Expected one real kernel breakpoint callback: {events}")
        require(not any("Exception" in event for event in events), f"Unexpected exception before breakpoint: {events}")
        last = self.call("last_event")
        require(last["event_type"] == 1 and last["details"]["breakpoint_id"] == identifier,
                "Last kernel stop does not identify the created breakpoint")
        before = self.stopped()["instruction_pointer"]
        require(address(before) == routine, "Kernel RIP differs from breakpoint address")
        self.call("remove_breakpoint", {"id": identifier})
        self.breakpoints.remove(identifier)
        require(not self.call("list_breakpoints")["breakpoints"], "Breakpoint removal failed")
        self.phase = "bounded_step"
        instructions = self.call("disassemble", {"address": before, "count": 1})["instructions"]
        require(len(instructions) == 1, "Kernel step requires exactly one decoded instruction")
        instruction = instructions[0]
        require(address(instruction["address"]) == address(before)
                and 1 <= instruction["length"] <= 15 and len(instruction["bytes"]) == instruction["length"],
                "Kernel step instruction has an invalid address, length, or byte count")
        require(instruction["mnemonic"].lower() in {"mov", "lea", "push", "sub", "add", "xor", "nop"},
                "Kernel step fixture must start with an allowed linear prologue instruction")
        self.events()
        self.call("step", {"mode": "into", "timeout_ms": self.options.event_timeout_ms})
        require(address(self.stopped()["instruction_pointer"]) == address(before) + instruction["length"],
                "Kernel step did not reach the decoded fallthrough address")
        last = self.call("last_event")
        require(last["event_type"] == 0 or (last["event_type"] == 2 and last["details"]["code"] == 0x80000004),
                "Kernel step reported an unrelated last event")
        events = self.events()
        require(not any("Breakpoint" in event for event in events), f"Unexpected breakpoint during kernel step: {events}")
        require(all(event["Exception"]["code"] == 0x80000004 for event in events if "Exception" in event),
                f"Unrelated exception during kernel step: {events}")
        self.phase = "idle_break"
        self.events()
        self.call("resume")
        time.sleep(0.2)
        self.quiet_running()
        self.call("get_registers", expected_error_code="INVALID_ARGUMENT")
        self.call("last_event", expected_error_code="INVALID_ARGUMENT")
        self.quiet_running()
        self.call("break")
        self.stopped()
        self.phase = "finite_wait_recovery"
        self.events()
        self.call("resume")
        self.quiet_running()
        self.timeout_recovery("wait", {"timeout_ms": 250})
        self.phase = "native_timeout_recovery"
        symbols = self.call("lookup_symbol", {"symbol": "nt!NtShutdownSystem"})["symbols"]
        require(len(symbols) == 1 and address(symbols[0]["address"]) > 0, "Native timeout fixture did not resolve")
        self.events()
        self.timeout_recovery("run_until", {"address": symbols[0]["address"], "timeout_ms": 250})
        require(not self.call("list_breakpoints")["breakpoints"], "Timed-out run-until left a breakpoint installed")
        self.phase = "conditional_timeout_recovery"
        rejected = self.call("breakpoint_create", {
            "address": hex(routine), "one_shot": True,
            "condition": {"register": "rip", "equals": hex(routine + 1)},
        })["id"]
        self.breakpoints.add(rejected)
        self.events()
        self.call("resume")
        self.timeout_recovery("wait", {"timeout_ms": 250})
        require(rejected in [item["id"] for item in self.call("list_breakpoints")["breakpoints"]],
                "Conditional one-shot breakpoint disappeared after rejected hits")
        self.call("remove_breakpoint", {"id": rejected})
        self.breakpoints.remove(rejected)

    def run(self):
        self.client = self.transport.McpClient(protocol=self.options.protocol, startup=False)
        if self.options.protocol == self.transport.LEGACY_PROTOCOL:
            result = self.request("initialize", {
                "protocolVersion": self.options.protocol, "capabilities": {},
                "clientInfo": {"name": "umbra-kernel-validation", "version": "1"},
            })
            require(result["protocolVersion"] == self.options.protocol, "Legacy protocol negotiation failed")
            self.client.notify("notifications/initialized", {})
        else:
            self.request("server/discover", {})
        self.phase = "attach"
        self.attach()
        self.configure_symbols()
        self.settle_boot()
        self.execution(self.inspect())
        self.phase = "detach"
        self.call("resume")
        self.detach()
        self.phase = "reattach_liveness"
        self.attach()
        self.registers()
        require(self.call("stack_trace", {"max_frames": 4})["frames"], "Guest stack unavailable after reattach")
        require(not self.call("list_breakpoints")["breakpoints"], "Breakpoint survived detach/reattach")
        self.call("resume")
        self.detach()

    def cleanup(self):
        self.phase = "cleanup"
        self.deadline = time.monotonic() + 25
        errors = []
        if self.client is not None and self.session is not None:
            try:
                self.call("break")
                for identifier in list(self.breakpoints):
                    self.call("remove_breakpoint", {"id": identifier})
                    self.breakpoints.remove(identifier)
                self.call("resume")
            except BaseException as error:
                errors.append(str(error))
            try:
                self.detach()
            except BaseException as error:
                errors.append(str(error))
        if self.client is not None:
            try:
                self.client.close()
                require(not self.client.force_killed, "Umbra required forced termination")
                require(self.client.process.returncode == 0, f"Umbra exit code: {self.client.process.returncode}")
            except BaseException as error:
                errors.append(str(error))
            self.report["stderr_tail"] = list(self.client.stderr)
        self.report["cleanup_errors"] = errors
        if errors:
            self.report["status"] = "failed"


def positive_seconds(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return number


def main():
    parser = argparse.ArgumentParser(description="Validate Umbra against an explicitly supplied, disposable x64 kernel guest.")
    parser.add_argument("--connection", required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--protocol", choices=("2026-07-28", "2025-11-25"), default="2026-07-28")
    parser.add_argument("--symbols")
    parser.add_argument("--break-symbol", default="nt!KeClockInterruptNotify")
    parser.add_argument("--handle-pid", type=int, default=4)
    parser.add_argument("--call-timeout", type=positive_seconds, default=60)
    parser.add_argument("--lifecycle-timeout", type=positive_seconds, default=300)
    parser.add_argument("--event-timeout-ms", type=int, default=10000)
    options = parser.parse_args()
    options.report = options.report.resolve()
    if options.report.is_relative_to(ROOT):
        parser.error("--report must be outside the repository")
    if not options.connection.strip() or options.connection.strip().lower() == "local":
        parser.error("--connection must select an isolated guest; local kernel attachment is forbidden")
    if not options.break_symbol.startswith("nt!"):
        parser.error("--break-symbol must name an nt! kernel routine")
    if not 1 <= options.event_timeout_ms <= 30000 or options.handle_pid <= 0:
        parser.error("event timeout must be 1..30000 ms and handle PID must be positive")
    if options.call_timeout <= options.event_timeout_ms / 1000 + 2:
        parser.error("--call-timeout must exceed the event timeout by more than two seconds")
    if options.exe:
        os.environ["UMBRA_EXE"] = str(options.exe.resolve())
    options.report.parent.mkdir(parents=True, exist_ok=True)
    import test_native_mcp as transport
    validation = KernelValidation(options, transport)
    try:
        validation.run()
        validation.report["status"] = "passed"
    except BaseException as error:
        validation.report.update(status="failed", failed_phase=validation.phase, error=str(error))
        if validation.report["steps"]:
            validation.report["failed_step"] = len(validation.report["steps"])
            validation.report["failed_operation"] = validation.report["steps"][-1]["operation"]
    finally:
        validation.cleanup()
        validation.report["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        validation.save()
    print(json.dumps({"status": validation.report["status"], "report": str(options.report)}))
    return 0 if validation.report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
