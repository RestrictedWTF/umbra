![Umbra](banner.png)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-4c566a" alt="License: MIT"></a>
  <a href="https://doc.rust-lang.org/edition-guide/rust-2021/index.html"><img src="https://img.shields.io/badge/Rust-2021-4c566a?logo=rust&amp;logoColor=white" alt="Rust 2021"></a>
</p>

Umbra exposes native debugging and static binary analysis through a Rust MCP server.
MCP means Model Context Protocol.
The server wraps Microsoft's `dbgeng` engine and returns structured JSON.
Owned GDB, LLDB, and x64dbg headless worker integrations extend the native category, and an isolated `idalib` host (`static.ida`) plus embedded Zydis (`static.zydis`) populate the static category.
Workspace compilation, unit/catalogue tests, global MCP workflow tests (mock host + live IDA Pro 9.4 `idalib.dll` + Hex-Rays), user-mode MCP matrix, QEMU Win10 kernel matrix, Windows/Linux GDB checks, Windows LLVM 23.1.6 LLDB checks, and pinned `x64dbg` host checks pass.

## Features

- The server manages debugging sessions for processes, dumps, and kernel targets.
- Clients can launch, attach, restart, interrupt, resume, and step targets.
- Clients can set software breakpoints and hardware watchpoints.
- Clients can read, write, search, query, and export memory.
- Clients can read and write registers, select threads, and inspect stacks.
- Clients can list modules, processes, and threads.
- Clients can manage symbols, resolve type layouts, and write target dumps.
- Agents discover native operations and argument schemas on demand.
- The disassembler decodes x86 and x64 instructions through Zydis.
- The ETW module records provider events.
- The PDB tools inspect local type information without a debugging session.
- The experimental TTD module opens and seeks recorded traces.

## Build

The build requires Windows, Rust 1.88 or later, CMake, and a C++ toolchain.
Debugging sessions require a usable DbgEng runtime, such as Debugging Tools for Windows.
Set `UMBRA_DBGENG_DIR` to an absolute Debugging Tools directory to select a specific runtime.
Otherwise, Umbra checks its executable directory, the standard Windows Kits directory, then the Windows system engine.
The engine loads when a session opens. Catalogue discovery works without it.

GDB and LLDB sessions require their own debugger executables.
x64dbg sessions require Umbra's owned headless host and its matching prepared runtime; GUI executables are not accepted.
IDA (`static.ida`) sessions require Umbra's isolated `umbra-ida-host.exe` (`crates/static-backends/host/ida`) and a licensed IDA Pro 9.4 runtime (`IDADIR` or user `ida-config.json`).

```powershell
cargo build --locked -p umbra --release
```

Cargo writes the server to `target/release/umbra.exe`.
The Zydis dependency uses CMake and the C++ toolchain.

If CMake cannot select a generator, set the installed Visual Studio generator explicitly.
This example uses Visual Studio 2022:

```powershell
$env:CMAKE_GENERATOR = "Visual Studio 17 2022"
cargo build --locked -p umbra --release
```

## MCP configuration

Umbra uses the official Rust SDK, pinned to `rmcp 3.9.0`.
It supports MCP `2026-07-28` over stdio and keeps the `2025-11-25` initialize handshake for older clients.
Modern clients send protocol version and capabilities in each request's `_meta`.
They can call `server/discover` before using tools, or call a tool directly.

Configure an MCP client to start the server over standard input and standard output.
Clients that use an `mcpServers` configuration can use this entry:

```json
{
  "mcpServers": {
    "umbra": {
      "command": "C:\\path\\to\\umbra.exe"
    }
  }
}
```

Use the absolute path to your executable.
The client must keep the same server process open across related tool calls.
A session identifier belongs to that server process.
Debugger session IDs are application handles. They are independent of protocol initialization.

## Tools

The [server router](crates/umbra/src/server.rs) advertises the global three-tool catalogue interface alongside preserved compatibility tools (`13` tools total).

| Area | Tools |
| --- | --- |
| Global catalogue (default) | `umbra_help`, `umbra_read`, `umbra_call` |
| Compatibility aliases | `native_help`, `native_call`, `etw_start`, `etw_stop`, `etw_events`, `ttd_open`, `ttd_seek`, `ttd_close`, `pdb_resolve_type`, `pdb_list_types` |

Use `umbra_help` with no arguments to list categories (`native`, `static`, `instrumentation`, `replay`, `symbols`) and tools.
Browse with `{"category":"static"}` or `{"tool":"ida"}`, search globally with `{"query":"strings"}`, and retrieve full schemas only on exact ID lookup such as `{"id":"static.ida.strings"}`.
Ambiguous short names such as `{"operation":"read_memory"}` return qualified candidates.

Execute read-only operations with `umbra_read` and mutating, execution, lifecycle, or scripting operations (`execute_python`, `rename`, `set_comment`, `open_database`, `save_database`, `close_database`) with `umbra_call`.
Execution requires canonical `<category>.<tool>.<operation>` identifiers; calling a mutating operation through `umbra_read` fails before reaching the backend handler and identifies `umbra_call`.

`static.ida.open_database` spawns an isolated `umbra-ida-host.exe` process (`UMBRA_IDA_HOST`, sibling executable, or `C:\Dev\umbra-ida-runtime\umbra-ida-host.exe`) against licensed IDA (`IDADIR` or `ida-config.json`) and returns `session_id` (also mirrored as `database_id`).
Pass that `session_id` to subsequent `static.ida.*` calls; `save_database` flushes changes without closing, and `close_database` defaults to `save: false` unless explicitly requested.
Set `UMBRA_IDA_DISABLE_PYTHON=1` or `disable_python: true` to block `execute_python` while keeping typed `static.ida` inspection and annotation operations working.

Legacy clients can still call `native_help` (`dbgeng`, `gdb`, `lldb`, `x64dbg`) and `native_call`, plus the flat ETW, TTD, and offline PDB tools with their original names and schemas.
The initial tool list does not include per-operation schemas.

| Backend | Runtime selection |
| --- | --- |
| DbgEng | `UMBRA_DBGENG_DIR` selects the runtime directory. |
| GDB | `UMBRA_GDB` selects the GDB executable. |
| LLDB | `UMBRA_LLDB_DAP` selects the `lldb-dap` executable. |
| x64dbg | `UMBRA_X64DBG_HOST` selects the owned `umbra-x64dbg-host.exe`. |
| IDA (`static.ida`) | `UMBRA_IDA_HOST` selects `umbra-ida-host.exe`; `IDADIR` selects IDA Pro 9.4; `UMBRA_IDA_DISABLE_PYTHON=1` disables `execute_python`. |

For new worker sessions, the `executable` argument can override the worker path with an absolute path.
Their launch operation uses `program` and an `args` array.
DbgEng retains its existing `command_line` launch argument.

For example, pass this object to `native_call` to attach to a process:

```json
{
  "tool": "dbgeng",
  "operation": "attach",
  "arguments": { "pid": 1234 }
}
```

Use the returned `session_id` for target operations.
Replace the example PID with the actual process ID.
Native operations cover lifecycle, execution, breakpoints, exceptions, memory, registers, symbols, dumps, and kernel inspection.
Discovery (`umbra_help` and `native_help`) keeps detailed schemas deferred until requested by operation name or canonical ID.
The former flat `debug_*` tool names are no longer accepted.

Responses encode addresses as hexadecimal strings with a `0x` prefix.
Address inputs accept hexadecimal strings, decimal strings, or numbers.
Native tool failures set `isError` and return an error code and message.
Protocol output uses stdout. Diagnostics use stderr.

## Symbols

Set `_NT_SYMBOL_PATH` before starting the server:

```powershell
$env:_NT_SYMBOL_PATH = "cache*C:\sym;SRV*https://msdl.microsoft.com/download/symbols"
.\target\release\umbra.exe
```

The server also provides a Microsoft symbol server fallback.
The PDB tools accept a local PDB path for offline type inspection.

## Command restrictions

The [`common` validation module](crates/common/src/validation.rs) checks the native `command` operation.
The validator rejects command chaining, scripting, redirection, and alias definitions.
It uses an allowlist for inspection commands.

The command operation rejects bang commands, including extension DLL loading.
It rejects host execution and file-writing debugger commands.
The dedicated memory-write tool can still modify the target.

## Scope

All four native backends (`dbgeng` user-mode and QEMU Win10 kernel, Windows/Linux `gdb`, Windows LLVM 23.1.6 `lldb`, and pinned `x64dbg`) plus `static.ida` (`IDA Professional 9.4`) have passed live verification.

- The disassembler supports x86 and x64 targets.
- The debugger returns floating-point and vector registers as raw bytes.
- Launch, dump paths, symbol paths, symbol reload, and address-to-symbol lookup use Unicode engine entry points.
- The debugger event channel can drop events when its 4096 slots fill. It reports losses through `EventsDropped` records.
- Clients must use the native `poll_events` operation for debugger events.
- The ETW buffer can still drop events without a loss record.
- Umbra permits one active ETW trace across its debugging sessions.
- The kernel driver and handle tools still require live-kernel validation.
- The TTD bindings depend on a specific `TTDReplay.dll` build.
- The TTD tools still require verification against a recorded trace.
- Thread enumeration reports an unknown thread state and omits start address and priority.

## Checks

```powershell
cargo test --locked --workspace
python -m unittest discover -s crates/umbra/tests -p 'test_*.py' -v
```

Set `UMBRA_EXE` when testing an executable outside `target/debug/umbra.exe`, and `UMBRA_TEST_PROTOCOL=2025-11-25` to test the legacy MCP initialize handshake.

## Workspace

| Crate | Responsibility |
| --- | --- |
| [`common`](crates/common) | Defines errors and validates inputs. |
| [`models`](crates/models) | Defines response types and schemas. |
| [`dbgeng`](crates/dbgeng) | Wraps the debugger COM interfaces. |
| [`debugger`](crates/debugger) | Manages sessions and target operations. |
| [`native-backends`](crates/native-backends) | Owns headless GDB, LLDB, and x64dbg workers and their sessions. |
| [`static-backends`](crates/static-backends) | Owns headless IDA workers, IDAPython offline reference, and static database sessions. |
| [`disassembler`](crates/disassembler) | Decodes instructions. |
| [`extensions`](crates/extensions) | Captures debugger command output and events. |
| [`etw`](crates/etw) | Manages ETW recording. |
| [`symbols`](crates/symbols) | Reads PDB type information. |
| [`ttd`](crates/ttd) | Wraps the TTD replay interface. |
| [`umbra`](crates/umbra) | Implements the MCP server. |

## License

The [MIT license](LICENSE) covers this project.
