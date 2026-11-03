![Umbra](banner.png)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-4c566a" alt="License: MIT"></a>
  <a href="https://doc.rust-lang.org/edition-guide/rust-2021/index.html"><img src="https://img.shields.io/badge/Rust-2021-4c566a?logo=rust&amp;logoColor=white" alt="Rust 2021"></a>
</p>

Umbra exposes Windows debugging through a Rust MCP server.
MCP means Model Context Protocol.
The server wraps Microsoft's `dbgeng` engine and returns structured JSON.

## Features

- The server manages debugging sessions for processes, dumps, and kernel targets.
- Clients can break, resume, step, and manage breakpoints.
- Clients can read memory, write memory, inspect registers, and inspect stacks.
- Clients can list modules, processes, and threads.
- Clients can resolve symbols and type layouts.
- The disassembler decodes x86 and x64 instructions through Zydis.
- The ETW module records provider events.
- The PDB tools inspect local type information without a debugging session.
- The experimental TTD module opens and seeks recorded traces.

## Build

The build requires Windows, Rust, and Debugging Tools for Windows.
The runtime must be able to load `dbgeng.dll`.

```powershell
cargo build --locked -p umbra --release
```

Cargo writes the server to `target/release/umbra.exe`.
The Zydis dependency also requires CMake and a C++ toolchain.

If CMake cannot select a generator, set the installed Visual Studio generator explicitly.
This example uses Visual Studio 2022:

```powershell
$env:CMAKE_GENERATOR = "Visual Studio 17 2022"
cargo build --locked -p umbra --release
```

## MCP configuration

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

## Tools

The [server router](crates/umbra/src/server.rs) declares the tool interface.

| Area | Tools |
| --- | --- |
| Sessions | `debug_attach`, `debug_detach`, `session_list` |
| Execution | `debug_break`, `debug_resume`, `debug_step` |
| Memory and registers | `debug_read_memory`, `debug_write_memory`, `debug_get_registers` |
| Target inspection | `debug_stack_trace`, `debug_list_modules`, `debug_list_processes`, `debug_list_threads` |
| Symbols and types | `symbols_lookup`, `debug_resolve_type`, `pdb_resolve_type`, `pdb_list_types` |
| Disassembly | `debug_disassemble` |
| Breakpoints | `debug_set_breakpoint`, `debug_remove_breakpoint`, `debug_list_breakpoints` |
| Events | `debug_poll_events` |
| Kernel inspection | `kernel_list_drivers`, `kernel_list_handles` |
| Debugger commands | `extensions_invoke` |
| ETW | `etw_start`, `etw_stop`, `etw_events` |
| TTD | `ttd_open`, `ttd_seek`, `ttd_close` |

Responses encode addresses as hexadecimal strings with a `0x` prefix.
Address inputs accept hexadecimal strings, decimal strings, or numbers.

## Symbols

Set `_NT_SYMBOL_PATH` before starting the server:

```powershell
$env:_NT_SYMBOL_PATH = "cache*C:\sym;SRV*https://msdl.microsoft.com/download/symbols"
.\target\release\umbra.exe
```

The server also provides a Microsoft symbol server fallback.
The PDB tools accept a local PDB path for offline type inspection.

## Command restrictions

The [`common` validation module](crates/common/src/validation.rs) checks commands sent through `extensions_invoke`.
The validator rejects command chaining, scripting, redirection, and alias definitions.
It uses an allowlist for debugger dot commands.

The MCP interface does not expose extension DLL loading.
It rejects host execution and file-writing debugger commands.
The dedicated memory-write tool can still modify the target.

## Scope

- The disassembler supports x86 and x64 targets.
- The debugger returns floating-point and vector registers as raw bytes.
- The debugger uses ANSI engine entry points for paths and symbols.
- The debugger event channel can drop events when its 4096 slots fill.
- Clients must poll `debug_poll_events` for debugger events.
- Umbra permits one active ETW trace across its debugging sessions.
- The kernel driver and handle tools still require live-kernel validation.
- The TTD bindings depend on a specific `TTDReplay.dll` build.
- The TTD tools still require verification against a recorded trace.
- Thread enumeration reports an unknown thread state and omits start address and priority.

## Checks

```powershell
cargo test --locked --workspace
```

## Workspace

| Crate | Responsibility |
| --- | --- |
| [`common`](crates/common) | Defines errors and validates inputs. |
| [`models`](crates/models) | Defines response types and schemas. |
| [`dbgeng`](crates/dbgeng) | Wraps the debugger COM interfaces. |
| [`debugger`](crates/debugger) | Manages sessions and target operations. |
| [`disassembler`](crates/disassembler) | Decodes instructions. |
| [`extensions`](crates/extensions) | Captures debugger command output and events. |
| [`etw`](crates/etw) | Manages ETW recording. |
| [`symbols`](crates/symbols) | Reads PDB type information. |
| [`ttd`](crates/ttd) | Wraps the TTD replay interface. |
| [`umbra`](crates/umbra) | Implements the MCP server. |

## License

The [MIT license](LICENSE) covers this project.
