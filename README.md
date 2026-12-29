![Umbra — a modular Windows debugging platform](https://raw.githubusercontent.com/RestrictedWTF/umbra/6bf92ce944556041db9a18daaee0a34c6b50e24c/banner.png)

<p align="center">
  <strong>Windows x64 · Rust · Model Context Protocol · stdio</strong><br>
  <a href="#quick-start">Quick start</a> ·
  <a href="#first-request">First request</a> ·
  <a href="#catalogue">Catalogue</a> ·
  <a href="#development">Development</a>
</p>

# Umbra

Umbra is a local MCP server for debugging and binary analysis. An MCP client can inspect a build, look up symbols, browse managed metadata and work with a debugger through the same structured interface. The server runs headlessly and returns JSON.

Try asking your client, “Inspect my local build of Umbra. What file format is it, how many sections does it have, and what is its SHA-256 digest?” The example below walks through the same request using the built-in file reader. It needs no debugger session or external analysis software.

## Quick start

Use Windows x64 with the stable Rust MSVC toolchain, CMake, and Visual Studio Build Tools with **Desktop development with C++** and a Windows SDK. Run these commands in a Developer PowerShell.

```powershell
git clone https://github.com/RestrictedWTF/umbra.git C:\src\umbra
Set-Location C:\src\umbra
cargo build --release --locked -p umbra
```

The server is at `target\release\umbra.exe`. Configure your MCP client to launch it with no arguments over standard input and output. For clients that use `mcpServers`, merge this entry into the existing configuration.

```json
{
  "mcpServers": {
    "umbra": {
      "command": "C:\\src\\umbra\\target\\release\\umbra.exe"
    }
  }
}
```

Adjust the absolute path if you cloned elsewhere. Reconnect the client and look for `umbra_help`. A server launched directly in a terminal waits for MCP requests. Diagnostic logs go to stderr.

## First request

These are MCP tool arguments. The client handles the protocol envelopes.

**1. Look up the operation.** Call `umbra_help` with the exact ID to get its argument schema, dispatcher, effects and prerequisites.

```json
{ "id": "static.binary.inspect" }
```

**2. Inspect your build.** Call `umbra_read` with the same ID and the path to the file.

```json
{
  "id": "static.binary.inspect",
  "arguments": {
    "path": "C:/src/umbra/target/release/umbra.exe"
  }
}
```

For a Windows x64 build, expect `format` to be `pe32+`, `counts.sections` to be positive and `sha256` to contain 64 hexadecimal characters. You can verify the digest independently in PowerShell.

```powershell
Get-FileHash .\target\release\umbra.exe -Algorithm SHA256
```

## Catalogue

The client only needs three tool names. Umbra returns the detailed schema when the client selects an operation.

| Tool | Purpose |
| --- | --- |
| `umbra_help` | Browse categories, search operations and retrieve an exact schema. |
| `umbra_read` | Run an operation marked read-only by the catalogue. |
| `umbra_call` | Run a lifecycle or state-changing operation, including opening and closing a session. |

Try these calls to `umbra_help`.

| Arguments | What you get |
| --- | --- |
| `{}` | Categories and the first page of tools |
| `{"category":"symbols"}` | Symbol readers and their operation counts |
| `{"query":"sections"}` | Operations matching a term across backends |
| `{"tool":"unity.il2cpp","offset":0,"limit":10}` | A page of Unity metadata operations |
| `{"id":"static.nativeaot.types"}` | The schema for browsing NativeAOT types |

Use the returned `dispatcher` and fully qualified `id`. Keep the same server process alive for related calls. A session ID belongs to the process that opened it, and becomes invalid after a restart.

## What can I work with?

| Area | Examples | Requirements |
| --- | --- | --- |
| Binary files | PE, ELF and Mach-O headers, sections, imports and exports | Built in |
| Managed metadata | NativeAOT types and methods, Unity IL2CPP types and literals | Built in. IL2CPP uses a matching binary and metadata file |
| Symbols | PDB modules, types and source information | Built-in reader, with optional LLVM and DIA integrations |
| Native debugging | Processes, crash dumps, threads and stacks | A supported debugger runtime such as DbgEng |
| Tracing and replay | ETW events and Time Travel Debugging recordings | Windows facilities or a compatible replay runtime |
| Other integrations | Android packages, binary comparison, emulation and memory forensics | Check the selected operation’s prerequisites |

Each integration has its own dependencies. Install only the runtimes you plan to use. For DbgEng, install Debugging Tools for Windows and set `UMBRA_DBGENG_DIR` if the runtime is outside its usual location. External tools and SDKs are distributed separately.

> [!IMPORTANT]
> Umbra runs with the permissions of its local process. Use a trusted MCP client, review the advertised effects before approving calls and work only on files and systems you are authorized to inspect.

## Development

The [server](crates/umbra/src/main.rs) owns the stdio lifecycle. The [catalogue](crates/umbra/src/catalogue.rs) connects tool schemas to the backend crates. The [integration tests](crates/umbra/tests) exercise the protocol through a real server process.

```powershell
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

The transport uses `rmcp` 3.9.0. Umbra supports MCP `2026-07-28` and the legacy `2025-11-25` initialization flow. The Python integration tests can use `UMBRA_EXE` to select a built server. Some integration tests require separately installed software.

## License

Umbra is available under the [MIT license](LICENSE). The optional x64dbg host has [additional upstream notices](crates/native-backends/host/x64dbg/NOTICE.md).
