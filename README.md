![Umbra — a modular Windows debugging platform](https://raw.githubusercontent.com/RestrictedWTF/umbra/6bf92ce944556041db9a18daaee0a34c6b50e24c/banner.png)

<p align="center">
  <strong>Windows x64 · Rust · Model Context Protocol · stdio</strong><br>
  <a href="#quick-start">Quick start</a> ·
  <a href="#first-request">First request</a> ·
  <a href="#catalogue">Catalogue</a> ·
  <a href="#complete-tool-list">Tool list</a> ·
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

Start with these three MCP tools. A lookup that resolves to one operation returns its argument schema and dispatcher.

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

## Complete tool list

### MCP tools

The server advertises **13 MCP tools** through `tools/list`. The first three give clients access to the entire catalogue. The other ten support clients that use the original interfaces.

| Interface | MCP tool names |
| --- | --- |
| Catalogue | `umbra_help`, `umbra_read`, `umbra_call` |
| Native debugging | `native_help`, `native_call` |
| Event Tracing for Windows | `etw_start`, `etw_events`, `etw_stop` |
| Time Travel Debugging | `ttd_open`, `ttd_seek`, `ttd_close` |
| PDB symbols | `pdb_list_types`, `pdb_resolve_type` |

### Catalogue tools

Umbra groups **444 operations** into **56 tools** across **13 categories**. Combine a category and tool name to get the tool ID. For example, `static` and `binary` form `static.binary`. An operation adds one more part, as in `static.binary.inspect`.

| Category | Tools | Operations |
| --- | --- | ---: |
| `native` | `dbgeng`, `gdb`, `lldb`, `x64dbg` | 159 |
| `static` | `binary`, `binja`, `binwalk`, `capa`, `capstone`, `die`, `floss`, `ghidra`, `iced`, `ida`, `ilspy`, `lief`, `nativeaot`, `pefile`, `yara`, `yaxpeax`, `zydis` | 115 |
| `symbols` | `dia`, `llvm_pdb`, `pdb` | 15 |
| `instrumentation` | `dynamorio`, `etw`, `frida`, `procmon`, `qbdi` | 32 |
| `replay` | `ttd` | 3 |
| `unity` | `assetripper`, `cpp2il`, `il2cpp`, `il2cpp_dumper_rs`, `il2cppdumper` | 25 |
| `android` | `apktool`, `jadx` | 8 |
| `comparison` | `bindiff`, `binexport`, `diaphora` | 9 |
| `emulation` | `angr`, `qiling`, `speakeasy`, `triton`, `unicorn` | 22 |
| `forensics` | `memprocfs`, `volatility` | 9 |
| `network` | `mitmproxy`, `tshark` | 14 |
| `fuzzing` | `aflpp`, `cape`, `winafl` | 17 |
| `solver` | `algebra`, `mba`, `sat`, `smt` | 16 |

<details>
<summary><strong>All 56 tool IDs, descriptions and operation counts</strong></summary>

The Read and Call columns count operations routed through `umbra_read` and `umbra_call`, respectively. The catalogue lists integrations even when their optional runtimes are missing.

| Tool ID | What it covers | Read | Call |
| --- | --- | ---: | ---: |
| `native.dbgeng` | Windows debugging with Microsoft DbgEng | 19 | 28 |
| `native.gdb` | GDB sessions through the machine interface | 14 | 25 |
| `native.lldb` | LLDB sessions through the Debug Adapter Protocol | 14 | 24 |
| `native.x64dbg` | Headless x64dbg sessions | 14 | 21 |
| `static.binary` | PE, ELF and Mach-O headers, sections, imports, exports and hashes | 8 | 0 |
| `static.binja` | Binary Ninja analysis, intermediate languages and cross-references | 11 | 5 |
| `static.binwalk` | Binwalk file signatures and embedded container contents | 1 | 1 |
| `static.capa` | FLARE capa capability reports | 1 | 0 |
| `static.capstone` | Capstone disassembly across multiple CPU architectures | 2 | 0 |
| `static.die` | Detect It Easy compiler, linker and file format identification | 2 | 0 |
| `static.floss` | FLARE FLOSS string extraction | 1 | 0 |
| `static.ghidra` | Ghidra projects, decompiled C and cross-references | 11 | 5 |
| `static.iced` | x86 instruction semantics, flags and register usage | 3 | 0 |
| `static.ida` | IDA databases, disassembly, decompilation and annotations | 28 | 9 |
| `static.ilspy` | Managed .NET metadata, C# and IL with ILSpy | 3 | 0 |
| `static.lief` | LIEF binary metadata, symbols and file editing | 2 | 1 |
| `static.nativeaot` | .NET NativeAOT types, method signatures and string literals | 10 | 4 |
| `static.pefile` | Windows PE resources, version data and debug directories | 2 | 0 |
| `static.yara` | YARA-X rule matching | 1 | 0 |
| `static.yaxpeax` | x86 instruction decoding and operand information | 2 | 0 |
| `static.zydis` | Embedded x86 and x64 disassembly from bytes or sections | 2 | 0 |
| `symbols.dia` | Microsoft DIA symbol lookup and source locations | 5 | 0 |
| `symbols.llvm_pdb` | LLVM PDB streams, class layouts and padding | 3 | 1 |
| `symbols.pdb` | Built-in PDB modules, symbols and types | 6 | 0 |
| `instrumentation.dynamorio` | DynamoRIO instrumentation sessions | 1 | 3 |
| `instrumentation.etw` | Event Tracing for Windows providers and events | 1 | 3 |
| `instrumentation.frida` | Frida sessions and event streams | 6 | 8 |
| `instrumentation.procmon` | Process Monitor traces and event logs | 2 | 4 |
| `instrumentation.qbdi` | QBDI instruction tracing | 1 | 3 |
| `replay.ttd` | Time Travel Debugging trace navigation | 0 | 3 |
| `unity.assetripper` | Unity bundle inspection and AssetRipper exports | 2 | 1 |
| `unity.cpp2il` | Cpp2IL output and metadata headers | 2 | 1 |
| `unity.il2cpp` | Built-in IL2CPP assembly, type, method and literal queries | 9 | 4 |
| `unity.il2cpp_dumper_rs` | Rust il2cpp-dumper-rs output and queries | 2 | 1 |
| `unity.il2cppdumper` | Il2CppDumper output and queries | 2 | 1 |
| `android.apktool` | Apktool resources, manifests and APK builds | 2 | 2 |
| `android.jadx` | JADX source views and APK, DEX and JAR inspection | 3 | 1 |
| `comparison.bindiff` | BinDiff function and basic block comparisons | 2 | 1 |
| `comparison.binexport` | BinExport2 files, call graphs and control-flow graphs | 2 | 1 |
| `comparison.diaphora` | Diaphora database comparisons and results | 1 | 2 |
| `emulation.angr` | angr program analysis | 3 | 0 |
| `emulation.qiling` | Qiling application emulation | 2 | 0 |
| `emulation.speakeasy` | Speakeasy Windows emulation | 2 | 0 |
| `emulation.triton` | Triton instruction analysis | 2 | 0 |
| `emulation.unicorn` | Unicorn CPU emulation sessions | 3 | 10 |
| `forensics.memprocfs` | MemProcFS memory images, processes and modules | 6 | 0 |
| `forensics.volatility` | Volatility 3 memory image reports | 3 | 0 |
| `network.mitmproxy` | mitmproxy HTTP flows and HAR files | 4 | 3 |
| `network.tshark` | TShark packet captures and streams | 5 | 2 |
| `fuzzing.aflpp` | AFL++ integration | 2 | 3 |
| `fuzzing.cape` | CAPE sandbox reports | 5 | 2 |
| `fuzzing.winafl` | WinAFL integration | 2 | 3 |
| `solver.algebra` | Linear algebra, polynomial and number theory operations | 6 | 0 |
| `solver.mba` | Mixed Boolean-arithmetic expressions | 3 | 0 |
| `solver.sat` | SAT, MaxSAT and constraint programming | 4 | 0 |
| `solver.smt` | SMT constraints and optimization | 3 | 0 |
| **Total** | **444 operations** | **258** | **186** |

</details>

To check your installed version, call `umbra_help` with `{"limit":60}`. If `next_offset` is present and non-null, pass it as `offset` on the next call. Use `{"tool":"static.binary"}` to list that tool’s operations.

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
