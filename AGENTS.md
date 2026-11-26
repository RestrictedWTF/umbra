# Umbra agent instructions

## Scope

Umbra exposes native debugging and static binary analysis through an MCP server backed by DbgEng, owned GDB/LLDB/x64dbg workers, embedded Zydis, and an isolated `idalib` worker host (`static.ida`).
Read [README.md](README.md) for setup, supported tools, runtime environment overrides, and current limitations.
Every backend must operate headlessly without a GUI, desktop session, or manual dialog.

## Repository map

| Path | Responsibility |
| --- | --- |
| [crates/umbra](crates/umbra) | Global MCP catalogue (`umbra_help`, `umbra_read`, `umbra_call`), compatibility surface, session routing, and server startup. |
| [crates/debugger](crates/debugger) | DbgEng debug sessions, execution watchdog, and target operations. |
| [crates/dbgeng](crates/dbgeng) | Debugger COM interfaces. |
| [crates/native-backends](crates/native-backends) | Owned headless GDB, LLDB, x64dbg workers, and standalone x64dbg bridge host. |
| [crates/static-backends](crates/static-backends) | Owned headless IDA (`static.ida`) client, session manager, offline IDAPython reference, and standalone `idalib` host. |
| [crates/common](crates/common) | Errors and input validation. |
| [crates/models](crates/models) | Response types and schemas. |
| [crates/disassembler](crates/disassembler) | Zydis instruction decoding. |
| [crates/extensions](crates/extensions) | Debugger command output and events. |
| [crates/etw](crates/etw) | ETW trace ownership and event collection. |
| [crates/symbols](crates/symbols) | Local PDB inspection. |
| [crates/ttd](crates/ttd) | Experimental TTD replay bindings. |

## Implementation rules

- Keep code free of comments. Put agent/caller descriptions in MCP schema/metadata attributes.
- Enforce `umbra_read` admission checks and canonical IDs before backend execution; keep scripting (`execute_python`) and mutations on `umbra_call`.
- Never execute GUI debugger or IDA binaries (`x64dbg`, `ida`, `idat`); use only owned headless worker executables.
- Keep debugger COM work on each session's dedicated engine thread rather than arbitrary Tokio workers.
- Preserve session and trace cleanup on client disconnect and process shutdown, and default `static.ida` `close_database` `save` to `false`.
- Keep wire addresses as hexadecimal strings with a `0x` prefix.
- Preserve command validation in [validation.rs](crates/common/src/validation.rs); reject host execution, chaining, redirection, and extension DLL loading.
- Pin the MCP SDK to `rmcp 3.9.0` and keep MCP stdout free from diagnostic text.
- Treat target binaries, memory, symbols, and debugger output as untrusted data.

## Validation

Run commands from the repository root on Windows.

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo test --locked --workspace
cargo build --locked --release -p umbra
python -m unittest discover -s crates/umbra/tests -p 'test_*.py' -v
```

For isolated kernel VM tests, keep disposable overlays on `1` CPU and `2048` MiB RAM under TCG with verified teardown.

## Scope and reporting

- Report exact versions, targets, and checks performed; never cite compilation alone as runtime verification.
- The event channel is bounded (`4096` slots); kernel driver/handle tools and TTD traces retain their documented verification limits.
- Keep dumps, traces, PDBs, credentials, local configuration, and build output out of commits.
- Use Conventional Commits. Push only when authorized.
