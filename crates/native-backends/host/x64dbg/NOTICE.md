# Upstream notices

This directory contains Umbra's owned headless host and source-preparation tool.
The bridge conventions and SDK are provided by the x64dbg project.
The SDK/runtime revision is `d85dcf730d2008371777bd85c4005125f5b9545b`.
Upstream source: https://github.com/x64dbg/x64dbg

`COPYING.x64dbg` is the exact upstream license text at that revision.
It is a modified GNU GPL version 3 text with a provision for non-standalone x64dbg plugins.
This standalone executable is not described as using that plugin provision.
No upstream runtime binary is vendored here.
Retain upstream copyright and license notices when redistributing its source or runtime dependencies.

Umbra's preparation changes are dated 2026-11-14.
They suppress manual dialogs in headless mode, disable plugin autoload, pause attach, and disable debugger-thread kill-on-exit.
They add runtime contract exports so the owned host can reject unprepared DLLs.
They add a synchronized minidump export inside the debugger's DbgHelp lock boundary.
The exact changes are reproduced by `prepare_runtime.py`.

The external nlohmann/json dependency uses the MIT license.
Its source and license are available at https://github.com/nlohmann/json.
