import argparse
import json
import pathlib
import subprocess

REVISION = "d85dcf730d2008371777bd85c4005125f5b9545b"
parser = argparse.ArgumentParser()
parser.add_argument("source", type=pathlib.Path)
args = parser.parse_args()
source = args.source.resolve(strict=True)
revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
if revision != REVISION:
    raise SystemExit("The source checkout does not match the pinned revision")
marker = source / "umbra-headless-contract.json"
if marker.exists():
    raise SystemExit("The checkout already has the Umbra contract marker")
changes = {
    "src/bridge/bridgemain.cpp": [
        ('MessageBoxW(0, L"Could not allocate memory", L"Error", MB_ICONERROR);', 'fputs("Bridge allocation failed\\n", stderr);'),
    ],
    "src/dbg/debugger.cpp": [
        ("static void cbCreateProcess(CREATE_PROCESS_DEBUG_INFO* CreateProcessInfo)\n{", "static void cbCreateProcess(CREATE_PROCESS_DEBUG_INFO* CreateProcessInfo)\n{\n    if(BridgeIsHeadless() && !DebugSetProcessKillOnExit(FALSE))\n        ExitProcess(73);"),
        ("static void cbAttachDebugger()\n{", "static void cbAttachDebugger()\n{\n    if(BridgeIsHeadless() && !DebugSetProcessKillOnExit(FALSE))\n        ExitProcess(73);"),
        ('auto answer = MessageBoxW(GuiGetWindowHandle(), msg.c_str(), title.c_str(), MB_ICONQUESTION | MB_YESNO);', 'auto answer = BridgeIsHeadless() ? IDNO : MessageBoxW(GuiGetWindowHandle(), msg.c_str(), title.c_str(), MB_ICONQUESTION | MB_YESNO);'),
    ],
    "src/dbg/commands/cmd-debug-control.cpp": [
        ("init.pauseAtAttach = ScriptIsExecutingCommand();", "init.pauseAtAttach = BridgeIsHeadless() || ScriptIsExecutingCommand();"),
    ],
    "src/dbg/commands/cmd-plugins.cpp": [
        ("if(MessageBoxW(GuiGetWindowHandle(), text.c_str(), title.c_str(), MB_OKCANCEL) != IDOK)", "if(BridgeIsHeadless() || MessageBoxW(GuiGetWindowHandle(), text.c_str(), title.c_str(), MB_OKCANCEL) != IDOK)"),
    ],
    "src/dbg/x64dbg.cpp": [
        ('if(args.testing)\n        dputs(QT_TRANSLATE_NOOP("DBG", "Testing mode enabled, skipping default plugin autoload..."));', 'if(args.testing || BridgeIsHeadless())\n        dputs(QT_TRANSLATE_NOOP("DBG", "Testing mode enabled, skipping default plugin autoload..."));'),
    ],
    "src/dbg/dbghelp_safe.cpp": [
        ('#include "dbghelp_safe.h"', '#include "dbghelp_safe.h"'),
    ],
    "src/dbg/_global.cpp": [
        ('MessageBoxW(0, L"Could not allocate memory (minidump will be created)", sizeString, MB_ICONERROR);', 'if(!BridgeIsHeadless()) MessageBoxW(0, L"Could not allocate memory (minidump will be created)", sizeString, MB_ICONERROR);'),
        ('MessageBoxA(0, str.c_str(), "Freed memory more than once", MB_OK);', 'if(!BridgeIsHeadless()) MessageBoxA(0, str.c_str(), "Freed memory more than once", MB_OK);'),
        ('MessageBoxA(0, str.c_str(), "Trying to free const memory", MB_OK);', 'if(!BridgeIsHeadless()) MessageBoxA(0, str.c_str(), "Trying to free const memory", MB_OK);'),
        ('MessageBoxA(0, str.c_str(), "memory leak", MB_OK);', 'if(!BridgeIsHeadless()) MessageBoxA(0, str.c_str(), "memory leak", MB_OK);'),
    ],
}
prepared = {}
for name, replacements in changes.items():
    path = source / name
    text = path.read_text(encoding="utf-8")
    for old, new in replacements:
        if text.count(old) != 1:
            raise SystemExit(f"Upstream anchor mismatch in {name}: {old}")
        text = text.replace(old, new, 1)
    if name in ("src/bridge/bridgemain.cpp", "src/dbg/x64dbg.cpp"):
        text += '\nextern "C" __declspec(dllexport) unsigned int __cdecl UmbraHeadlessContract()\n{\n    return 1;\n}\n'
    if name == "src/dbg/dbghelp_safe.cpp":
        text += '\nextern "C" __declspec(dllexport) BOOL __cdecl UmbraWriteDump(HANDLE process, DWORD pid, HANDLE file, bool full)\n{\n    STRONG_ACQUIRE();\n    return MiniDumpWriteDump(process, pid, file, full ? MiniDumpWithFullMemory : MiniDumpNormal, nullptr, nullptr, nullptr);\n}\n'
    prepared[path] = text
prepared[source / "UMBRA-HEADLESS-NOTICE.md"] = pathlib.Path(__file__).with_name("NOTICE.md").read_text(encoding="utf-8")
for path, text in prepared.items():
    path.write_text(text, encoding="utf-8", newline="\n")
marker.write_text(json.dumps({"revision": REVISION, "runtime_contract": 1, "modified": "2026-11-14"}, indent=2) + "\n", encoding="utf-8")
print("Prepared source only. Build bridge and dbg with upstream prerequisites before building the owned host.")
