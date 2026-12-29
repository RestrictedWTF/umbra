use crate::server::DebugMcpServer;
use crate::shared::{
    etw_events, etw_start, etw_stop, pdb_list_types, pdb_resolve_type, serialize, ttd_close,
    ttd_open, ttd_seek, zydis_disassemble,
};
use common::{DebugError, Result};
use models::Address;
use rmcp::model::CallToolResult;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use static_backends::catalogue::Dispatcher;
use std::collections::BTreeMap;
use std::sync::{LazyLock, OnceLock};

mod search;
use search::SearchIndex;

fn default_page_size() -> usize {
    20
}

fn empty_arguments() -> Value {
    json!({})
}

fn default_arch() -> String {
    "x64".to_string()
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum BytesInput {
    Hex(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UmbraHelp {
    pub id: Option<String>,
    pub category: Option<String>,
    pub tool: Option<String>,
    pub operation: Option<String>,
    pub query: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_size")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UmbraDispatch {
    pub id: String,
    pub session_id: Option<String>,
    #[serde(default = "empty_arguments")]
    pub arguments: Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EtwStartArgs {
    provider_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EtwEventsArgs {
    limit: Option<usize>,
}

fn default_etw_providers_limit() -> usize {
    100
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EtwListProvidersArgs {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_etw_providers_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TtdOpenArgs {
    trace_path: String,
    session_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TtdSeekArgs {
    sequence: u64,
    step: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbResolveTypeArgs {
    pdb_path: String,
    type_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbListTypesArgs {
    pdb_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbInspectArgs {
    pdb_path: String,
}

fn default_pdb_page_limit() -> usize {
    100
}

fn default_pdb_symbol_kind() -> String {
    "all".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbModulesArgs {
    pdb_path: String,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_pdb_page_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbSearchSymbolsArgs {
    pdb_path: String,
    #[serde(default)]
    query: Option<String>,
    #[serde(default = "default_pdb_symbol_kind")]
    kind: String,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_pdb_page_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PdbSymbolAtArgs {
    pdb_path: String,
    rva: Address,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ZydisDisassembleArgs {
    #[serde(deserialize_with = "models::bytes_flexible")]
    #[schemars(with = "BytesInput")]
    bytes: Vec<u8>,
    #[serde(default)]
    address: Option<Address>,
    #[serde(default = "default_arch")]
    arch: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerKind {
    NativeDbgEng,
    NativeBackend,
    StaticIda,
    StaticGhidra,
    StaticBinja,
    StaticBinary,
    StaticBinaryVerifyIdentity,
    StaticBinaryCorrelateAddress,
    StaticDie,
    StaticYara,
    StaticCapa,
    StaticFloss,
    StaticIlspy,
    StaticLief,
    StaticPefile,
    StaticBinwalk,
    StaticCapstone,
    StaticIced,
    StaticYaxpeax,
    StaticNativeAot,
    StaticZydisDisassemble,
    StaticZydisDisassembleFile,
    EtwStart,
    EtwStop,
    EtwEvents,
    EtwListProviders,
    InstrumentationFrida,
    InstrumentationProcmon,
    InstrumentationDynamoRio,
    InstrumentationQbdi,
    EmulationUnicorn,
    EmulationSpeakeasy,
    EmulationAngr,
    EmulationTriton,
    EmulationQiling,
    ComparisonBinExport,
    ComparisonBinDiff,
    ComparisonDiaphora,
    ForensicsMemProcFs,
    ForensicsVolatility,
    NetworkTshark,
    NetworkMitmproxy,
    FuzzingWinAfl,
    FuzzingAflpp,
    FuzzingCape,
    SolverSmt,
    SolverSat,
    SolverAlgebra,
    SolverMba,
    AndroidJadx,
    AndroidApktool,
    UnityIl2Cpp,
    UnityCpp2Il,
    UnityIl2CppDumper,
    UnityIl2CppDumperRs,
    UnityAssetRipper,
    TtdOpen,
    TtdSeek,
    TtdClose,
    PdbResolveType,
    PdbListTypes,
    PdbInspect,
    PdbModules,
    PdbSearchSymbols,
    PdbSymbolAt,
    SymbolsLlvmPdb,
    SymbolsDia,
}

#[derive(Clone, Debug)]
pub struct OperationDef {
    pub id: String,
    pub category: String,
    pub tool: String,
    pub operation: String,
    pub description: String,
    pub effects: String,
    pub prerequisites: String,
    pub mutates_state: bool,
    pub session_required: bool,
    pub dispatcher: Dispatcher,
    pub limitations: Option<String>,
    pub schema: Value,
    pub handler: HandlerKind,
}

impl OperationDef {
    pub fn canonical_tool(&self) -> String {
        format!("{}.{}", self.category, self.tool)
    }

    pub fn summary_json(&self) -> Value {
        let mut item = json!({
            "id": self.id,
            "category": self.category,
            "tool": self.tool,
            "operation": self.operation,
            "description": self.description,
            "dispatcher": self.dispatcher.as_str(),
            "mutates_state": self.mutates_state,
            "session_required": self.session_required,
        });
        if let Some(ref limits) = self.limitations {
            item["limitations"] = json!(limits);
        }
        item
    }

    pub fn detail_json(&self) -> Value {
        let mut item = self.summary_json();
        item["effects"] = json!(self.effects);
        item["prerequisites"] = json!(self.prerequisites);
        item["arguments_schema"] = self.schema.clone();
        item
    }
}

struct CategoryMeta {
    name: &'static str,
    description: &'static str,
}

struct ToolMeta {
    category: &'static str,
    tool: &'static str,
    description: &'static str,
    runtime: &'static str,
}

const CATEGORIES: &[CategoryMeta] = &[
    CategoryMeta {
        name: "native",
        description: "Headless live user-mode, kernel, and dump debugging backends.",
    },
    CategoryMeta {
        name: "static",
        description:
            "Headless static analysis, disassembly, decompilation, and database inspection.",
    },
    CategoryMeta {
        name: "instrumentation",
        description: "Dynamic binary instrumentation (Frida, DynamoRIO, QBDI) and system telemetry (ETW, Process Monitor).",
    },
    CategoryMeta {
        name: "replay",
        description: "Recorded execution trace replay and timeline navigation.",
    },
    CategoryMeta {
        name: "symbols",
        description: "Offline PDB, LLVM PDB (`llvm-pdbutil`), and Microsoft DIA SDK symbol and type resolution.",
    },
    CategoryMeta {
        name: "emulation",
        description: "Isolated CPU and Windows OS API emulation sandboxes (Unicorn and Speakeasy).",
    },
    CategoryMeta {
        name: "comparison",
        description: "Binary diffing and patch comparison (BinExport, BinDiff, Diaphora).",
    },
    CategoryMeta {
        name: "forensics",
        description: "Memory image and dump forensics (MemProcFS, Volatility 3).",
    },
    CategoryMeta {
        name: "network",
        description: "Packet capture dissection (TShark) and headless HTTP/HTTPS proxy interception and flow inspection (mitmproxy).",
    },
    CategoryMeta {
        name: "fuzzing",
        description: "Coverage-guided fuzzing (WinAFL, AFL++) and behavioral sandbox submission/reporting (CAPEv2).",
    },
    CategoryMeta {
        name: "solver",
        description: "Constraint solving (Bitwuzla/Z3 SMT, CaDiCaL/CryptoMiniSat/OR-Tools SAT & CP-SAT), exact modular/finite-field/lattice/number-theory algebra, PRNG recovery, and MBA deobfuscation.",
    },
    CategoryMeta {
        name: "android",
        description: "Android APK/DEX inspection, Java decompilation (JADX), and Smali/resource decoding and rebuilding (Apktool).",
    },
    CategoryMeta {
        name: "unity",
        description: "Unity IL2CPP metadata and binary reverse engineering (Cpp2IL, Il2CppDumper, il2cpp-dumper-rs) and asset bundle inspection/export (AssetRipper).",
    },
];

const TOOLS: &[ToolMeta] = &[
    ToolMeta {
        category: "native",
        tool: "dbgeng",
        description: "Windows DbgEng user-mode, kernel, and crash dump debugging.",
        runtime: "Debugging Tools for Windows; UMBRA_DBGENG_DIR override.",
    },
    ToolMeta {
        category: "native",
        tool: "gdb",
        description: "Owned GDB/MI headless debugging for Windows and Linux targets.",
        runtime: "GDB/MI; UMBRA_GDB or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "native",
        tool: "lldb",
        description: "Owned lldb-dap stdio debugging worker.",
        runtime: "lldb-dap; UMBRA_LLDB_DAP or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "native",
        tool: "x64dbg",
        description: "Owned headless x64dbg bridge host for x86/x64 Windows targets.",
        runtime: "UMBRA_X64DBG_HOST or explicit launch/attach executable.",
    },
    ToolMeta {
        category: "static",
        tool: "binary",
        description: "Embedded PE, ELF, and Mach-O binary parsing, hashing, sections, imports/exports, strings, and address translation.",
        runtime: "Embedded in Umbra (goblin + sha2).",
    },
    ToolMeta {
        category: "static",
        tool: "binja",
        description: "Headless Binary Ninja static analysis, HLIL/MLIL/LLIL/Pseudo-C decompilation, disassembly, xrefs, annotations, and database saving.",
        runtime: "Headless Binary Ninja Python API (`UMBRA_BINJA_PYTHON` / `UMBRA_BINJA_API_DIR` / `BN_INSTALL_DIR`).",
    },
    ToolMeta {
        category: "static",
        tool: "binwalk",
        description: "Headless Binwalk v3 firmware and container signature scanning and payload extraction.",
        runtime: "Binwalk v3 CLI (`binwalk`) via UMBRA_BINWALK_PATH, PATH, or `$HOME/.cargo/bin`.",
    },
    ToolMeta {
        category: "static",
        tool: "capa",
        description: "Mandiant FLARE capa capability, MITRE ATT&CK, and MBC behavior identification.",
        runtime: "FLARE capa CLI via UMBRA_CAPA, PATH, or C:\\Dev\\capa\\capa.exe.",
    },
    ToolMeta {
        category: "static",
        tool: "capstone",
        description: "Multi-architecture machine code disassembly (ARM64, ARM, Thumb, x16/x86/x64, MIPS, RISC-V, PowerPC, SPARC, SystemZ, M68K, EVM, BPF/eBPF) with register/group details.",
        runtime: "Embedded in Umbra (Capstone + goblin).",
    },
    ToolMeta {
        category: "static",
        tool: "die",
        description: "Detect It Easy (diec) packer, compiler, linker, protector, and entropy analysis.",
        runtime: "Detect It Easy CLI (diec) via UMBRA_DIEC, PATH, or default install.",
    },
    ToolMeta {
        category: "static",
        tool: "floss",
        description: "Mandiant FLARE FLOSS static, stack, tight, decoded, and language string extraction.",
        runtime: "FLARE FLOSS CLI via UMBRA_FLOSS, PATH, or WinGet Links.",
    },
    ToolMeta {
        category: "static",
        tool: "ghidra",
        description: "Headless NSA Ghidra static analysis, native DecompInterface C decompilation, disassembly, strings, xrefs, annotations, and project persistence via PyGhidra.",
        runtime: "Ghidra installation (`GHIDRA_INSTALL_DIR` / `UMBRA_GHIDRA_INSTALL_DIR`) + JDK 21+ + Python `pyghidra`.",
    },
    ToolMeta {
        category: "static",
        tool: "iced",
        description: "Pure-Rust x16/x86/x64 semantic analyzer (bit-level RFLAGS, register/memory accesses, CPUID features, Intel/NASM/MASM/GAS syntax) and BlockEncoder instruction relocation.",
        runtime: "Embedded in Umbra (iced-x86 + goblin).",
    },
    ToolMeta {
        category: "static",
        tool: "ida",
        description: "Headless IDA Pro / idalib static analysis, decompilation, xrefs, annotations, and scripting.",
        runtime: "UMBRA_IDA_HOST or sibling umbra-ida-host plus licensed IDA Pro 9.4 (reference and list_databases require no worker).",
    },
    ToolMeta {
        category: "static",
        tool: "ilspy",
        description: "ILSpy managed .NET assembly metadata inspection and C#/IL decompilation.",
        runtime: "ILSpy CLI (ilspycmd) via UMBRA_ILSPY, PATH, or global dotnet tool store.",
    },
    ToolMeta {
        category: "static",
        tool: "lief",
        description: "Multi-format PE/ELF/Mach-O inspection, Authenticode/Rich metadata, symbol enumeration, and binary patching via isolated LIEF Python workers.",
        runtime: "UMBRA_LIEF_PYTHON, uv lief environment, or Python with lief installed.",
    },
    ToolMeta {
        category: "static",
        tool: "nativeaot",
        description: "Pure-Rust SIMD-accelerated .NET NativeAOT static engine: ReadyToRun (RTR\\0) discovery, DehydratedData (207) rehydration (.NET 8-11), MethodTable crawling, optional NativeFormat & StackTraceMetadata parsing, frozen strings/objects, annotated disassembly, and verified IDA bridge.",
        runtime: "Built-in pure-Rust engine (`archmage` AVX2 with scalar fallback, `goblin`, `iced-x86`, `capstone`); no external tool required. Optional `apply_to_ida` targets an open `static.ida` session.",
    },
    ToolMeta {
        category: "static",
        tool: "pefile",
        description: "Deep Windows PE header, imphash, Rich header, VersionInfo, debug PDB, TLS, and resource tree inspection via isolated pefile Python workers.",
        runtime: "UMBRA_PEFILE_PYTHON, uv pefile environment, or Python with pefile installed.",
    },
    ToolMeta {
        category: "static",
        tool: "yara",
        description: "YARA-X pattern and rule matching against binaries and files.",
        runtime: "YARA-X CLI (yr) via UMBRA_YARA, PATH, or WinGet Links.",
    },
    ToolMeta {
        category: "static",
        tool: "zydis",
        description: "Offline x86/x64 instruction decoding from raw bytes or parsed binary sections via Umbra's embedded Zydis decoder.",
        runtime: "Embedded in Umbra (Zydis + goblin).",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "dynamorio",
        description: "DynamoRIO process-level dynamic binary instrumentation (`drcov` basic-block coverage, `drcachesim`/`drmemtrace` profiling, custom clients, and offline `drcov` parsing).",
        runtime: "DynamoRIO (`UMBRA_DRRUN_PATH`, `UMBRA_DYNAMORIO_DIR`, `C:\\Dev\\dynamorio`, or `PATH`); `parse_drcov` works offline.",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "etw",
        description: "Windows Event Tracing for Windows (ETW) provider discovery and session capture.",
        runtime: "Windows TDH provider enumeration (`list_providers` works offline) and live ETW sessions attached to a debugging session_id.",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "frida",
        description: "Dynamic binary instrumentation, process spawn/attach, module/range/memory inspection, JS scripting, and RPC via isolated Frida workers.",
        runtime: "UMBRA_FRIDA_PYTHON, uv frida-tools environment, or Python with frida installed.",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "procmon",
        description: "Sysinternals Process Monitor capture, start/stop lifecycle, PML-to-CSV/XML export, and offline `.pml`/`.csv` telemetry parsing.",
        runtime: "Procmon.exe / Procmon64.exe (`UMBRA_PROCMON_PATH` or WindowsApps) plus Python `procmon-parser` (`UMBRA_PROCMON_PYTHON` or `uv`).",
    },
    ToolMeta {
        category: "instrumentation",
        tool: "qbdi",
        description: "QBDI (PyQBDI) in-process JIT dynamic binary instrumentation over native shellcode or shared-library exports with instruction, memory, and basic-block coverage.",
        runtime: "UMBRA_QBDI_PYTHON, uv pyqbdi environment, or Python with PyQBDI installed.",
    },
    ToolMeta {
        category: "replay",
        tool: "ttd",
        description: "Time Travel Debugging (.run) trace open, seek, and close.",
        runtime: "Windows TTD replay libraries.",
    },
    ToolMeta {
        category: "symbols",
        tool: "dia",
        description: "Microsoft DIA SDK (`msdia140.dll`) registration-free PDB/PE metadata, nearest symbol lookup, source line mapping, symbol search, and UDT/enum type layout resolution.",
        runtime: "Windows `msdia140.dll` (`UMBRA_DIA_DLL` or Visual Studio DIA SDK).",
    },
    ToolMeta {
        category: "symbols",
        tool: "llvm_pdb",
        description: "LLVM PDB dumper (`llvm-pdbutil`) stream/MSF inspection, native class/padding/type pretty-printing, file offset explain, and stream extraction.",
        runtime: "LLVM `llvm-pdbutil` (`UMBRA_LLVM_PDBUTIL`, Scoop LLVM, or PATH).",
    },
    ToolMeta {
        category: "symbols",
        tool: "pdb",
        description: "Offline PDB inspection, module listing, symbol search, RVA symbol lookup, and type resolution without a target session.",
        runtime: "Embedded in Umbra.",
    },
    ToolMeta {
        category: "emulation",
        tool: "unicorn",
        description: "Isolated stateful multi-architecture CPU emulation sandbox (x86, x64, ARM, ARM64, MIPS, RISC-V) with memory mapping, snapshots, stepping, and instruction/memory traces.",
        runtime: "UMBRA_UNICORN_PYTHON, UMBRA_EMULATION_PYTHON, uv speakeasy-emulator/unicorn env, or Python with unicorn installed.",
    },
    ToolMeta {
        category: "emulation",
        tool: "speakeasy",
        description: "Stateless Mandiant Speakeasy Windows PE/DLL/driver/shellcode API emulation sandbox.",
        runtime: "UMBRA_SPEAKEASY_PYTHON, UMBRA_EMULATION_PYTHON, uv speakeasy-emulator env, or Python with speakeasy installed.",
    },
    ToolMeta {
        category: "emulation",
        tool: "angr",
        description: "Stateless angr CFGFast recovery, symbolic execution path solving (Z3), and Capstone/PyVEX block lifting.",
        runtime: "UMBRA_ANGR_PYTHON, UMBRA_EMULATION_PYTHON, uv angr env, or Python with angr installed.",
    },
    ToolMeta {
        category: "emulation",
        tool: "triton",
        description: "Stateless Triton dynamic taint propagation and symbolic AST expression solving via Z3 across x86, x64, ARM, ARM64, and RISC-V.",
        runtime: "UMBRA_TRITON_PYTHON, UMBRA_EMULATION_PYTHON, uv triton env, or Python with triton-library installed.",
    },
    ToolMeta {
        category: "emulation",
        tool: "qiling",
        description: "Stateless Qiling multi-OS (Linux, Windows, macOS, FreeBSD, DOS, UEFI) and multi-architecture binary/shellcode sandbox.",
        runtime: "UMBRA_QILING_PYTHON, UMBRA_EMULATION_PYTHON, uv qiling env, or Python with qiling installed.",
    },
    ToolMeta {
        category: "comparison",
        tool: "bindiff",
        description: "Google BinDiff similarity diffing, changed-function filtering, and basic-block/instruction pairing over BinExport2 files and `.BinDiff` SQLite DBs.",
        runtime: "BinDiff CLI (`UMBRA_BINDIFF_PATH`, `C:\\Dev\\bindiff`, or `PATH`) plus Python sqlite3 (`inspect` and `function_diff` work offline).",
    },
    ToolMeta {
        category: "comparison",
        tool: "binexport",
        description: "BinExport2 protobuf exporter (LIEF + Capstone), metadata/call-graph inspector, and per-function CFG extractor.",
        runtime: "UMBRA_BINEXPORT_PYTHON, uv binexport environment, or Python with python-binexport, capstone, and lief installed.",
    },
    ToolMeta {
        category: "comparison",
        tool: "diaphora",
        description: "Diaphora v3 SQLite exporter, upstream heuristic diffing (`diaphora.py`), and `.diaphora` result inspector.",
        runtime: "Diaphora (`UMBRA_DIAPHORA_DIR` or `C:\\Dev\\diaphora`) plus Python with capstone and lief installed.",
    },
    ToolMeta {
        category: "forensics",
        tool: "memprocfs",
        description: "MemProcFS memory dump and LeechCore device inspection (processes, modules, physical/virtual memory reads, and virtual forensic filesystem).",
        runtime: "UMBRA_MEMPROCFS_PYTHON, uv memprocfs environment, or Python with memprocfs installed.",
    },
    ToolMeta {
        category: "forensics",
        tool: "volatility",
        description: "Volatility 3 memory image forensics: version/plugin discovery and read-only plugin execution over TreeGrid results.",
        runtime: "UMBRA_VOLATILITY_PYTHON, uv volatility3 environment, or Python with volatility3 installed.",
    },
    ToolMeta {
        category: "network",
        tool: "mitmproxy",
        description: "Headless mitmproxy HTTP/HTTPS/TCP/UDP/DNS interception proxy (`mitmdump`), `.flow` capture parser, flow detail inspector, and HAR 1.2 exporter.",
        runtime: "`mitmdump` / Python `mitmproxy` (`UMBRA_MITMDUMP_PATH`, `UMBRA_MITMPROXY_PYTHON`, uv mitmproxy tool env, Scoop, or PATH).",
    },
    ToolMeta {
        category: "network",
        tool: "tshark",
        description: "Wireshark TShark packet capture inspection, protocol/field querying, stream following, conversation stats, object carving, and bounded live capture.",
        runtime: "Wireshark `tshark` / `capinfos` (`UMBRA_TSHARK_PATH`, Scoop wireshark, Wireshark install dir, or PATH).",
    },
    ToolMeta {
        category: "fuzzing",
        tool: "aflpp",
        description: "AFL++ coverage-guided fuzzing (`afl-fuzz`), edge-map tracing (`afl-showmap`), testcase/corpus minimization (`afl-tmin`, `afl-cmin`), and offline output inspection.",
        runtime: "AFL++ CLI natively or via WSL (`UMBRA_AFLPP_DIR` or WSL `afl-fuzz`).",
    },
    ToolMeta {
        category: "fuzzing",
        tool: "cape",
        description: "CAPEv2 headless sandbox submission, task status polling, bounded JSON report summarization, and offline IOC extraction.",
        runtime: "`UMBRA_CAPE_URL` / `UMBRA_CAPE_TOKEN` plus Python (`inspect_report` and `extract_iocs` work completely offline).",
    },
    ToolMeta {
        category: "fuzzing",
        tool: "winafl",
        description: "WinAFL Windows coverage-guided fuzzing (`afl-fuzz.exe`), DynamoRIO dry-run validation (`drrun -c winafl.dll -debug`), minimization (`afl-tmin.exe`), and output inspection.",
        runtime: "Windows WinAFL + DynamoRIO (`UMBRA_WINAFL_DIR`, `C:\\Dev\\winafl`, and `UMBRA_DYNAMORIO_DIR` / `C:\\Dev\\dynamorio`).",
    },
    ToolMeta {
        category: "solver",
        tool: "algebra",
        description: "Exact linear solving over GF(2) (pure-Rust), GF(p), Z/mZ (Z/2^32Z, Z/2^64Z via SNF), and Q; integer lattices (LLL, HNF, SNF, Babai CVP); number theory; modular polynomials (Coppersmith); and PRNG/LFSR state recovery.",
        runtime: "Embedded pure-Rust GF(2) solver + isolated python-flint, SymPy, and gmpy2 environment (`UMBRA_SOLVER_PYTHON` or uv `umbra-solver` tool env).",
    },
    ToolMeta {
        category: "solver",
        tool: "mba",
        description: "Mixed Boolean-Arithmetic (MBA) expression simplification and formal SMT bitvector equivalence checking.",
        runtime: "Isolated Bitwuzla and Z3 Python worker (`UMBRA_SOLVER_PYTHON` or uv `umbra-solver` tool env).",
    },
    ToolMeta {
        category: "solver",
        tool: "sat",
        description: "CNF SAT solving (CaDiCaL, Glucose, MapleChrono, MiniSat), XOR-CNF solving (CryptoMiniSat), MaxSAT (RC2), and constraint programming (OR-Tools CP-SAT).",
        runtime: "Isolated PySAT, CryptoMiniSat, and OR-Tools Python worker (`UMBRA_SOLVER_PYTHON` or uv `umbra-solver` tool env).",
    },
    ToolMeta {
        category: "solver",
        tool: "smt",
        description: "SMT-LIB2 constraint solving (Bitwuzla for bitvectors/arrays/FP, Z3 for arithmetic/general theories) and Z3 optimization.",
        runtime: "Isolated Bitwuzla and Z3 Python worker (`UMBRA_SOLVER_PYTHON` or uv `umbra-solver` tool env).",
    },
    ToolMeta {
        category: "static",
        tool: "yaxpeax",
        description: "Pure-Rust 0BSD x16/x86/x64 instruction decoding with opcode, operand count, and control-flow/trap flags.",
        runtime: "Embedded in Umbra (yaxpeax-x86 + goblin).",
    },
    ToolMeta {
        category: "android",
        tool: "jadx",
        description: "Headless JADX APK/DEX/JAR decompilation, offline archive/DEX header inspection, and bounded source search.",
        runtime: "JADX CLI (`UMBRA_JADX_PATH`, `C:\\Dev\\jadx\\bin\\jadx.bat`, or PATH) + Java; `inspect` and `search` work offline.",
    },
    ToolMeta {
        category: "android",
        tool: "apktool",
        description: "Headless Apktool APK decode/build and decoded AndroidManifest.xml / apktool.yml parsing.",
        runtime: "Apktool JAR (`UMBRA_APKTOOL_PATH`, `C:\\Dev\\apktool\\apktool.jar`, or PATH) + Java; `inspect_manifest` works offline.",
    },
    ToolMeta {
        category: "unity",
        tool: "il2cpp",
        description: "Pure-Rust SIMD-accelerated native Unity IL2CPP engine: zero-copy v21-v39 global-metadata.dat parser, semantic iced-x86/capstone registration discovery, method disassembly, scoped exports, and verified surgical IDA bridge.",
        runtime: "Built-in pure-Rust engine (`archmage` AVX2 with scalar fallback, `goblin`, `iced-x86`, `capstone`); no external dumper required. Optional `apply_to_ida` targets an open `static.ida` session.",
    },
    ToolMeta {
        category: "unity",
        tool: "cpp2il",
        description: "Headless Cpp2IL Unity IL2CPP dumping and offline global-metadata.dat header inspection.",
        runtime: "Cpp2IL CLI (`UMBRA_CPP2IL_PATH`, `C:\\Dev\\cpp2il\\Cpp2IL.exe`, or PATH); `inspect_metadata` works offline.",
    },
    ToolMeta {
        category: "unity",
        tool: "il2cppdumper",
        description: "Headless Perfare Il2CppDumper (RequireAnyKey=false) and bounded query_dump over script.json/stringliteral.json/dump.cs.",
        runtime: "Il2CppDumper (`UMBRA_IL2CPPDUMPER_PATH`, `C:\\Dev\\il2cppdumper\\Il2CppDumper.exe`, or PATH); `query_dump` works offline.",
    },
    ToolMeta {
        category: "unity",
        tool: "il2cpp_dumper_rs",
        description: "Standalone out-of-process Rust il2cpp-dumper-rs (metadata v16-v39) and bounded query_dump with 0x67676767 offset warnings.",
        runtime: "il2cpp_dumper (`UMBRA_IL2CPP_DUMPER_RS_PATH`, `C:\\Dev\\il2cpp-dumper-rs\\il2cpp_dumper.exe`, or PATH); `query_dump` works offline.",
    },
    ToolMeta {
        category: "unity",
        tool: "assetripper",
        description: "Offline UnityFS/UnityRaw/UnityWeb bundle inspection, game directory inventory, and ephemeral headless AssetRipper HTTP export.",
        runtime: "AssetRipper (`UMBRA_ASSETRIPPER_PATH`, `C:\\Dev\\assetripper\\AssetRipper.GUI.Free.exe`, or PATH); `inspect` works offline.",
    },
];

fn dispatcher_for_flag(mutates_state: bool) -> Dispatcher {
    if mutates_state {
        Dispatcher::Call
    } else {
        Dispatcher::Read
    }
}

fn native_effects(mutates_state: bool) -> &'static str {
    if mutates_state {
        "Controls execution, creates or modifies session/breakpoint/symbol state, runs commands, or writes files."
    } else {
        "Read-only inspection of target or debugger session state."
    }
}

fn push_static_entries(
    items: &mut Vec<OperationDef>,
    tool: &str,
    entries: Vec<static_backends::catalogue::OperationEntry>,
    handler: HandlerKind,
) {
    for entry in entries {
        items.push(OperationDef {
            id: format!("static.{tool}.{}", entry.operation),
            category: "static".into(),
            tool: tool.into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: entry.prerequisites.into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: entry.dispatcher,
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler,
        });
    }
}

static OPERATIONS: LazyLock<Vec<OperationDef>> = LazyLock::new(operations);

pub fn operations() -> Vec<OperationDef> {
    let mut items = Vec::new();
    for op in crate::native::operations() {
        let mutates_state = op.mutates;
        items.push(OperationDef {
            id: format!("native.dbgeng.{}", op.name),
            category: "native".into(),
            tool: "dbgeng".into(),
            operation: op.name,
            description: op.description.into(),
            effects: native_effects(mutates_state).into(),
            prerequisites: "Windows Debugging Tools (dbgeng.dll).".into(),
            mutates_state,
            session_required: op.session_required,
            dispatcher: dispatcher_for_flag(mutates_state),
            limitations: None,
            schema: op.schema,
            handler: HandlerKind::NativeDbgEng,
        });
    }
    for (backend, prereq) in [
        (
            "gdb",
            "GDB executable via UMBRA_GDB, PATH, or executable argument.",
        ),
        (
            "lldb",
            "lldb-dap executable via UMBRA_LLDB_DAP, PATH, or executable argument.",
        ),
        (
            "x64dbg",
            "Owned umbra-x64dbg-host.exe via UMBRA_X64DBG_HOST or executable argument.",
        ),
    ] {
        for entry in native_backends::catalogue::entries(backend) {
            items.push(OperationDef {
                id: format!("native.{backend}.{}", entry.operation),
                category: "native".into(),
                tool: backend.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: native_effects(entry.mutates_state).into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: dispatcher_for_flag(entry.mutates_state),
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler: HandlerKind::NativeBackend,
            });
        }
    }
    push_static_entries(
        &mut items,
        "ida",
        static_backends::catalogue::entries(),
        HandlerKind::StaticIda,
    );
    push_static_entries(
        &mut items,
        "ghidra",
        static_backends::ghidra::catalogue_entries(),
        HandlerKind::StaticGhidra,
    );
    push_static_entries(
        &mut items,
        "binja",
        static_backends::binja::catalogue_entries(),
        HandlerKind::StaticBinja,
    );
    push_static_entries(
        &mut items,
        "binary",
        static_backends::binary::catalogue_entries(),
        HandlerKind::StaticBinary,
    );
    items.push(OperationDef {
        id: "static.binary.verify_identity".into(),
        category: "static".into(),
        tool: "binary".into(),
        operation: "verify_identity".into(),
        description: "Verify binary file identity (SHA-256, PE headers/CodeView RSDS, ELF Build-ID) against another file, PDB, IDA database, or live debugger/Frida session.".into(),
        effects: "Read-only file inspection and optional read-only PDB, IDA metadata, or live module header probes.".into(),
        prerequisites: "Readable binary path and at least one comparison target (compare_path, pdb_path, ida_session_id, or live_backend + live_session_id).".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Binary files are capped at 256 MiB and live header reads at 4096 bytes.".into()),
        schema: schemars::schema_for!(crate::correlation::VerifyIdentityArgs).to_value(),
        handler: HandlerKind::StaticBinaryVerifyIdentity,
    });
    items.push(OperationDef {
        id: "static.binary.correlate_address".into(),
        category: "static".into(),
        tool: "binary".into(),
        operation: "correlate_address".into(),
        description: "Translate an address across file_offset, rva, image_va, live_va, ida_ea, and PDB symbol after verifying binary identity across attached targets.".into(),
        effects: "Read-only identity verification and coordinate translation; never mutates session or binary state.".into(),
        prerequisites: "Readable binary path and verification targets (pdb_path, ida_session_id, and/or live_backend + live_session_id). Pass allow_unverified=true only when unverified targets are acceptable; identity mismatches are always refused.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Always refuses identity mismatches regardless of allow_unverified.".into()),
        schema: schemars::schema_for!(crate::correlation::CorrelateAddressArgs).to_value(),
        handler: HandlerKind::StaticBinaryCorrelateAddress,
    });
    push_static_entries(
        &mut items,
        "die",
        static_backends::die::catalogue_entries(),
        HandlerKind::StaticDie,
    );
    push_static_entries(
        &mut items,
        "yara",
        static_backends::yara::catalogue_entries(),
        HandlerKind::StaticYara,
    );
    push_static_entries(
        &mut items,
        "capa",
        static_backends::capa::catalogue_entries(),
        HandlerKind::StaticCapa,
    );
    push_static_entries(
        &mut items,
        "floss",
        static_backends::floss::catalogue_entries(),
        HandlerKind::StaticFloss,
    );
    push_static_entries(
        &mut items,
        "ilspy",
        static_backends::ilspy::catalogue_entries(),
        HandlerKind::StaticIlspy,
    );
    push_static_entries(
        &mut items,
        "lief",
        static_backends::lief::catalogue_entries(),
        HandlerKind::StaticLief,
    );
    push_static_entries(
        &mut items,
        "pefile",
        static_backends::pefile::catalogue_entries(),
        HandlerKind::StaticPefile,
    );
    push_static_entries(
        &mut items,
        "binwalk",
        static_backends::binwalk::catalogue_entries(),
        HandlerKind::StaticBinwalk,
    );
    push_static_entries(
        &mut items,
        "capstone",
        static_backends::capstone::catalogue_entries(),
        HandlerKind::StaticCapstone,
    );
    push_static_entries(
        &mut items,
        "iced",
        static_backends::iced::catalogue_entries(),
        HandlerKind::StaticIced,
    );
    push_static_entries(
        &mut items,
        "yaxpeax",
        static_backends::yaxpeax::catalogue_entries(),
        HandlerKind::StaticYaxpeax,
    );
    for entry in nativeaot::catalogue::nativeaot_entries() {
        items.push(OperationDef {
            id: format!("static.nativeaot.{}", entry.operation),
            category: "static".into(),
            tool: "nativeaot".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: "Built-in pure-Rust engine (no external tool required); `apply_to_ida` requires an open `static.ida` session.".into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: match entry.dispatcher {
                nativeaot::catalogue::Dispatcher::Read => Dispatcher::Read,
                nativeaot::catalogue::Dispatcher::Call => Dispatcher::Call,
            },
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler: HandlerKind::StaticNativeAot,
        });
    }
    push_static_entries(
        &mut items,
        "zydis",
        static_backends::disasm::catalogue_entries(),
        HandlerKind::StaticZydisDisassembleFile,
    );
    items.push(OperationDef {
        id: "static.zydis.disassemble".into(),
        category: "static".into(),
        tool: "zydis".into(),
        operation: "disassemble".into(),
        description: "Decode raw x86 or x64 machine code bytes offline without an active session."
            .into(),
        effects: "Pure offline instruction decoding; does not open files or touch processes."
            .into(),
        prerequisites: "None.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Transfers are capped at 65536 bytes.".into()),
        schema: schemars::schema_for!(ZydisDisassembleArgs).to_value(),
        handler: HandlerKind::StaticZydisDisassemble,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.start".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "start".into(),
        description: "Start a Windows ETW trace attached to a debugging session.".into(),
        effects: "Starts a system ETW user trace session scoped to session_id.".into(),
        prerequisites: "Windows DbgEng session_id and ETW permissions for the requested provider."
            .into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EtwStartArgs).to_value(),
        handler: HandlerKind::EtwStart,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.stop".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "stop".into(),
        description: "Stop the ETW trace owned by session_id.".into(),
        effects: "Stops the active ETW trace and releases its session ownership.".into(),
        prerequisites: "Windows DbgEng session_id owning the active ETW trace.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EmptyArgs).to_value(),
        handler: HandlerKind::EtwStop,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.events".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "events".into(),
        description: "Drain collected ETW events for session_id.".into(),
        effects: "Drains buffered ETW events from session state.".into(),
        prerequisites: "Windows DbgEng session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: Some("Draining removes returned events from the buffer and caps each batch at 500 events by default (max 5000, ~1 MiB JSON budget); repeat while truncated is true.".into()),
        schema: schemars::schema_for!(EtwEventsArgs).to_value(),
        handler: HandlerKind::EtwEvents,
    });
    items.push(OperationDef {
        id: "instrumentation.etw.list_providers".into(),
        category: "instrumentation".into(),
        tool: "etw".into(),
        operation: "list_providers".into(),
        description: "Enumerate registered Windows ETW providers and GUIDs (`TdhEnumerateProviders`) with case-insensitive filtering and pagination.".into(),
        effects: "Queries read-only Windows TDH provider registrations without starting a trace or requiring elevation.".into(),
        prerequisites: "Windows host.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Page limit is capped at 500 providers per call.".into()),
        schema: schemars::schema_for!(EtwListProvidersArgs).to_value(),
        handler: HandlerKind::EtwListProviders,
    });
    for entry in crate::procmon::catalogue_entries() {
        items.push(OperationDef {
            id: format!("instrumentation.procmon.{}", entry.operation),
            category: "instrumentation".into(),
            tool: "procmon".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: entry.prerequisites.into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: match entry.dispatcher {
                static_backends::catalogue::Dispatcher::Read => Dispatcher::Read,
                static_backends::catalogue::Dispatcher::Call => Dispatcher::Call,
            },
            limitations: entry.limitations.map(Into::into),
            schema: entry.schema,
            handler: HandlerKind::InstrumentationProcmon,
        });
    }
    for (tool_name, prereq, entries, handler) in [
        (
            "dynamorio",
            "DynamoRIO drrun runtime (`parse_drcov` works offline with no runtime).",
            instrumentation::catalogue::dynamorio_entries(),
            HandlerKind::InstrumentationDynamoRio,
        ),
        (
            "qbdi",
            "Python environment with PyQBDI via UMBRA_QBDI_PYTHON, uv pyqbdi, or explicit python_path.",
            instrumentation::catalogue::qbdi_entries(),
            HandlerKind::InstrumentationQbdi,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("instrumentation.{tool_name}.{}", entry.operation),
                category: "instrumentation".into(),
                tool: tool_name.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    instrumentation::catalogue::Dispatcher::Read => Dispatcher::Read,
                    instrumentation::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(Into::into),
                schema: entry.schema,
                handler,
            });
        }
    }
    for entry in frida::catalogue::entries() {
        items.push(OperationDef {
            id: format!("instrumentation.frida.{}", entry.operation),
            category: "instrumentation".into(),
            tool: "frida".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: "Python environment with frida package via UMBRA_FRIDA_PYTHON, uv frida-tools, or explicit python_executable.".into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: match entry.dispatcher {
                frida::catalogue::Dispatcher::Read => Dispatcher::Read,
                frida::catalogue::Dispatcher::Call => Dispatcher::Call,
            },
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler: HandlerKind::InstrumentationFrida,
        });
    }
    for entry in emulation::catalogue::unicorn_entries() {
        items.push(OperationDef {
            id: format!("emulation.unicorn.{}", entry.operation),
            category: "emulation".into(),
            tool: "unicorn".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: "Python environment with unicorn package via UMBRA_UNICORN_PYTHON, UMBRA_EMULATION_PYTHON, uv speakeasy-emulator/unicorn, or explicit python_executable.".into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: match entry.dispatcher {
                emulation::catalogue::Dispatcher::Read => Dispatcher::Read,
                emulation::catalogue::Dispatcher::Call => Dispatcher::Call,
            },
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler: HandlerKind::EmulationUnicorn,
        });
    }
    for entry in emulation::catalogue::speakeasy_entries() {
        items.push(OperationDef {
            id: format!("emulation.speakeasy.{}", entry.operation),
            category: "emulation".into(),
            tool: "speakeasy".into(),
            operation: entry.operation.into(),
            description: entry.description.into(),
            effects: entry.effects.into(),
            prerequisites: "Python environment with speakeasy-emulator package via UMBRA_SPEAKEASY_PYTHON, UMBRA_EMULATION_PYTHON, uv speakeasy-emulator, or explicit python_executable.".into(),
            mutates_state: entry.mutates_state,
            session_required: entry.session_required,
            dispatcher: match entry.dispatcher {
                emulation::catalogue::Dispatcher::Read => Dispatcher::Read,
                emulation::catalogue::Dispatcher::Call => Dispatcher::Call,
            },
            limitations: entry.limitations.map(str::to_string),
            schema: entry.schema,
            handler: HandlerKind::EmulationSpeakeasy,
        });
    }
    for (tool, prereq, entries, handler) in [
        (
            "angr",
            "Python environment with angr via UMBRA_ANGR_PYTHON, UMBRA_EMULATION_PYTHON, uv angr, or explicit python_executable.",
            emulation::catalogue::angr_entries(),
            HandlerKind::EmulationAngr,
        ),
        (
            "triton",
            "Python environment with triton-library via UMBRA_TRITON_PYTHON, UMBRA_EMULATION_PYTHON, uv triton, or explicit python_executable.",
            emulation::catalogue::triton_entries(),
            HandlerKind::EmulationTriton,
        ),
        (
            "qiling",
            "Python environment with qiling via UMBRA_QILING_PYTHON, UMBRA_EMULATION_PYTHON, uv qiling, or explicit python_executable.",
            emulation::catalogue::qiling_entries(),
            HandlerKind::EmulationQiling,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("emulation.{tool}.{}", entry.operation),
                category: "emulation".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    emulation::catalogue::Dispatcher::Read => Dispatcher::Read,
                    emulation::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "binexport",
            "Python environment with python-binexport, capstone, and lief via UMBRA_BINEXPORT_PYTHON or uv binexport.",
            comparison::catalogue::binexport_entries(),
            HandlerKind::ComparisonBinExport,
        ),
        (
            "bindiff",
            "BinDiff CLI (`UMBRA_BINDIFF_PATH` / C:\\Dev\\bindiff) and Python sqlite3 (`inspect`/`function_diff` require only Python).",
            comparison::catalogue::bindiff_entries(),
            HandlerKind::ComparisonBinDiff,
        ),
        (
            "diaphora",
            "Diaphora (`UMBRA_DIAPHORA_DIR` / C:\\Dev\\diaphora) and Python with capstone + lief.",
            comparison::catalogue::diaphora_entries(),
            HandlerKind::ComparisonDiaphora,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("comparison.{tool}.{}", entry.operation),
                category: "comparison".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    comparison::catalogue::Dispatcher::Read => Dispatcher::Read,
                    comparison::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "memprocfs",
            "Python environment with memprocfs via UMBRA_MEMPROCFS_PYTHON, uv memprocfs, or explicit python_path.",
            forensics::catalogue::memprocfs_entries(),
            HandlerKind::ForensicsMemProcFs,
        ),
        (
            "volatility",
            "Python environment with volatility3 via UMBRA_VOLATILITY_PYTHON, uv volatility3, or explicit python_path.",
            forensics::catalogue::volatility_entries(),
            HandlerKind::ForensicsVolatility,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("forensics.{tool}.{}", entry.operation),
                category: "forensics".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    forensics::catalogue::Dispatcher::Read => Dispatcher::Read,
                    forensics::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "tshark",
            "Wireshark TShark CLI (`UMBRA_TSHARK_PATH`, Wireshark install, or PATH).",
            network::catalogue::tshark_entries(),
            HandlerKind::NetworkTshark,
        ),
        (
            "mitmproxy",
            "`mitmdump` CLI and/or Python `mitmproxy` (`UMBRA_MITMDUMP_PATH`, `UMBRA_MITMPROXY_PYTHON`, uv mitmproxy env, or PATH).",
            network::catalogue::mitmproxy_entries(),
            HandlerKind::NetworkMitmproxy,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("network.{tool}.{}", entry.operation),
                category: "network".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    network::catalogue::Dispatcher::Read => Dispatcher::Read,
                    network::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "winafl",
            "WinAFL binaries (`UMBRA_WINAFL_DIR` or `C:\\Dev\\winafl`) and DynamoRIO (`UMBRA_DYNAMORIO_DIR` or `C:\\Dev\\dynamorio`); `inspect_output` works offline.",
            fuzzing::catalogue::winafl_entries(),
            HandlerKind::FuzzingWinAfl,
        ),
        (
            "aflpp",
            "AFL++ tools (`UMBRA_AFLPP_DIR`, PATH, or WSL); `inspect_output` works offline.",
            fuzzing::catalogue::aflpp_entries(),
            HandlerKind::FuzzingAflpp,
        ),
        (
            "cape",
            "CAPEv2 server (`UMBRA_CAPE_URL` / `base_url`) for live HTTP ops; `inspect_report` and `extract_iocs` work offline.",
            fuzzing::catalogue::cape_entries(),
            HandlerKind::FuzzingCape,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("fuzzing.{tool}.{}", entry.operation),
                category: "fuzzing".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    fuzzing::catalogue::Dispatcher::Read => Dispatcher::Read,
                    fuzzing::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "smt",
            "Isolated solver Python env (`UMBRA_SOLVER_PYTHON`, uv `umbra-solver`, or Python with bitwuzla and z3-solver).",
            solver::catalogue::smt_entries(),
            HandlerKind::SolverSmt,
        ),
        (
            "sat",
            "Isolated solver Python env (`UMBRA_SOLVER_PYTHON`, uv `umbra-solver`, or Python with python-sat, pycryptosat, and ortools).",
            solver::catalogue::sat_entries(),
            HandlerKind::SolverSat,
        ),
        (
            "algebra",
            "Embedded pure-Rust GF(2) engine works without Python; other operations require `umbra-solver` (python-flint, sympy, gmpy2).",
            solver::catalogue::algebra_entries(),
            HandlerKind::SolverAlgebra,
        ),
        (
            "mba",
            "Isolated solver Python env (`UMBRA_SOLVER_PYTHON`, uv `umbra-solver`, or Python with bitwuzla and z3-solver).",
            solver::catalogue::mba_entries(),
            HandlerKind::SolverMba,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("solver.{tool}.{}", entry.operation),
                category: "solver".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    solver::catalogue::Dispatcher::Read => Dispatcher::Read,
                    solver::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "jadx",
            "JADX CLI (`UMBRA_JADX_PATH`, `C:\\Dev\\jadx\\bin\\jadx.bat`, or PATH) + Java; `inspect` and `search` work offline.",
            android::catalogue::jadx_entries(),
            HandlerKind::AndroidJadx,
        ),
        (
            "apktool",
            "Apktool JAR (`UMBRA_APKTOOL_PATH`, `C:\\Dev\\apktool\\apktool.jar`, or PATH) + Java; `inspect_manifest` works offline.",
            android::catalogue::apktool_entries(),
            HandlerKind::AndroidApktool,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("android.{tool}.{}", entry.operation),
                category: "android".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    android::catalogue::Dispatcher::Read => Dispatcher::Read,
                    android::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    for (tool, prereq, entries, handler) in [
        (
            "il2cpp",
            "Built-in pure-Rust engine (no external dumper required); `apply_to_ida` requires an open `static.ida` session.",
            unity::catalogue::il2cpp_entries(),
            HandlerKind::UnityIl2Cpp,
        ),
        (
            "cpp2il",
            "Cpp2IL CLI (`UMBRA_CPP2IL_PATH`, `C:\\Dev\\cpp2il\\Cpp2IL.exe`, or PATH); `inspect_metadata` works offline.",
            unity::catalogue::cpp2il_entries(),
            HandlerKind::UnityCpp2Il,
        ),
        (
            "il2cppdumper",
            "Il2CppDumper (`UMBRA_IL2CPPDUMPER_PATH`, `C:\\Dev\\il2cppdumper\\Il2CppDumper.exe`, or PATH); `query_dump` works offline.",
            unity::catalogue::il2cppdumper_entries(),
            HandlerKind::UnityIl2CppDumper,
        ),
        (
            "il2cpp_dumper_rs",
            "il2cpp_dumper (`UMBRA_IL2CPP_DUMPER_RS_PATH`, `C:\\Dev\\il2cpp-dumper-rs\\il2cpp_dumper.exe`, or PATH); `query_dump` works offline.",
            unity::catalogue::il2cpp_dumper_rs_entries(),
            HandlerKind::UnityIl2CppDumperRs,
        ),
        (
            "assetripper",
            "AssetRipper (`UMBRA_ASSETRIPPER_PATH`, `C:\\Dev\\assetripper\\AssetRipper.GUI.Free.exe`, or PATH); `inspect` works offline.",
            unity::catalogue::assetripper_entries(),
            HandlerKind::UnityAssetRipper,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("unity.{tool}.{}", entry.operation),
                category: "unity".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    unity::catalogue::Dispatcher::Read => Dispatcher::Read,
                    unity::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    items.push(OperationDef {
        id: "replay.ttd.open".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "open".into(),
        description: "Open a Windows TTD (.run) trace file for replay.".into(),
        effects: "Opens a trace session and loads TTD replay engine state.".into(),
        prerequisites: "Valid .run trace path and Windows TTD replay libraries.".into(),
        mutates_state: true,
        session_required: false,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(TtdOpenArgs).to_value(),
        handler: HandlerKind::TtdOpen,
    });
    items.push(OperationDef {
        id: "replay.ttd.seek".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "seek".into(),
        description: "Seek an opened TTD trace cursor to a sequence:step position.".into(),
        effects: "Mutates the active TTD replay cursor position.".into(),
        prerequisites: "Open TTD session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(TtdSeekArgs).to_value(),
        handler: HandlerKind::TtdSeek,
    });
    items.push(OperationDef {
        id: "replay.ttd.close".into(),
        category: "replay".into(),
        tool: "ttd".into(),
        operation: "close".into(),
        description: "Close an opened TTD replay session and free its cursor.".into(),
        effects: "Destroys TTD session state and releases replay resources.".into(),
        prerequisites: "Open TTD session_id.".into(),
        mutates_state: true,
        session_required: true,
        dispatcher: Dispatcher::Call,
        limitations: None,
        schema: schemars::schema_for!(EmptyArgs).to_value(),
        handler: HandlerKind::TtdClose,
    });
    items.push(OperationDef {
        id: "symbols.pdb.resolve_type".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "resolve_type".into(),
        description:
            "Resolve a named struct, union, or enum layout directly from an offline PDB file."
                .into(),
        effects: "Read-only offline PDB file inspection.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbResolveTypeArgs).to_value(),
        handler: HandlerKind::PdbResolveType,
    });
    items.push(OperationDef {
        id: "symbols.pdb.list_types".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "list_types".into(),
        description: "Enumerate named types directly from an offline PDB file.".into(),
        effects: "Read-only offline PDB file inspection.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbListTypesArgs).to_value(),
        handler: HandlerKind::PdbListTypes,
    });
    items.push(OperationDef {
        id: "symbols.pdb.inspect".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "inspect".into(),
        description: "Inspect offline PDB metadata including GUID, age, machine type, module count, type count, and symbol counts.".into(),
        effects: "Read-only offline PDB file inspection.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbInspectArgs).to_value(),
        handler: HandlerKind::PdbInspect,
    });
    items.push(OperationDef {
        id: "symbols.pdb.modules".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "modules".into(),
        description: "List compiland module names and object files from an offline PDB with substring filtering and pagination.".into(),
        effects: "Read-only offline PDB module enumeration.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Paginated (default limit 100, max 500; bounded at 100000 collected modules).".into()),
        schema: schemars::schema_for!(PdbModulesArgs).to_value(),
        handler: HandlerKind::PdbModules,
    });
    items.push(OperationDef {
        id: "symbols.pdb.search_symbols".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "search_symbols".into(),
        description: "Search public, procedure, and data symbols in an offline PDB with resolved RVAs and module context.".into(),
        effects: "Read-only offline PDB symbol table search.".into(),
        prerequisites: "Readable PDB file path.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: Some("Paginated (default limit 100, max 500; bounded at 100000 collected symbols).".into()),
        schema: schemars::schema_for!(PdbSearchSymbolsArgs).to_value(),
        handler: HandlerKind::PdbSearchSymbols,
    });
    items.push(OperationDef {
        id: "symbols.pdb.symbol_at".into(),
        category: "symbols".into(),
        tool: "pdb".into(),
        operation: "symbol_at".into(),
        description:
            "Resolve a PE RVA to the exact or nearest preceding symbol in an offline PDB file."
                .into(),
        effects: "Read-only offline PDB RVA lookup.".into(),
        prerequisites: "Readable PDB file path and non-negative 32-bit RVA.".into(),
        mutates_state: false,
        session_required: false,
        dispatcher: Dispatcher::Read,
        limitations: None,
        schema: schemars::schema_for!(PdbSymbolAtArgs).to_value(),
        handler: HandlerKind::PdbSymbolAt,
    });
    for (tool, prereq, entries, handler) in [
        (
            "llvm_pdb",
            "LLVM `llvm-pdbutil` executable via UMBRA_LLVM_PDBUTIL, PATH, or LLVM install.",
            symbols::catalogue::llvm_pdb_entries(),
            HandlerKind::SymbolsLlvmPdb,
        ),
        (
            "dia",
            "Windows `msdia140.dll` via UMBRA_DIA_DLL or Visual Studio DIA SDK.",
            symbols::catalogue::dia_entries(),
            HandlerKind::SymbolsDia,
        ),
    ] {
        for entry in entries {
            items.push(OperationDef {
                id: format!("symbols.{tool}.{}", entry.operation),
                category: "symbols".into(),
                tool: tool.into(),
                operation: entry.operation.into(),
                description: entry.description.into(),
                effects: entry.effects.into(),
                prerequisites: prereq.into(),
                mutates_state: entry.mutates_state,
                session_required: entry.session_required,
                dispatcher: match entry.dispatcher {
                    symbols::catalogue::Dispatcher::Read => Dispatcher::Read,
                    symbols::catalogue::Dispatcher::Call => Dispatcher::Call,
                },
                limitations: entry.limitations.map(str::to_string),
                schema: entry.schema,
                handler,
            });
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    items
}

fn validate_non_empty(value: &str, name: &str) -> Result<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(DebugError::InvalidParameter {
            message: format!("{name} must be non-empty without NUL"),
        });
    }
    Ok(())
}

fn matches_qualified_name(value: &str, prefix: &str, name: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('.'))
        == Some(name)
}

struct ToolGroup<'a> {
    category: &'a str,
    name: &'a str,
    id: String,
    members: Vec<usize>,
    summary: Value,
}

impl ToolGroup<'_> {
    fn candidate(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "tool": self.name,
            "operation_count": self.members.len(),
        })
    }

    fn includes(&self, entry: &OperationDef) -> bool {
        self.category == entry.category && self.name == entry.tool
    }
}

#[derive(Default)]
struct HelpIndex<'a> {
    search: OnceLock<SearchIndex>,
    browse: OnceLock<BrowseIndex<'a>>,
}

pub fn help(params: UmbraHelp) -> Result<Value> {
    static INDEX: LazyLock<HelpIndex<'static>> = LazyLock::new(HelpIndex::default);
    help_indexed(&OPERATIONS, params, &INDEX)
}

pub fn help_with(entries: &[OperationDef], params: UmbraHelp) -> Result<Value> {
    help_indexed(entries, params, &HelpIndex::default())
}

fn help_indexed<'a>(
    entries: &'a [OperationDef],
    params: UmbraHelp,
    index: &HelpIndex<'a>,
) -> Result<Value> {
    if params.limit == 0 || params.limit > 100 {
        return Err(DebugError::InvalidParameter {
            message: "limit must be between 1 and 100".into(),
        });
    }
    if let Some(ref cat) = params.category {
        validate_non_empty(cat, "category")?;
        if !entries.iter().any(|e| e.category == *cat) {
            return Err(DebugError::NotSupported {
                message: format!("Unknown category '{cat}'. Use umbra_help to list categories."),
            });
        }
    }

    let resolved_tool = if let Some(ref raw_tool) = params.tool {
        validate_non_empty(raw_tool, "tool")?;
        let browse = index.browse.get_or_init(|| BrowseIndex::new(entries));
        let mut matching = browse.tools.iter().filter(|group| {
            params
                .category
                .as_deref()
                .is_none_or(|cat| group.category == cat)
                && (group.name == raw_tool || group.id == *raw_tool)
        });
        let first = matching.next().ok_or_else(|| DebugError::NotSupported {
            message: format!("Unknown tool '{raw_tool}'. Use umbra_help to list available tools."),
        })?;
        if let Some(second) = matching.next() {
            let candidates: Vec<_> = [first, second]
                .into_iter()
                .chain(matching)
                .map(ToolGroup::candidate)
                .collect();
            return Ok(json!({
                "ambiguous": true,
                "kind": "tool",
                "name": raw_tool,
                "candidates": candidates,
            }));
        }
        Some(first)
    } else {
        None
    };

    if let Some(ref raw_id) = params.id {
        validate_non_empty(raw_id, "id")?;
        let scoped = |e: &&OperationDef| {
            params
                .category
                .as_deref()
                .is_none_or(|cat| e.category == cat)
                && resolved_tool.is_none_or(|group| group.includes(e))
        };
        if let Some(exact) = entries.iter().filter(scoped).find(|e| e.id == *raw_id) {
            return Ok(exact.detail_json());
        }
        let matches: Vec<&OperationDef> = entries
            .iter()
            .filter(scoped)
            .filter(|e| {
                e.operation == *raw_id || matches_qualified_name(raw_id, &e.tool, &e.operation)
            })
            .collect();
        if matches.len() > 1 {
            return Ok(json!({
                "ambiguous": true,
                "kind": "operation",
                "name": raw_id,
                "candidates": matches.into_iter().map(OperationDef::summary_json).collect::<Vec<_>>(),
            }));
        }
        if let Some(single) = matches.into_iter().next() {
            return Ok(single.detail_json());
        }
        return Err(DebugError::InvalidParameter {
            message: format!("Unknown Umbra operation '{raw_id}'"),
        });
    }

    if let Some(ref op_name) = params.operation {
        validate_non_empty(op_name, "operation")?;
        let matches: Vec<&OperationDef> = entries
            .iter()
            .filter(|e| {
                (params
                    .category
                    .as_deref()
                    .is_none_or(|cat| e.category == cat))
                    && (resolved_tool.is_none_or(|group| group.includes(e)))
                    && (e.operation == *op_name || e.id == *op_name)
            })
            .collect();
        if matches.is_empty() {
            return Err(DebugError::InvalidParameter {
                message: format!("Unknown Umbra operation '{op_name}'"),
            });
        }
        if matches.len() > 1 {
            return Ok(json!({
                "ambiguous": true,
                "kind": "operation",
                "name": op_name,
                "candidates": matches.into_iter().map(OperationDef::summary_json).collect::<Vec<_>>(),
            }));
        }
        return Ok(matches[0].detail_json());
    }

    if let Some(ref raw_query) = params.query {
        let lowered = raw_query.trim().to_lowercase();
        if lowered.is_empty() || lowered.contains('\0') {
            return Err(DebugError::InvalidParameter {
                message: "query must be non-empty without NUL".into(),
            });
        }
        let terms: Vec<&str> = lowered.split_whitespace().collect();
        let search = index.search.get_or_init(|| SearchIndex::new(entries));
        let mut scored = search.matches(
            entries,
            &terms,
            params.category.as_deref(),
            resolved_tool.map(|group| group.members.as_slice()),
        );
        let total = scored.len();
        if params.offset < total {
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        }
        let ops: Vec<Value> = scored
            .into_iter()
            .skip(params.offset)
            .take(params.limit)
            .map(|(_, e)| e.summary_json())
            .collect();
        let end = params.offset.saturating_add(ops.len());
        let mut result = json!({
            "query": raw_query.trim(),
            "total": total,
            "offset": params.offset,
            "next_offset": (end < total).then_some(end),
        });
        result["operations"] = Value::Array(ops);
        return Ok(result);
    }

    if let Some(group) = resolved_tool {
        let total = group.members.len();
        let ops: Vec<_> = group
            .members
            .iter()
            .skip(params.offset)
            .take(params.limit)
            .map(|&i| entries[i].summary_json())
            .collect();
        let end = params.offset.saturating_add(ops.len());
        let mut result = json!({
            "tool": group.id,
            "total": total,
            "offset": params.offset,
            "next_offset": (end < total).then_some(end),
        });
        result["operations"] = Value::Array(ops);
        return Ok(result);
    }

    let browse = index.browse.get_or_init(|| BrowseIndex::new(entries));
    let rows = if let Some(ref cat) = params.category {
        &browse.tools[browse.ranges[cat].clone()]
    } else {
        &browse.tools[..]
    };
    let total = rows.len();
    let start = params.offset.min(total);
    let end = start.saturating_add(params.limit).min(total);
    let page = Value::Array(
        rows[start..end]
            .iter()
            .map(|group| group.summary.clone())
            .collect(),
    );
    let next = (end < total).then_some(end);
    if let Some(ref cat) = params.category {
        let mut result = json!({
            "category": cat,
            "total": total,
            "offset": params.offset,
            "next_offset": next,
        });
        result["tools"] = page;
        return Ok(result);
    }
    let mut result = json!({
        "hierarchy": "Umbra -> Category -> Tool -> Operation",
        "total_tools": total,
        "next_offset": next,
        "dispatchers": {
            "umbra_read": "Read-only inspection and reference operations (accepts canonical id).",
            "umbra_call": "Mutating, lifecycle, execution, and scripting operations (accepts canonical id).",
        },
        "discovery": "Browse by category or tool, search globally with query, or fetch an exact operation schema by id. Call via umbra_read or umbra_call using canonical '<category>.<tool>.<operation>' IDs.",
    });
    result["categories"] = Value::Array(browse.categories.clone());
    result["tools"] = page;
    Ok(result)
}

struct BrowseIndex<'a> {
    tools: Vec<ToolGroup<'a>>,
    categories: Vec<Value>,
    ranges: BTreeMap<String, std::ops::Range<usize>>,
}

impl<'a> BrowseIndex<'a> {
    fn new(entries: &'a [OperationDef]) -> Self {
        let mut grouped: BTreeMap<&str, BTreeMap<&str, Vec<usize>>> = BTreeMap::new();
        for (i, entry) in entries.iter().enumerate() {
            grouped
                .entry(&entry.category)
                .or_default()
                .entry(&entry.tool)
                .or_default()
                .push(i);
        }
        let mut categories = Vec::with_capacity(grouped.len());
        let mut ranges = BTreeMap::new();
        let mut tools = Vec::new();
        for (cat, group) in grouped {
            let start = tools.len();
            let mut operations = 0;
            for (short, members) in group {
                operations += members.len();
                let reads = members
                    .iter()
                    .filter(|&&i| entries[i].dispatcher == Dispatcher::Read)
                    .count();
                let calls = members.len() - reads;
                let id = format!("{cat}.{short}");
                let meta = TOOLS.iter().find(|t| t.category == cat && t.tool == short);
                let summary = json!({
                    "id": id,
                    "category": cat,
                    "tool": short,
                    "description": meta.map(|m| m.description).unwrap_or("Umbra tool."),
                    "runtime": meta.map(|m| m.runtime).unwrap_or("Checked on session creation."),
                    "read_operations": reads,
                    "call_operations": calls,
                });
                tools.push(ToolGroup {
                    category: cat,
                    name: short,
                    id,
                    members,
                    summary,
                });
            }
            let desc = CATEGORIES
                .iter()
                .find(|c| c.name == cat)
                .map_or("Umbra tool category.", |c| c.description);
            categories.push(json!({
                "category": cat,
                "description": desc,
                "tool_count": tools.len() - start,
                "operation_count": operations,
            }));
            ranges.insert(cat.to_owned(), start..tools.len());
        }
        Self {
            tools,
            categories,
            ranges,
        }
    }
}

pub fn wrong_dispatcher_result(
    id: &str,
    attempted: Dispatcher,
    accepted: Dispatcher,
    reason: &str,
) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "error": {
            "code": "WRONG_DISPATCHER",
            "message": format!(
                "Operation '{id}' cannot run through {}; use {} ({reason})",
                attempted.as_str(),
                accepted.as_str()
            ),
            "id": id,
            "attempted_dispatcher": attempted.as_str(),
            "accepted_dispatcher": accepted.as_str(),
        }
    }))
}

fn non_canonical_error(entries: &[OperationDef], supplied: &str) -> CallToolResult {
    let candidates: Vec<Value> = entries
        .iter()
        .filter(|e| {
            e.operation == supplied || matches_qualified_name(supplied, &e.tool, &e.operation)
        })
        .map(|e| json!({"id": e.id, "dispatcher": e.dispatcher.as_str()}))
        .collect();
    CallToolResult::structured_error(json!({
        "error": {
            "code": "INVALID_ARGUMENT",
            "message": format!(
                "Canonical operation ID '<category>.<tool>.<operation>' is required; got '{supplied}'"
            ),
            "id": supplied,
            "candidates": candidates,
        }
    }))
}

fn is_canonical_id(id: &str) -> bool {
    let mut parts = id.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(cat), Some(tool), Some(op), None) => {
            !cat.is_empty() && !tool.is_empty() && !op.is_empty()
        }
        _ => false,
    }
}

pub fn validate_read_admission(
    def: &OperationDef,
    arguments: &Value,
) -> std::result::Result<(), &'static str> {
    if def.mutates_state || def.dispatcher != Dispatcher::Read {
        return Err("operation mutates state or runs execution/scripting");
    }
    if matches!(
        def.handler,
        HandlerKind::EtwStart
            | HandlerKind::EtwStop
            | HandlerKind::EtwEvents
            | HandlerKind::TtdOpen
            | HandlerKind::TtdSeek
            | HandlerKind::TtdClose
    ) {
        return Err("handler changes trace or replay state");
    }
    if def.operation == "symbols_path"
        || def.operation == "execute_python"
        || def.operation == "evaluate"
        || def.operation == "command"
    {
        return Err("operation can mutate target, session, or host state");
    }
    if let Some(obj) = arguments.as_object() {
        if obj.contains_key("path") && def.category == "native" {
            return Err("native inspection operations cannot supply state-changing paths");
        }
    }
    Ok(())
}

async fn run_blocking_op<F>(label: &'static str, work: F) -> Result<Value>
where
    F: FnOnce() -> Result<Value> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(res) => res,
        Err(e) => Err(DebugError::Com {
            message: format!("{label} task panicked: {e}"),
        }),
    }
}

pub async fn dispatch(
    mode: Dispatcher,
    server: &DebugMcpServer,
    params: UmbraDispatch,
) -> CallToolResult {
    let trimmed = params.id.trim();
    if !is_canonical_id(trimmed) {
        return non_canonical_error(&OPERATIONS, trimmed);
    }
    let Ok(index) = OPERATIONS.binary_search_by(|entry| entry.id.as_str().cmp(trimmed)) else {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: format!("Unknown Umbra operation '{trimmed}'"),
        }));
    };
    let def = &OPERATIONS[index];
    if def.dispatcher != mode {
        return wrong_dispatcher_result(
            &def.id,
            mode,
            def.dispatcher,
            if def.dispatcher == Dispatcher::Call {
                "requires umbra_call"
            } else {
                "read-only operation requires umbra_read"
            },
        );
    }
    if mode == Dispatcher::Read {
        if let Err(reason) = validate_read_admission(def, &params.arguments) {
            return wrong_dispatcher_result(&def.id, mode, Dispatcher::Call, reason);
        }
    }
    if !params.arguments.is_object() {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: "arguments must be an object".into(),
        }));
    }
    let session_id = params.session_id.as_deref();
    if def.session_required && session_id.map(str::trim).unwrap_or_default().is_empty() {
        return crate::shared::to_call_tool_result(Err(DebugError::InvalidParameter {
            message: "session_id is required for this operation".into(),
        }));
    }
    let DebugMcpServer {
        session_manager,
        ttd_manager,
        static_manager,
        frida_manager,
        emulation_manager,
        procmon_manager,
        ghidra_manager,
        binja_manager,
        network_manager,
        il2cpp_manager,
        nativeaot_manager,
    } = server;
    let res = match def.handler {
        HandlerKind::NativeDbgEng => {
            crate::native::dispatch_dbgeng(
                session_manager,
                &def.operation,
                session_id,
                params.arguments,
            )
            .await
        }
        HandlerKind::NativeBackend => {
            session_manager
                .backends
                .call(&def.tool, &def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticIda => {
            static_manager
                .call(&def.tool, &def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticGhidra => {
            ghidra_manager
                .dispatch(&def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticBinja => {
            binja_manager
                .dispatch(&def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::StaticBinary => {
            let op = def.operation.clone();
            let args = params.arguments;
            run_blocking_op("Static binary", move || {
                static_backends::binary::dispatch(&op, args)
            })
            .await
        }
        HandlerKind::StaticBinaryVerifyIdentity => {
            crate::correlation::verify_identity(
                session_manager,
                static_manager,
                frida_manager,
                params.arguments,
            )
            .await
        }
        HandlerKind::StaticBinaryCorrelateAddress => {
            crate::correlation::correlate_address(
                session_manager,
                static_manager,
                frida_manager,
                params.arguments,
            )
            .await
        }
        HandlerKind::StaticDie => {
            static_backends::die::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticYara => {
            static_backends::yara::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticCapa => {
            static_backends::capa::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticFloss => {
            static_backends::floss::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticIlspy => {
            static_backends::ilspy::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticLief => {
            static_backends::lief::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticPefile => {
            static_backends::pefile::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticBinwalk => {
            static_backends::binwalk::dispatch(&def.operation, params.arguments).await
        }
        HandlerKind::StaticCapstone => {
            let op = def.operation.clone();
            let args = params.arguments;
            run_blocking_op("Capstone disassembly", move || {
                static_backends::capstone::dispatch(&op, args)
            })
            .await
        }
        HandlerKind::StaticIced => {
            let op = def.operation.clone();
            let args = params.arguments;
            run_blocking_op("iced-x86 analysis", move || {
                static_backends::iced::dispatch(&op, args)
            })
            .await
        }
        HandlerKind::StaticYaxpeax => {
            let op = def.operation.clone();
            let args = params.arguments;
            run_blocking_op("yaxpeax-x86 disassembly", move || {
                static_backends::yaxpeax::dispatch(&op, args)
            })
            .await
        }
        HandlerKind::StaticNativeAot => {
            if def.operation == "apply_to_ida" {
                crate::nativeaot_bridge::apply_to_ida(
                    nativeaot_manager,
                    static_manager,
                    params.arguments,
                )
                .await
            } else {
                nativeaot_manager
                    .dispatch(&def.operation, params.arguments)
                    .await
            }
        }
        HandlerKind::StaticZydisDisassemble => {
            match serde_json::from_value::<ZydisDisassembleArgs>(params.arguments) {
                Ok(args) => zydis_disassemble(
                    &args.bytes,
                    args.address.map(|a| a.0).unwrap_or(0),
                    &args.arch,
                ),
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::StaticZydisDisassembleFile => {
            let op = def.operation.clone();
            let args = params.arguments;
            run_blocking_op("Static disassembly", move || {
                static_backends::disasm::dispatch(&op, args)
            })
            .await
        }
        HandlerKind::EtwStart => match serde_json::from_value::<EtwStartArgs>(params.arguments) {
            Ok(args) => etw_start(
                session_manager,
                session_id.unwrap_or_default(),
                &args.provider_name,
            )
            .await
            .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::EtwStop => match serde_json::from_value::<EmptyArgs>(params.arguments) {
            Ok(_) => etw_stop(session_manager, session_id.unwrap_or_default())
                .await
                .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::EtwEvents => match serde_json::from_value::<EtwEventsArgs>(params.arguments) {
            Ok(args) => etw_events(session_manager, session_id.unwrap_or_default(), args.limit)
                .await
                .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::EtwListProviders => {
            match serde_json::from_value::<EtwListProvidersArgs>(params.arguments) {
                Ok(args) => {
                    run_blocking_op("ETW provider enumeration", move || {
                        etw::list_providers(args.filter.as_deref(), args.offset, args.limit)
                    })
                    .await
                }
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::InstrumentationProcmon => {
            procmon_manager
                .dispatch(&def.operation, params.arguments)
                .await
        }
        HandlerKind::InstrumentationFrida => {
            frida_manager
                .call(&def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::InstrumentationDynamoRio => {
            instrumentation::call_dynamorio(&def.operation, params.arguments).await
        }
        HandlerKind::InstrumentationQbdi => {
            instrumentation::call_qbdi(&def.operation, params.arguments).await
        }
        HandlerKind::EmulationUnicorn => {
            emulation_manager
                .call_unicorn(&def.operation, session_id, params.arguments)
                .await
        }
        HandlerKind::EmulationSpeakeasy => {
            emulation::call_speakeasy(&def.operation, params.arguments).await
        }
        HandlerKind::EmulationAngr => emulation::call_angr(&def.operation, params.arguments).await,
        HandlerKind::EmulationTriton => {
            emulation::call_triton(&def.operation, params.arguments).await
        }
        HandlerKind::EmulationQiling => {
            emulation::call_qiling(&def.operation, params.arguments).await
        }
        HandlerKind::ComparisonBinExport => {
            comparison::call_binexport(&def.operation, params.arguments).await
        }
        HandlerKind::ComparisonBinDiff => {
            comparison::call_bindiff(&def.operation, params.arguments).await
        }
        HandlerKind::ComparisonDiaphora => {
            comparison::call_diaphora(&def.operation, params.arguments).await
        }
        HandlerKind::ForensicsMemProcFs => {
            forensics::call_memprocfs(&def.operation, params.arguments).await
        }
        HandlerKind::ForensicsVolatility => {
            forensics::call_volatility(&def.operation, params.arguments).await
        }
        HandlerKind::NetworkTshark => network::call_tshark(&def.operation, params.arguments).await,
        HandlerKind::NetworkMitmproxy => {
            network::call_mitmproxy(network_manager, &def.operation, params.arguments).await
        }
        HandlerKind::FuzzingWinAfl => fuzzing::call_winafl(&def.operation, params.arguments).await,
        HandlerKind::FuzzingAflpp => fuzzing::call_aflpp(&def.operation, params.arguments).await,
        HandlerKind::FuzzingCape => fuzzing::call_cape(&def.operation, params.arguments).await,
        HandlerKind::SolverSmt => solver::call_smt(&def.operation, params.arguments).await,
        HandlerKind::SolverSat => solver::call_sat(&def.operation, params.arguments).await,
        HandlerKind::SolverAlgebra => solver::call_algebra(&def.operation, params.arguments).await,
        HandlerKind::SolverMba => solver::call_mba(&def.operation, params.arguments).await,
        HandlerKind::AndroidJadx => android::call_jadx(&def.operation, params.arguments).await,
        HandlerKind::AndroidApktool => {
            android::call_apktool(&def.operation, params.arguments).await
        }
        HandlerKind::UnityIl2Cpp => {
            if def.operation == "apply_to_ida" {
                crate::il2cpp_bridge::apply_to_ida(il2cpp_manager, static_manager, params.arguments)
                    .await
            } else {
                il2cpp_manager
                    .dispatch(&def.operation, params.arguments)
                    .await
            }
        }
        HandlerKind::UnityCpp2Il => unity::call_cpp2il(&def.operation, params.arguments).await,
        HandlerKind::UnityIl2CppDumper => {
            unity::call_il2cppdumper(&def.operation, params.arguments).await
        }
        HandlerKind::UnityIl2CppDumperRs => {
            unity::call_il2cpp_dumper_rs(&def.operation, params.arguments).await
        }
        HandlerKind::UnityAssetRipper => {
            unity::call_assetripper(&def.operation, params.arguments).await
        }
        HandlerKind::TtdOpen => match serde_json::from_value::<TtdOpenArgs>(params.arguments) {
            Ok(args) => ttd_open(ttd_manager, &args.trace_path, args.session_id)
                .await
                .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::TtdSeek => match serde_json::from_value::<TtdSeekArgs>(params.arguments) {
            Ok(args) => ttd_seek(
                ttd_manager,
                session_id.unwrap_or_default(),
                args.sequence,
                args.step,
            )
            .await
            .and_then(serialize),
            Err(e) => Err(e.into()),
        },
        HandlerKind::TtdClose => match serde_json::from_value::<EmptyArgs>(params.arguments) {
            Ok(_) => ttd_close(ttd_manager, session_id.unwrap_or_default())
                .await
                .map(|msg| json!({"status": msg})),
            Err(e) => Err(e.into()),
        },
        HandlerKind::PdbResolveType => {
            match serde_json::from_value::<PdbResolveTypeArgs>(params.arguments) {
                Ok(args) => pdb_resolve_type(&args.pdb_path, &args.type_name).and_then(serialize),
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::PdbListTypes => {
            match serde_json::from_value::<PdbListTypesArgs>(params.arguments) {
                Ok(args) => pdb_list_types(&args.pdb_path)
                    .map(|types| json!({"pdb_path": args.pdb_path, "types": types})),
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::PdbInspect => match serde_json::from_value::<PdbInspectArgs>(params.arguments)
        {
            Ok(args) => {
                run_blocking_op("PDB inspect", move || symbols::inspect_pdb(&args.pdb_path)).await
            }
            Err(e) => Err(e.into()),
        },
        HandlerKind::PdbModules => match serde_json::from_value::<PdbModulesArgs>(params.arguments)
        {
            Ok(args) => {
                run_blocking_op("PDB modules", move || {
                    symbols::list_modules_in_pdb(
                        &args.pdb_path,
                        args.filter.as_deref(),
                        args.offset,
                        args.limit,
                    )
                })
                .await
            }
            Err(e) => Err(e.into()),
        },
        HandlerKind::PdbSearchSymbols => {
            match serde_json::from_value::<PdbSearchSymbolsArgs>(params.arguments) {
                Ok(args) => {
                    run_blocking_op("PDB symbol search", move || {
                        symbols::search_symbols_in_pdb(
                            &args.pdb_path,
                            args.query.as_deref(),
                            &args.kind,
                            args.offset,
                            args.limit,
                        )
                    })
                    .await
                }
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::PdbSymbolAt => {
            match serde_json::from_value::<PdbSymbolAtArgs>(params.arguments) {
                Ok(args) => {
                    run_blocking_op("PDB symbol lookup", move || {
                        symbols::symbol_at_rva_in_pdb(&args.pdb_path, args.rva.0)
                    })
                    .await
                }
                Err(e) => Err(e.into()),
            }
        }
        HandlerKind::SymbolsLlvmPdb => {
            symbols::call_llvm_pdb(&def.operation, params.arguments).await
        }
        HandlerKind::SymbolsDia => symbols::call_dia(&def.operation, params.arguments).await,
    };
    crate::shared::to_call_tool_result(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn setup_matches_catalogue_and_registered_operations() {
        let mut categories = BTreeSet::new();
        let mut tools = BTreeSet::new();
        for (category, names) in umbra_setup::catalogue() {
            assert!(categories.insert(category), "duplicate category {category}");
            for &name in names {
                assert!(
                    tools.insert((category, name)),
                    "duplicate {category}.{name}"
                );
            }
        }
        assert_eq!(categories.len(), CATEGORIES.len());
        assert_eq!(categories, CATEGORIES.iter().map(|c| c.name).collect());
        assert_eq!(tools.len(), TOOLS.len());
        assert_eq!(tools, TOOLS.iter().map(|t| (t.category, t.tool)).collect());
        let ops = operations();
        let registered = ops
            .iter()
            .map(|op| (op.category.as_str(), op.tool.as_str()))
            .collect();
        assert_eq!(tools, registered);
    }

    #[test]
    fn canonical_ids_are_unique_and_complete() {
        let ops = operations();
        let ids: BTreeSet<_> = ops.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids.len(), ops.len());
        for expected in [
            "static.binary.inspect",
            "static.binary.sections",
            "static.binary.imports",
            "static.binary.exports",
            "static.binary.strings",
            "static.binary.translate_address",
            "static.binary.verify_identity",
            "static.binary.correlate_address",
            "static.die.scan",
            "static.die.entropy",
            "static.yara.scan",
            "static.capa.analyze",
            "static.floss.analyze",
            "static.ilspy.types",
            "static.ilspy.metadata",
            "static.ilspy.decompile",
            "static.lief.inspect",
            "static.lief.symbols",
            "static.lief.patch",
            "static.pefile.inspect",
            "static.pefile.resources",
            "static.binwalk.scan",
            "static.binwalk.extract",
            "static.capstone.disassemble",
            "static.capstone.disassemble_file",
            "static.iced.analyze",
            "static.iced.analyze_file",
            "static.iced.relocate",
            "static.yaxpeax.disassemble",
            "static.yaxpeax.disassemble_file",
            "static.zydis.disassemble",
            "static.zydis.disassemble_file",
            "static.ida.open_database",
            "static.ida.list_databases",
            "static.ida.reference",
            "static.ida.execute_python",
            "static.ida.save_database",
            "static.ida.close_database",
            "static.ida.strings",
            "static.ghidra.open_program",
            "static.ghidra.decompile",
            "static.ghidra.rename",
            "static.ghidra.save_program",
            "static.ghidra.close_program",
            "static.binja.open_binary",
            "static.binja.decompile",
            "static.binja.rename",
            "static.binja.save_database",
            "static.binja.close_binary",
            "native.gdb.list_sessions",
            "native.dbgeng.read_memory",
            "instrumentation.etw.list_providers",
            "instrumentation.procmon.capture",
            "instrumentation.procmon.start",
            "instrumentation.procmon.stop",
            "instrumentation.procmon.export",
            "instrumentation.procmon.inspect",
            "instrumentation.procmon.events",
            "instrumentation.frida.processes",
            "instrumentation.frida.spawn",
            "instrumentation.frida.modules",
            "instrumentation.frida.read_bytes",
            "instrumentation.frida.load_script",
            "instrumentation.frida.events",
            "instrumentation.dynamorio.parse_drcov",
            "instrumentation.dynamorio.coverage",
            "instrumentation.dynamorio.trace",
            "instrumentation.dynamorio.run",
            "instrumentation.qbdi.info",
            "instrumentation.qbdi.trace_shellcode",
            "instrumentation.qbdi.trace_export",
            "instrumentation.qbdi.coverage",
            "emulation.unicorn.create",
            "emulation.unicorn.load_binary",
            "emulation.unicorn.read_memory",
            "emulation.unicorn.run",
            "emulation.unicorn.snapshot",
            "emulation.speakeasy.emulate_pe",
            "emulation.speakeasy.emulate_shellcode",
            "emulation.angr.cfg",
            "emulation.angr.solve_path",
            "emulation.angr.disassemble_block",
            "emulation.triton.taint_trace",
            "emulation.triton.solve_constraints",
            "emulation.qiling.emulate_shellcode",
            "emulation.qiling.emulate_binary",
            "comparison.binexport.export",
            "comparison.binexport.inspect",
            "comparison.binexport.function_cfg",
            "comparison.bindiff.diff",
            "comparison.bindiff.inspect",
            "comparison.bindiff.function_diff",
            "comparison.diaphora.export",
            "comparison.diaphora.diff",
            "comparison.diaphora.inspect",
            "forensics.memprocfs.info",
            "forensics.memprocfs.processes",
            "forensics.memprocfs.modules",
            "forensics.memprocfs.read_memory",
            "forensics.memprocfs.vfs_list",
            "forensics.memprocfs.vfs_read",
            "forensics.volatility.info",
            "forensics.volatility.plugins",
            "forensics.volatility.run_plugin",
            "network.tshark.info",
            "network.tshark.summary",
            "network.tshark.packets",
            "network.tshark.follow_stream",
            "network.tshark.conversations",
            "network.tshark.export_objects",
            "network.tshark.capture",
            "network.mitmproxy.info",
            "network.mitmproxy.sessions",
            "network.mitmproxy.inspect_flows",
            "network.mitmproxy.flow_detail",
            "network.mitmproxy.start",
            "network.mitmproxy.stop",
            "network.mitmproxy.export_har",
            "fuzzing.winafl.info",
            "fuzzing.winafl.inspect_output",
            "fuzzing.winafl.debug_target",
            "fuzzing.winafl.fuzz",
            "fuzzing.winafl.minimize",
            "fuzzing.aflpp.info",
            "fuzzing.aflpp.inspect_output",
            "fuzzing.aflpp.showmap",
            "fuzzing.aflpp.fuzz",
            "fuzzing.aflpp.minimize",
            "fuzzing.cape.inspect_report",
            "fuzzing.cape.extract_iocs",
            "fuzzing.cape.status",
            "fuzzing.cape.task_status",
            "fuzzing.cape.get_report",
            "fuzzing.cape.submit_file",
            "fuzzing.cape.submit_url",
            "solver.smt.info",
            "solver.smt.solve",
            "solver.smt.optimize",
            "solver.sat.info",
            "solver.sat.solve_cnf",
            "solver.sat.maxsat",
            "solver.sat.cp_sat",
            "solver.algebra.info",
            "solver.algebra.solve_linear",
            "solver.algebra.lattice",
            "solver.algebra.number_theory",
            "solver.algebra.poly",
            "solver.algebra.prng",
            "solver.mba.info",
            "solver.mba.simplify",
            "solver.mba.equivalent",
            "android.jadx.info",
            "android.jadx.inspect",
            "android.jadx.decompile",
            "android.jadx.search",
            "android.apktool.info",
            "android.apktool.decode",
            "android.apktool.build",
            "android.apktool.inspect_manifest",
            "static.nativeaot.open",
            "static.nativeaot.sessions",
            "static.nativeaot.close",
            "static.nativeaot.inspect",
            "static.nativeaot.types",
            "static.nativeaot.type_layout",
            "static.nativeaot.methods",
            "static.nativeaot.method_at",
            "static.nativeaot.strings",
            "static.nativeaot.frozen_objects",
            "static.nativeaot.dispatch_cells",
            "static.nativeaot.disassemble_method",
            "static.nativeaot.export",
            "static.nativeaot.apply_to_ida",
            "unity.il2cpp.open",
            "unity.il2cpp.sessions",
            "unity.il2cpp.close",
            "unity.il2cpp.inspect",
            "unity.il2cpp.assemblies",
            "unity.il2cpp.types",
            "unity.il2cpp.type_layout",
            "unity.il2cpp.methods",
            "unity.il2cpp.method_at",
            "unity.il2cpp.strings",
            "unity.il2cpp.disassemble_method",
            "unity.il2cpp.export",
            "unity.il2cpp.apply_to_ida",
            "unity.cpp2il.info",
            "unity.cpp2il.dump",
            "unity.cpp2il.inspect_metadata",
            "unity.il2cppdumper.info",
            "unity.il2cppdumper.dump",
            "unity.il2cppdumper.query_dump",
            "unity.il2cpp_dumper_rs.info",
            "unity.il2cpp_dumper_rs.dump",
            "unity.il2cpp_dumper_rs.query_dump",
            "unity.assetripper.info",
            "unity.assetripper.inspect",
            "unity.assetripper.export",
            "symbols.pdb.resolve_type",
            "symbols.pdb.inspect",
            "symbols.pdb.modules",
            "symbols.pdb.search_symbols",
            "symbols.pdb.symbol_at",
            "symbols.llvm_pdb.dump",
            "symbols.llvm_pdb.pretty",
            "symbols.llvm_pdb.explain",
            "symbols.llvm_pdb.export_stream",
            "symbols.dia.inspect",
            "symbols.dia.symbol_at",
            "symbols.dia.lines",
            "symbols.dia.search_symbols",
            "symbols.dia.resolve_type",
        ] {
            assert!(ids.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn help_omits_schemas_in_browse_and_includes_on_exact_lookup() {
        let root = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: None,
            query: None,
            offset: 0,
            limit: 50,
        })
        .unwrap();
        assert!(root.get("categories").is_some());
        assert!(root.get("tools").is_some());

        let search = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: None,
            query: Some("strings".into()),
            offset: 0,
            limit: 20,
        })
        .unwrap();
        let hits = search["operations"].as_array().unwrap();
        assert!(!hits.is_empty());
        assert!(hits.iter().any(|h| h["id"] == "static.ida.strings"));
        assert!(hits.iter().any(|h| h["id"] == "static.binary.strings"));
        assert_eq!(hits[0]["dispatcher"], "umbra_read");
        assert!(hits[0].get("arguments_schema").is_none());

        let exact = help(UmbraHelp {
            id: Some("static.ida.strings".into()),
            category: None,
            tool: None,
            operation: None,
            query: None,
            offset: 0,
            limit: 20,
        })
        .unwrap();
        assert!(exact["arguments_schema"].is_object());
        assert_eq!(exact["dispatcher"], "umbra_read");

        assert!(help(UmbraHelp {
            id: Some("static.ida.strings".into()),
            category: Some("native".into()),
            tool: None,
            operation: None,
            query: None,
            offset: 0,
            limit: 20,
        })
        .is_err());

        let scoped_short = help(UmbraHelp {
            id: Some("read_memory".into()),
            category: None,
            tool: Some("gdb".into()),
            operation: None,
            query: None,
            offset: 0,
            limit: 20,
        })
        .unwrap();
        assert_eq!(scoped_short["id"], "native.gdb.read_memory");
        assert!(scoped_short["arguments_schema"].is_object());
    }

    #[test]
    fn registry_is_sorted_and_help_results_are_independent() {
        assert!(OPERATIONS.windows(2).all(|pair| pair[0].id < pair[1].id));
        let query = || serde_json::from_value(json!({"id": "symbols.pdb.list_types"})).unwrap();
        let mut response = help(query()).unwrap();
        let schema = response["arguments_schema"].take();
        assert!(schema.is_object());
        assert_eq!(help(query()).unwrap()["arguments_schema"], schema);
        assert!(help_with(&[], query()).is_err());
    }

    #[test]
    fn qualified_names_require_exact_components() {
        for entry in OPERATIONS.iter() {
            let qualified = entry.canonical_tool();
            assert!(matches_qualified_name(
                &qualified,
                &entry.category,
                &entry.tool
            ));
            assert!(matches_qualified_name(
                &entry.id,
                &qualified,
                &entry.operation
            ));
        }
        for invalid in [
            "symbolsX.pdb",
            "symbolspdb",
            "symbols.pdb.extra",
            "symbols..pdb",
        ] {
            assert!(!matches_qualified_name(invalid, "symbols", "pdb"));
        }
        let params = serde_json::from_value(json!({"id": "pdb.list_types"})).unwrap();
        assert_eq!(help(params).unwrap()["id"], "symbols.pdb.list_types");
    }

    #[test]
    fn private_lists_preserve_custom_order_and_independent_pages() {
        let mut entries: Vec<_> = OPERATIONS
            .iter()
            .filter(|e| e.category == "symbols")
            .cloned()
            .collect();
        entries.reverse();
        let expected: Vec<_> = entries
            .iter()
            .filter(|e| e.tool == "pdb")
            .map(|e| e.id.as_str())
            .collect();
        let ask = |args| help_with(&entries, serde_json::from_value(args).unwrap()).unwrap();
        let page = ask(json!({"tool":"pdb","limit":100}));
        let actual: Vec<_> = page["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect();
        assert_eq!(expected, actual);
        let scoped = ask(json!({"tool":"symbols.pdb","query":"symbols","limit":100}));
        assert_eq!(scoped["total"], expected.len());
        let far = ask(json!({"category":"symbols","offset":usize::MAX}));
        assert!(far["tools"].as_array().unwrap().is_empty());
        assert!(far["next_offset"].is_null());
        let categories = ask(json!({}));
        assert_eq!(categories["categories"].as_array().unwrap().len(), 1);
        assert_eq!(
            categories["categories"][0]["operation_count"],
            entries.len()
        );
        let global = || help(serde_json::from_value(json!({})).unwrap()).unwrap();
        let mut snapshot = global();
        let row = snapshot["tools"][0].take();
        assert_eq!(global()["tools"][0], row);
    }

    #[test]
    fn tool_pages_cover_every_operation_once_in_catalogue_order() {
        let entries = operations();
        let expected: Vec<_> = entries
            .iter()
            .filter(|e| e.category == "symbols" && e.tool == "pdb")
            .map(|e| e.id.as_str())
            .collect();
        assert!(expected.len() > 2);
        let mut found = Vec::new();
        for offset in (0..expected.len()).step_by(2) {
            let request = serde_json::from_value(json!({
                "tool": "symbols.pdb", "offset": offset, "limit": 2
            }))
            .unwrap();
            let page = help(request).unwrap();
            assert_eq!(page["total"], expected.len());
            assert_eq!(page["offset"], offset);
            assert_eq!(
                page["next_offset"],
                json!((offset + 2 < expected.len()).then_some(offset + 2))
            );
            for op in page["operations"].as_array().unwrap() {
                assert!(op.get("arguments_schema").is_none());
                found.push(op["id"].as_str().unwrap().to_owned());
            }
        }
        assert_eq!(found, expected);
    }

    #[test]
    fn help_returns_candidates_for_ambiguous_short_names() {
        let mut synthetic = operations();
        let mut alt = synthetic
            .iter()
            .find(|e| e.id == "symbols.pdb.resolve_type")
            .unwrap()
            .clone();
        alt.id = "static.pdb.resolve_type".into();
        alt.category = "static".into();
        synthetic.push(alt);
        let ambig_tool = help_with(
            &synthetic,
            UmbraHelp {
                id: None,
                category: None,
                tool: Some("pdb".into()),
                operation: None,
                query: None,
                offset: 0,
                limit: 20,
            },
        )
        .unwrap();
        assert_eq!(ambig_tool["ambiguous"], true);
        assert_eq!(ambig_tool["candidates"].as_array().unwrap().len(), 2);

        let ambig_op = help(UmbraHelp {
            id: None,
            category: None,
            tool: None,
            operation: Some("read_memory".into()),
            query: None,
            offset: 0,
            limit: 20,
        })
        .unwrap();
        assert_eq!(ambig_op["ambiguous"], true);
        assert_eq!(ambig_op["candidates"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn dispatcher_partition_blocks_state_changers_from_umbra_read() {
        let ops = operations();
        let by_id: std::collections::HashMap<_, _> =
            ops.iter().map(|o| (o.id.as_str(), o)).collect();
        for read_only in [
            "static.binary.inspect",
            "static.binary.sections",
            "static.binary.imports",
            "static.binary.exports",
            "static.binary.strings",
            "static.binary.translate_address",
            "static.binary.verify_identity",
            "static.binary.correlate_address",
            "static.die.scan",
            "static.die.entropy",
            "static.yara.scan",
            "static.capa.analyze",
            "static.floss.analyze",
            "static.ilspy.types",
            "static.ilspy.metadata",
            "static.ilspy.decompile",
            "static.lief.inspect",
            "static.lief.symbols",
            "static.pefile.inspect",
            "static.pefile.resources",
            "static.binwalk.scan",
            "static.ghidra.program_info",
            "static.ghidra.decompile",
            "static.binja.binary_info",
            "static.binja.decompile",
            "static.capstone.disassemble",
            "static.capstone.disassemble_file",
            "static.iced.analyze",
            "static.iced.analyze_file",
            "static.iced.relocate",
            "static.yaxpeax.disassemble",
            "static.yaxpeax.disassemble_file",
            "static.zydis.disassemble_file",
            "instrumentation.etw.list_providers",
            "instrumentation.procmon.inspect",
            "instrumentation.procmon.events",
            "instrumentation.frida.processes",
            "instrumentation.frida.modules",
            "instrumentation.frida.read_bytes",
            "instrumentation.dynamorio.parse_drcov",
            "instrumentation.qbdi.info",
            "emulation.unicorn.read_memory",
            "emulation.unicorn.regions",
            "emulation.unicorn.get_registers",
            "emulation.speakeasy.emulate_pe",
            "emulation.speakeasy.emulate_shellcode",
            "emulation.angr.cfg",
            "emulation.angr.solve_path",
            "emulation.angr.disassemble_block",
            "emulation.triton.taint_trace",
            "emulation.triton.solve_constraints",
            "emulation.qiling.emulate_shellcode",
            "emulation.qiling.emulate_binary",
            "comparison.binexport.inspect",
            "comparison.binexport.function_cfg",
            "comparison.bindiff.inspect",
            "comparison.bindiff.function_diff",
            "comparison.diaphora.inspect",
            "forensics.memprocfs.info",
            "forensics.memprocfs.processes",
            "forensics.memprocfs.modules",
            "forensics.memprocfs.read_memory",
            "forensics.memprocfs.vfs_list",
            "forensics.memprocfs.vfs_read",
            "forensics.volatility.info",
            "forensics.volatility.plugins",
            "forensics.volatility.run_plugin",
            "network.tshark.info",
            "network.tshark.summary",
            "network.tshark.packets",
            "network.tshark.follow_stream",
            "network.tshark.conversations",
            "network.mitmproxy.info",
            "network.mitmproxy.sessions",
            "network.mitmproxy.inspect_flows",
            "network.mitmproxy.flow_detail",
            "fuzzing.winafl.info",
            "fuzzing.winafl.inspect_output",
            "fuzzing.aflpp.info",
            "fuzzing.aflpp.inspect_output",
            "fuzzing.cape.inspect_report",
            "fuzzing.cape.extract_iocs",
            "fuzzing.cape.status",
            "fuzzing.cape.task_status",
            "fuzzing.cape.get_report",
            "solver.smt.info",
            "solver.smt.solve",
            "solver.smt.optimize",
            "solver.sat.info",
            "solver.sat.solve_cnf",
            "solver.sat.maxsat",
            "solver.sat.cp_sat",
            "solver.algebra.info",
            "solver.algebra.solve_linear",
            "solver.algebra.lattice",
            "solver.algebra.number_theory",
            "solver.algebra.poly",
            "solver.algebra.prng",
            "solver.mba.info",
            "solver.mba.simplify",
            "solver.mba.equivalent",
            "android.jadx.info",
            "android.jadx.inspect",
            "android.jadx.search",
            "android.apktool.info",
            "android.apktool.inspect_manifest",
            "static.nativeaot.sessions",
            "static.nativeaot.inspect",
            "static.nativeaot.types",
            "static.nativeaot.type_layout",
            "static.nativeaot.methods",
            "static.nativeaot.method_at",
            "static.nativeaot.strings",
            "static.nativeaot.frozen_objects",
            "static.nativeaot.dispatch_cells",
            "static.nativeaot.disassemble_method",
            "unity.il2cpp.sessions",
            "unity.il2cpp.inspect",
            "unity.il2cpp.assemblies",
            "unity.il2cpp.types",
            "unity.il2cpp.type_layout",
            "unity.il2cpp.methods",
            "unity.il2cpp.method_at",
            "unity.il2cpp.strings",
            "unity.il2cpp.disassemble_method",
            "unity.cpp2il.info",
            "unity.cpp2il.inspect_metadata",
            "unity.il2cppdumper.info",
            "unity.il2cppdumper.query_dump",
            "unity.il2cpp_dumper_rs.info",
            "unity.il2cpp_dumper_rs.query_dump",
            "unity.assetripper.info",
            "unity.assetripper.inspect",
            "symbols.pdb.inspect",
            "symbols.pdb.search_symbols",
            "symbols.llvm_pdb.dump",
            "symbols.llvm_pdb.pretty",
            "symbols.llvm_pdb.explain",
            "symbols.dia.inspect",
            "symbols.dia.symbol_at",
            "symbols.dia.lines",
            "symbols.dia.search_symbols",
            "symbols.dia.resolve_type",
        ] {
            let def = by_id[read_only];
            assert_eq!(def.dispatcher, Dispatcher::Read, "{read_only}");
            assert!(validate_read_admission(def, &json!({})).is_ok());
        }
        for mutating in [
            "static.lief.patch",
            "static.binwalk.extract",
            "static.ida.open_database",
            "static.ida.save_database",
            "static.ida.close_database",
            "static.ida.execute_python",
            "static.ida.rename",
            "static.ida.set_comment",
            "static.ghidra.open_program",
            "static.ghidra.rename",
            "static.ghidra.save_program",
            "static.ghidra.close_program",
            "static.binja.open_binary",
            "static.binja.rename",
            "static.binja.save_database",
            "static.binja.close_binary",
            "native.dbgeng.symbols_path",
            "native.dbgeng.poll_events",
            "native.dbgeng.command",
            "native.gdb.evaluate",
            "native.gdb.symbols_path",
            "instrumentation.etw.events",
            "instrumentation.procmon.capture",
            "instrumentation.procmon.start",
            "instrumentation.procmon.stop",
            "instrumentation.procmon.export",
            "instrumentation.frida.spawn",
            "instrumentation.frida.load_script",
            "instrumentation.frida.events",
            "instrumentation.dynamorio.coverage",
            "instrumentation.dynamorio.trace",
            "instrumentation.dynamorio.run",
            "instrumentation.qbdi.trace_shellcode",
            "instrumentation.qbdi.trace_export",
            "instrumentation.qbdi.coverage",
            "emulation.unicorn.create",
            "emulation.unicorn.run",
            "emulation.unicorn.write_memory",
            "emulation.unicorn.set_registers",
            "emulation.unicorn.snapshot",
            "comparison.binexport.export",
            "comparison.bindiff.diff",
            "comparison.diaphora.export",
            "comparison.diaphora.diff",
            "network.tshark.export_objects",
            "network.tshark.capture",
            "network.mitmproxy.start",
            "network.mitmproxy.stop",
            "network.mitmproxy.export_har",
            "fuzzing.winafl.debug_target",
            "fuzzing.winafl.fuzz",
            "fuzzing.winafl.minimize",
            "fuzzing.aflpp.showmap",
            "fuzzing.aflpp.fuzz",
            "fuzzing.aflpp.minimize",
            "fuzzing.cape.submit_file",
            "fuzzing.cape.submit_url",
            "android.jadx.decompile",
            "android.apktool.decode",
            "android.apktool.build",
            "static.nativeaot.open",
            "static.nativeaot.close",
            "static.nativeaot.export",
            "static.nativeaot.apply_to_ida",
            "unity.il2cpp.open",
            "unity.il2cpp.close",
            "unity.il2cpp.export",
            "unity.il2cpp.apply_to_ida",
            "unity.cpp2il.dump",
            "unity.il2cppdumper.dump",
            "unity.il2cpp_dumper_rs.dump",
            "unity.assetripper.export",
            "symbols.llvm_pdb.export_stream",
            "replay.ttd.seek",
        ] {
            let def = by_id[mutating];
            assert_eq!(def.dispatcher, Dispatcher::Call, "{mutating}");
            assert!(validate_read_admission(def, &json!({})).is_err());
        }
    }

    #[tokio::test]
    async fn dispatch_rejects_wrong_dispatcher_and_non_canonical_id_before_execution() {
        let server = DebugMcpServer::new();
        for bad_read in [
            "static.ida.rename",
            "static.ida.set_comment",
            "static.ida.execute_python",
            "static.ghidra.open_program",
            "static.ghidra.rename",
            "static.binja.open_binary",
            "static.binja.rename",
            "native.dbgeng.symbols_path",
            "instrumentation.frida.spawn",
            "instrumentation.frida.load_script",
            "instrumentation.procmon.capture",
            "instrumentation.procmon.export",
            "instrumentation.dynamorio.coverage",
            "instrumentation.qbdi.trace_shellcode",
            "emulation.unicorn.create",
            "emulation.unicorn.run",
            "comparison.binexport.export",
            "comparison.bindiff.diff",
            "comparison.diaphora.export",
            "comparison.diaphora.diff",
            "network.tshark.export_objects",
            "network.tshark.capture",
            "network.mitmproxy.start",
            "network.mitmproxy.stop",
            "network.mitmproxy.export_har",
            "fuzzing.winafl.debug_target",
            "fuzzing.winafl.fuzz",
            "fuzzing.winafl.minimize",
            "fuzzing.aflpp.showmap",
            "fuzzing.aflpp.fuzz",
            "fuzzing.aflpp.minimize",
            "fuzzing.cape.submit_file",
            "fuzzing.cape.submit_url",
            "android.jadx.decompile",
            "android.apktool.decode",
            "android.apktool.build",
            "static.nativeaot.open",
            "static.nativeaot.close",
            "static.nativeaot.export",
            "static.nativeaot.apply_to_ida",
            "unity.il2cpp.open",
            "unity.il2cpp.close",
            "unity.il2cpp.export",
            "unity.il2cpp.apply_to_ida",
            "unity.cpp2il.dump",
            "unity.il2cppdumper.dump",
            "unity.il2cpp_dumper_rs.dump",
            "unity.assetripper.export",
            "symbols.llvm_pdb.export_stream",
        ] {
            let res = dispatch(
                Dispatcher::Read,
                &server,
                UmbraDispatch {
                    id: bad_read.into(),
                    session_id: None,
                    arguments: json!({}),
                },
            )
            .await;
            assert_eq!(res.is_error, Some(true), "{bad_read}");
            let value = res.structured_content.unwrap();
            assert_eq!(value["error"]["code"], "WRONG_DISPATCHER");
            assert_eq!(value["error"]["accepted_dispatcher"], "umbra_call");
        }
        let non_canon = dispatch(
            Dispatcher::Read,
            &server,
            UmbraDispatch {
                id: "strings".into(),
                session_id: None,
                arguments: json!({}),
            },
        )
        .await;
        assert_eq!(non_canon.is_error, Some(true));
        let value = non_canon.structured_content.unwrap();
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert!(value["error"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "static.ida.strings"));
    }
}
