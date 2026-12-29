use crate::worker::IntArg;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_TIMEOUT_MS: u32 = 15_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const MAX_SMT2_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DIMACS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MODELS: usize = 32;
pub const MAX_CP_VARS: usize = 2_000;
pub const MAX_CP_CONSTRAINTS: usize = 20_000;
pub const MAX_MATRIX_DIM: usize = 512;
pub const MAX_LATTICE_DIM: usize = 256;
pub const MAX_MBA_VARS: usize = 6;
pub const MAX_MBA_EXPR_BYTES: usize = 32 * 1024;
pub const MAX_PREDICT_COUNT: usize = 64;
pub const MAX_POLY_DEGREE: usize = 256;
pub const MAX_NT_LIST: usize = 256;
pub const MAX_OUTPUTS_LEN: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatcher {
    Read,
    Call,
}

impl Dispatcher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "umbra_read",
            Self::Call => "umbra_call",
        }
    }
}

pub struct OperationEntry {
    pub operation: &'static str,
    pub description: &'static str,
    pub session_required: bool,
    pub mutates_state: bool,
    pub dispatcher: Dispatcher,
    pub effects: &'static str,
    pub limitations: Option<&'static str>,
    pub schema: Value,
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

fn default_one_usize() -> usize {
    1
}

fn default_four_u32() -> u32 {
    4
}

fn default_five_usize() -> usize {
    5
}

fn default_thirty_two_usize() -> usize {
    32
}

fn default_sixty_four_u32() -> u32 {
    64
}

fn default_coeff_one() -> i64 {
    1
}

fn default_weight_one() -> u64 {
    1
}

fn default_delta() -> f64 {
    0.99
}

fn default_eta() -> f64 {
    0.51
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SolverInfoArgs {
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtSolveArgs {
    pub smt2: String,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default = "default_true")]
    pub get_model: bool,
    #[serde(default)]
    pub get_unsat_core: bool,
    #[serde(default)]
    pub symbols: Option<Vec<String>>,
    #[serde(default = "default_one_usize")]
    pub max_models: usize,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtOptimizeArgs {
    pub smt2: String,
    #[serde(default)]
    pub symbols: Option<Vec<String>>,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct XorClause {
    pub lits: Vec<i32>,
    #[serde(default = "default_true")]
    pub rhs: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SatSolveCnfArgs {
    #[serde(default)]
    pub dimacs: Option<String>,
    #[serde(default)]
    pub clauses: Option<Vec<Vec<i32>>>,
    #[serde(default)]
    pub xor_clauses: Option<Vec<XorClause>>,
    #[serde(default = "default_auto")]
    pub solver: String,
    #[serde(default)]
    pub assumptions: Option<Vec<i32>>,
    #[serde(default = "default_one_usize")]
    pub max_models: usize,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SoftClause {
    pub clause: Vec<i32>,
    #[serde(default = "default_weight_one")]
    pub weight: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SatMaxSatArgs {
    #[serde(default)]
    pub wcnf: Option<String>,
    #[serde(default)]
    pub hard_clauses: Option<Vec<Vec<i32>>>,
    #[serde(default)]
    pub soft_clauses: Option<Vec<SoftClause>>,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CpVarDef {
    pub name: String,
    pub lb: i64,
    pub ub: i64,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CpLinearTerm {
    pub var: String,
    #[serde(default = "default_coeff_one")]
    pub coeff: i64,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CpConstraint {
    Linear {
        terms: Vec<CpLinearTerm>,
        op: String,
        rhs: i64,
    },
    AllDifferent {
        vars: Vec<String>,
    },
    ModEq {
        target: String,
        expr: String,
        modulus: i64,
    },
    ProdEq {
        target: String,
        vars: Vec<String>,
    },
    Element {
        target: String,
        index: String,
        array: Vec<i64>,
    },
    AllowedAssignments {
        vars: Vec<String>,
        tuples: Vec<Vec<i64>>,
    },
    ForbiddenAssignments {
        vars: Vec<String>,
        tuples: Vec<Vec<i64>>,
    },
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CpObjective {
    pub direction: String,
    pub terms: Vec<CpLinearTerm>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SatCpSatArgs {
    pub variables: Vec<CpVarDef>,
    #[serde(default)]
    pub constraints: Vec<CpConstraint>,
    #[serde(default)]
    pub objective: Option<CpObjective>,
    #[serde(default = "default_one_usize")]
    pub max_solutions: usize,
    #[serde(default = "default_four_u32")]
    pub num_workers: u32,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgebraSolveLinearArgs {
    pub matrix: Vec<Vec<IntArg>>,
    pub rhs: Vec<IntArg>,
    pub modulus: IntArg,
    #[serde(default = "default_true")]
    pub include_nullspace: bool,
    #[serde(default = "default_thirty_two_usize")]
    pub max_basis: usize,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgebraLatticeArgs {
    pub operation: String,
    pub basis: Vec<Vec<IntArg>>,
    #[serde(default)]
    pub target: Option<Vec<IntArg>>,
    #[serde(default = "default_delta")]
    pub delta: f64,
    #[serde(default = "default_eta")]
    pub eta: f64,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgebraNumberTheoryArgs {
    pub operation: String,
    #[serde(default)]
    pub n: Option<IntArg>,
    #[serde(default)]
    pub a: Option<IntArg>,
    #[serde(default)]
    pub k: Option<IntArg>,
    #[serde(default)]
    pub base: Option<IntArg>,
    #[serde(default)]
    pub target: Option<IntArg>,
    #[serde(default)]
    pub modulus: Option<IntArg>,
    #[serde(default)]
    pub order: Option<IntArg>,
    #[serde(default)]
    pub remainders: Option<Vec<IntArg>>,
    #[serde(default)]
    pub moduli: Option<Vec<IntArg>>,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgebraPolyArgs {
    pub operation: String,
    pub coeffs: Vec<IntArg>,
    #[serde(default)]
    pub coeffs_b: Option<Vec<IntArg>>,
    pub modulus: IntArg,
    #[serde(default)]
    pub bound_x: Option<IntArg>,
    #[serde(default)]
    pub beta: Option<f64>,
    #[serde(default)]
    pub m: Option<u32>,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgebraPrngArgs {
    pub kind: String,
    pub outputs: Vec<IntArg>,
    #[serde(default)]
    pub modulus: Option<IntArg>,
    #[serde(default)]
    pub multiplier: Option<IntArg>,
    #[serde(default)]
    pub increment: Option<IntArg>,
    #[serde(default = "default_five_usize")]
    pub predict_count: usize,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MbaSimplifyArgs {
    pub expression: String,
    #[serde(default = "default_sixty_four_u32")]
    pub bit_width: u32,
    #[serde(default)]
    pub variables: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub verify: bool,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MbaEquivalentArgs {
    pub expr_a: String,
    pub expr_b: String,
    #[serde(default = "default_sixty_four_u32")]
    pub bit_width: u32,
    #[serde(default)]
    pub variables: Option<Vec<String>>,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

fn schema_for<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Null)
}

pub fn smt_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect the isolated solver Python environment, Bitwuzla version, and Z3 version.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only environment probe; checks Bitwuzla and Z3 availability.",
            limitations: None,
            schema: schema_for::<SolverInfoArgs>(),
        },
        OperationEntry {
            operation: "solve",
            description: "Solve an SMT-LIB2 constraint script using Bitwuzla (QF_BV/QF_ABV/QF_FP) or Z3, returning sat/unsat/unknown, structured models, and optional unsat cores.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs an isolated Bitwuzla or Z3 subprocess with a strict wall-clock timeout.",
            limitations: Some("SMT-LIB2 input is bounded to 2 MiB and max_models to 32; unsat cores require Z3 (or auto selects Z3 when requested)."),
            schema: schema_for::<SmtSolveArgs>(),
        },
        OperationEntry {
            operation: "optimize",
            description: "Solve an SMT-LIB2 optimization query with minimize/maximize/assert-soft objectives using Z3 Optimize.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs Z3 Optimize in an isolated subprocess with a strict timeout.",
            limitations: Some("SMT-LIB2 input is bounded to 2 MiB; objectives rely on Z3 Optimize."),
            schema: schema_for::<SmtOptimizeArgs>(),
        },
    ]
}

pub fn sat_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect PySAT (CaDiCaL, Glucose, MapleChrono, MiniSat), CryptoMiniSat, RC2 MaxSAT, and OR-Tools CP-SAT availability.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only environment probe.",
            limitations: None,
            schema: schema_for::<SolverInfoArgs>(),
        },
        OperationEntry {
            operation: "solve_cnf",
            description: "Solve DIMACS CNF, clause lists, or XOR-CNF systems via CaDiCaL, CryptoMiniSat, Glucose, MapleChrono, or MiniSat.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs an isolated PySAT/CryptoMiniSat solve with bounded model enumeration.",
            limitations: Some("DIMACS input is bounded to 4 MiB and max_models to 32; xor_clauses require CryptoMiniSat."),
            schema: schema_for::<SatSolveCnfArgs>(),
        },
        OperationEntry {
            operation: "maxsat",
            description: "Solve weighted partial MaxSAT (WCNF text or hard/soft clauses) via PySAT RC2.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs an isolated RC2 MaxSAT solver.",
            limitations: Some("WCNF text is bounded to 4 MiB and soft clause weights must be >= 1."),
            schema: schema_for::<SatMaxSatArgs>(),
        },
        OperationEntry {
            operation: "cp_sat",
            description: "Solve integer/permutation/combinatorial constraint and optimization problems using Google OR-Tools CP-SAT.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs OR-Tools CP-SAT in an isolated worker with bounded time and workers.",
            limitations: Some("Supports up to 2,000 variables and 20,000 constraints; max_solutions > 1 only applies when no objective is provided."),
            schema: schema_for::<SatCpSatArgs>(),
        },
    ]
}

pub fn algebra_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect python-flint, SymPy, gmpy2, and embedded pure-Rust GF(2) solver availability.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only environment probe.",
            limitations: None,
            schema: schema_for::<SolverInfoArgs>(),
        },
        OperationEntry {
            operation: "solve_linear",
            description: "Solve linear systems A*x = b over GF(2) (pure-Rust bit-packed fast path), GF(p), Z/mZ (including non-prime Z/2^32Z and Z/2^64Z via exact SNF), or Q (modulus 0), with nullspace basis.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Modulus 2 executes in-process in Rust; all other moduli run in an isolated FLINT/SymPy worker.",
            limitations: Some("Matrix dimensions are bounded to 512x512; for composite moduli, nullspace_basis provides homogeneous kernel generators mod m."),
            schema: schema_for::<AlgebraSolveLinearArgs>(),
        },
        OperationEntry {
            operation: "lattice",
            description: "Run integer lattice reduction and normal forms via FLINT: `lll`, `hnf`, `snf`, and `cvp_babai` (Babai nearest-plane CVP approximation).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs FLINT integer lattice operations in an isolated worker.",
            limitations: Some("Basis dimensions are bounded to 256x256."),
            schema: schema_for::<AlgebraLatticeArgs>(),
        },
        OperationEntry {
            operation: "number_theory",
            description: "Compute exact integer factorization (`factor`), generalized non-coprime CRT (`crt`), discrete logarithms (`discrete_log`), modular roots (`mod_sqrt`, `nth_root_mod`), modular inverse (`mod_inv`), primality (`is_prime`), and Euler totient (`totient`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs FLINT/SymPy/gmpy2 number theory routines in an isolated worker.",
            limitations: Some("Factoring and discrete logs of huge numbers are bounded by timeout_ms."),
            schema: schema_for::<AlgebraNumberTheoryArgs>(),
        },
        OperationEntry {
            operation: "poly",
            description: "Solve univariate polynomial problems mod m: `roots_mod`, `factor_mod`, `gcd_mod`, and `coppersmith_small_roots` (Howgrave-Graham + LLL).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs FLINT/SymPy polynomial and Coppersmith lattice routines in an isolated worker.",
            limitations: Some("Polynomial degree is bounded to 256; coefficients are ordered constant-term first [c0, c1, ..., cd]."),
            schema: schema_for::<AlgebraPolyArgs>(),
        },
        OperationEntry {
            operation: "prng",
            description: "Recover internal state and predict future outputs for `lfsr_gf2` (embedded Rust Berlekamp-Massey), `lcg`, `mt19937`, `xorshift32`, and `xorshift64`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "LFSR GF(2) executes in-process in Rust; other PRNGs run in an isolated worker.",
            limitations: Some("`mt19937` requires >= 624 consecutive 32-bit raw outputs; `xorshift32`/`xorshift64` invert the standard Marsaglia shift triplets (13,17,5) and (13,7,17)."),
            schema: schema_for::<AlgebraPrngArgs>(),
        },
    ]
}

pub fn mba_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect MBA truth-table/linear-basis simplifier and Bitwuzla/Z3 equivalence verifier availability.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only environment probe.",
            limitations: None,
            schema: schema_for::<SolverInfoArgs>(),
        },
        OperationEntry {
            operation: "simplify",
            description: "Simplify Mixed Boolean-Arithmetic (MBA) expressions over n-bit integers via truth-table linear-basis synthesis or Z3 simplification, with formal SMT equivalence proof.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs AST-validated MBA simplification and formal Bitwuzla/Z3 verification in an isolated worker.",
            limitations: Some("Truth-table basis synthesis supports up to 6 variables; non-linear expressions fall back to Z3 bitvector simplification."),
            schema: schema_for::<MbaSimplifyArgs>(),
        },
        OperationEntry {
            operation: "equivalent",
            description: "Formally prove bitvector equivalence of two MBA/bitwise expressions at `bit_width` via Bitwuzla or Z3, returning a concrete counterexample if non-equivalent.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Runs AST-validated SMT equivalence check in an isolated worker.",
            limitations: Some("Supports pure integer bitwise/arithmetic expressions (+, -, *, &, |, ^, ~, <<, >>) with bit_width 1..=256."),
            schema: schema_for::<MbaEquivalentArgs>(),
        },
    ]
}
