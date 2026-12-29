use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_TIMEOUT_MS: u32 = 120_000;
pub const DEFAULT_INFO_TIMEOUT_MS: u32 = 15_000;
pub const MAX_TIMEOUT_MS: u32 = 600_000;
pub const DEFAULT_INSPECT_LIMIT: usize = 100;
pub const MAX_INSPECT_LIMIT: usize = 1_000;
pub const DEFAULT_SEARCH_LIMIT: usize = 50;
pub const MAX_SEARCH_LIMIT: usize = 500;
pub const MAX_THREADS: u32 = 16;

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

fn default_true() -> bool {
    true
}

fn default_inspect_limit() -> usize {
    DEFAULT_INSPECT_LIMIT
}

fn default_search_limit() -> usize {
    DEFAULT_SEARCH_LIMIT
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JadxInfoArgs {
    #[serde(default)]
    pub jadx_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JadxInspectArgs {
    pub path: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_inspect_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JadxDecompileArgs {
    pub input_path: String,
    pub output_dir: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub deobf: bool,
    #[serde(default)]
    pub no_res: bool,
    #[serde(default)]
    pub no_src: bool,
    #[serde(default)]
    pub show_bad_code: bool,
    #[serde(default)]
    pub threads: Option<u32>,
    #[serde(default)]
    pub jadx_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JadxSearchArgs {
    pub directory: String,
    pub query: String,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub extensions: Option<Vec<String>>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_search_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApktoolInfoArgs {
    #[serde(default)]
    pub apktool_path: Option<String>,
    #[serde(default)]
    pub java_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApktoolDecodeArgs {
    pub apk_path: String,
    pub output_dir: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub no_src: bool,
    #[serde(default)]
    pub no_res: bool,
    #[serde(default)]
    pub only_main_classes: bool,
    #[serde(default)]
    pub apktool_path: Option<String>,
    #[serde(default)]
    pub java_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApktoolBuildArgs {
    pub project_dir: String,
    pub output_apk: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default = "default_true")]
    pub use_aapt2: bool,
    #[serde(default)]
    pub apktool_path: Option<String>,
    #[serde(default)]
    pub java_path: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApktoolInspectManifestArgs {
    pub path: String,
}

fn schema_for<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Null)
}

pub fn jadx_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect JADX CLI path, version, and Java runtime availability.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CLI probe.",
            limitations: None,
            schema: schema_for::<JadxInfoArgs>(),
        },
        OperationEntry {
            operation: "inspect",
            description: "Inspect an APK/JAR/AAR/ZIP archive or standalone DEX file offline without spawning JADX (SHA-256, DEX entries/versions, native ABIs, manifest/signing presence, paginated file list).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only local file inspection.",
            limitations: Some("Archive listing is paginated (limit up to 1000)."),
            schema: schema_for::<JadxInspectArgs>(),
        },
        OperationEntry {
            operation: "decompile",
            description: "Decompile an APK, DEX, JAR, AAR, or Smali input to Java sources and resources using headless JADX.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns headless JADX and writes decompiled files to output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true; threads capped at 16."),
            schema: schema_for::<JadxDecompileArgs>(),
        },
        OperationEntry {
            operation: "search",
            description: "Search decompiled Java, Kotlin, XML, or Smali files under a directory with pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only bounded text search over files on disk.",
            limitations: Some("Scans up to 10000 files (<= 4 MiB each); limit capped at 500 matches."),
            schema: schema_for::<JadxSearchArgs>(),
        },
    ]
}

pub fn apktool_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect Apktool JAR path, version, and Java runtime availability.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only CLI probe.",
            limitations: None,
            schema: schema_for::<ApktoolInfoArgs>(),
        },
        OperationEntry {
            operation: "decode",
            description: "Decode an APK into Smali, resources, and readable AndroidManifest.xml via Apktool.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns `java -jar apktool.jar d` and writes decoded project files to output_dir.",
            limitations: Some("Refuses non-empty output_dir unless overwrite=true."),
            schema: schema_for::<ApktoolDecodeArgs>(),
        },
        OperationEntry {
            operation: "build",
            description: "Rebuild a decoded Apktool project directory back into an unsigned APK.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns `java -jar apktool.jar b` and writes output_apk.",
            limitations: Some("Refuses existing output_apk unless overwrite=true; output APK is unsigned."),
            schema: schema_for::<ApktoolBuildArgs>(),
        },
        OperationEntry {
            operation: "inspect_manifest",
            description: "Parse a decoded AndroidManifest.xml (or apktool project directory) for package metadata, SDK versions, flags, permissions, and components.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only XML and apktool.yml parsing.",
            limitations: Some("Expects decoded text XML (run apktool.decode first for binary AXML)."),
            schema: schema_for::<ApktoolInspectManifestArgs>(),
        },
    ]
}
