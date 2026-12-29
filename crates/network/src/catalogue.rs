use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_PAGE_LIMIT: usize = 50;
pub const MAX_PAGE_LIMIT: usize = 500;
pub const MAX_DETAIL_PACKETS: usize = 20;
pub const DEFAULT_STREAM_BYTES: usize = 65_536;
pub const MAX_STREAM_BYTES: usize = 524_288;
pub const DEFAULT_BODY_BYTES: usize = 16_384;
pub const MAX_BODY_BYTES: usize = 262_144;
pub const DEFAULT_TIMEOUT_MS: u32 = 60_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_SHORT_TIMEOUT_MS: u32 = 15_000;
pub const DEFAULT_STOP_TIMEOUT_MS: u32 = 10_000;
pub const DEFAULT_CAPTURE_TIMEOUT_MS: u32 = 150_000;
pub const DEFAULT_CAPTURE_SECS: u32 = 5;
pub const MAX_CAPTURE_SECS: u32 = 120;
pub const MAX_CAPTURE_PACKETS: u32 = 100_000;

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

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_short_timeout_ms() -> u32 {
    DEFAULT_SHORT_TIMEOUT_MS
}

fn default_stop_timeout_ms() -> u32 {
    DEFAULT_STOP_TIMEOUT_MS
}

fn default_capture_timeout_ms() -> u32 {
    DEFAULT_CAPTURE_TIMEOUT_MS
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_LIMIT
}

fn default_stream_bytes() -> usize {
    DEFAULT_STREAM_BYTES
}

fn default_body_bytes() -> usize {
    DEFAULT_BODY_BYTES
}

fn default_capture_secs() -> u32 {
    DEFAULT_CAPTURE_SECS
}

fn default_tcp() -> String {
    "tcp".to_string()
}

fn default_ascii() -> String {
    "ascii".to_string()
}

fn default_conversations() -> String {
    "conversations".to_string()
}

fn default_http() -> String {
    "http".to_string()
}

fn default_all() -> String {
    "all".to_string()
}

fn default_listen_host() -> String {
    "127.0.0.1".to_string()
}

fn default_regular_mode() -> String {
    "regular".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkInfoArgs {
    #[serde(default)]
    pub list_interfaces: bool,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkSummaryArgs {
    pub pcap_path: String,
    #[serde(default)]
    pub display_filter: Option<String>,
    #[serde(default)]
    pub stats: Option<Vec<String>>,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkPacketsArgs {
    pub pcap_path: String,
    #[serde(default)]
    pub display_filter: Option<String>,
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    #[serde(default)]
    pub detail: bool,
    #[serde(default)]
    pub decode_as: Option<Vec<String>>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkFollowStreamArgs {
    pub pcap_path: String,
    #[serde(default = "default_tcp")]
    pub protocol: String,
    pub stream_index: u32,
    #[serde(default = "default_ascii")]
    pub mode: String,
    #[serde(default = "default_stream_bytes")]
    pub max_bytes: usize,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkConversationsArgs {
    pub pcap_path: String,
    #[serde(default = "default_tcp")]
    pub protocol: String,
    #[serde(default = "default_conversations")]
    pub kind: String,
    #[serde(default)]
    pub display_filter: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkExportObjectsArgs {
    pub pcap_path: String,
    #[serde(default = "default_http")]
    pub protocol: String,
    pub output_dir: String,
    #[serde(default)]
    pub display_filter: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsharkCaptureArgs {
    pub output_path: String,
    pub interface: String,
    #[serde(default = "default_capture_secs")]
    pub duration_seconds: u32,
    #[serde(default)]
    pub packet_count: Option<u32>,
    #[serde(default)]
    pub capture_filter: Option<String>,
    #[serde(default)]
    pub snaplen: Option<u32>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub tshark_path: Option<String>,
    #[serde(default = "default_capture_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyInfoArgs {
    #[serde(default)]
    pub mitmdump_path: Option<String>,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxySessionsArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyInspectFlowsArgs {
    pub flow_path: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default = "default_all")]
    pub flow_type: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyFlowDetailArgs {
    pub flow_path: String,
    #[serde(default)]
    pub flow_id: Option<String>,
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(default = "default_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub include_hex: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyStartArgs {
    pub save_path: String,
    #[serde(default = "default_listen_host")]
    pub listen_host: String,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default = "default_regular_mode")]
    pub mode: String,
    #[serde(default)]
    pub script_path: Option<String>,
    #[serde(default)]
    pub confdir: Option<String>,
    #[serde(default)]
    pub ssl_insecure: bool,
    #[serde(default)]
    pub extra_options: Option<Vec<String>>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub mitmdump_path: Option<String>,
    #[serde(default = "default_short_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyStopArgs {
    pub session_id: String,
    #[serde(default = "default_stop_timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MitmproxyExportHarArgs {
    pub flow_path: String,
    pub output_path: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub python_path: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
}

pub fn tshark_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect TShark version, runtime paths, and optional capture interface list (`tshark -D`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only TShark capability and interface discovery.",
            limitations: Some("Interface listing may be empty when Npcap or capture permissions are unavailable."),
            schema: schemars::schema_for!(TsharkInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "summary",
            description: "Summarize a pcap/pcapng file via `capinfos` metadata and selected TShark protocol hierarchy / conversation statistics.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline packet capture summary.",
            limitations: Some("Supports up to `stats` presets: phs, conv_tcp, conv_udp, conv_ip, endpoints_ip, http_tree, dns."),
            schema: schemars::schema_for!(TsharkSummaryArgs).to_value(),
        },
        OperationEntry {
            operation: "packets",
            description: "Query decoded packets from a pcap/pcapng file as compact field rows (`detail: false`) or bounded TShark JSON trees (`detail: true`).",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline packet dissection.",
            limitations: Some("Paginated (`limit <= 500`, or `limit <= 20` when `detail` is true)."),
            schema: schemars::schema_for!(TsharkPacketsArgs).to_value(),
        },
        OperationEntry {
            operation: "follow_stream",
            description: "Reassemble and read a TCP, UDP, TLS, HTTP, HTTP/2, or QUIC stream from a capture using `tshark -z follow`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only stream reassembly over an existing capture.",
            limitations: Some("Truncates stream output to `max_bytes` (default 65536, max 524288)."),
            schema: schemars::schema_for!(TsharkFollowStreamArgs).to_value(),
        },
        OperationEntry {
            operation: "conversations",
            description: "List paginated conversations or endpoints (`tcp`, `udp`, `ip`, `ipv6`, `eth`, `sctp`, `tls`) from a capture.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only conversation/endpoint statistics query.",
            limitations: Some("Paginated (`limit <= 500`)."),
            schema: schemars::schema_for!(TsharkConversationsArgs).to_value(),
        },
        OperationEntry {
            operation: "export_objects",
            description: "Extract reassembled objects (`http`, `smb`, `dicom`, `imf`, `tftp`, `ftp-data`) from a capture into `output_dir`.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes extracted object files into `output_dir`.",
            limitations: Some("Refuses non-empty `output_dir` unless `overwrite: true`."),
            schema: schemars::schema_for!(TsharkExportObjectsArgs).to_value(),
        },
        OperationEntry {
            operation: "capture",
            description: "Run a bounded live packet capture (`duration_seconds` 1..=120) on an interface and write a pcap/pcapng file.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Sniffs live network traffic and writes `output_path`.",
            limitations: Some("Requires live capture privileges/Npcap and refuses overwriting an existing `output_path` unless `overwrite: true`."),
            schema: schemars::schema_for!(TsharkCaptureArgs).to_value(),
        },
    ]
}

pub fn mitmproxy_entries() -> Vec<OperationEntry> {
    vec![
        OperationEntry {
            operation: "info",
            description: "Inspect `mitmdump` CLI and Python `mitmproxy` package versions, paths, and active session count.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only mitmproxy runtime check.",
            limitations: None,
            schema: schemars::schema_for!(MitmproxyInfoArgs).to_value(),
        },
        OperationEntry {
            operation: "sessions",
            description: "List active and recently exited managed `mitmdump` interception sessions owned by Umbra.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only listing of managed mitmdump subprocesses.",
            limitations: None,
            schema: schemars::schema_for!(MitmproxySessionsArgs).to_value(),
        },
        OperationEntry {
            operation: "inspect_flows",
            description: "Parse an offline mitmproxy `.flow` capture with optional flow filter (`mitmproxy.flowfilter`), `flow_type`, and pagination.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only offline inspection of recorded mitmproxy flows.",
            limitations: Some("Paginated (`limit <= 500`)."),
            schema: schemars::schema_for!(MitmproxyInspectFlowsArgs).to_value(),
        },
        OperationEntry {
            operation: "flow_detail",
            description: "Inspect full headers, query parameters, TLS/SNI metadata, and bounded body preview for one flow by `flow_id` or `index`.",
            session_required: false,
            mutates_state: false,
            dispatcher: Dispatcher::Read,
            effects: "Read-only detail inspection of a single mitmproxy flow.",
            limitations: Some("Specify exactly one of `flow_id` or `index`; bodies truncate at `max_body_bytes` (max 262144)."),
            schema: schemars::schema_for!(MitmproxyFlowDetailArgs).to_value(),
        },
        OperationEntry {
            operation: "start",
            description: "Start a headless `mitmdump` proxy session writing flows cleanly to `save_path` on a dedicated or specified port.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Spawns a managed `mitmdump` process listening on `listen_host:listen_port` and writing `save_path`.",
            limitations: Some("Max 8 concurrent sessions; refuses existing `save_path` unless `overwrite: true`."),
            schema: schemars::schema_for!(MitmproxyStartArgs).to_value(),
        },
        OperationEntry {
            operation: "stop",
            description: "Gracefully shut down a managed `mitmdump` proxy session so all flows flush cleanly to disk.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Stops the `mitmdump` session and finalizes its flow capture file.",
            limitations: None,
            schema: schemars::schema_for!(MitmproxyStopArgs).to_value(),
        },
        OperationEntry {
            operation: "export_har",
            description: "Export HTTP flows from a mitmproxy `.flow` capture to a standard HAR 1.2 JSON file.",
            session_required: false,
            mutates_state: true,
            dispatcher: Dispatcher::Call,
            effects: "Writes a HAR JSON archive at `output_path`.",
            limitations: Some("Refuses overwriting an existing `output_path` unless `overwrite: true`."),
            schema: schemars::schema_for!(MitmproxyExportHarArgs).to_value(),
        },
    ]
}
