use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde::{
    de::{self, Deserializer, Visitor},
    Deserialize, Serialize, Serializer,
};
use std::{borrow::Cow, fmt};

mod bytes;
pub mod native;

pub use bytes::bytes_flexible;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    pub id: String,
    pub target_type: String,
    pub target: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AttachResult {
    pub session_id: String,
    pub status: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionListResult {
    pub sessions: Vec<SessionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default, with = "crate::hexfmt::opt")]
    #[schemars(with = "Option<String>")]
    pub base_address: Option<u64>,
    #[serde(default, with = "crate::hexfmt::opt")]
    #[schemars(with = "Option<String>")]
    pub peb: Option<u64>,
    pub threads: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThreadInfo {
    pub tid: u32,
    pub pid: Option<u32>,
    #[serde(default, with = "crate::hexfmt::opt")]
    #[schemars(with = "Option<String>")]
    pub teb: Option<u64>,
    #[serde(default, with = "crate::hexfmt::opt")]
    #[schemars(with = "Option<String>")]
    pub start_address: Option<u64>,
    pub state: String,
    pub priority: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProcessListResult {
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThreadListResult {
    pub threads: Vec<ThreadInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisterValue {
    pub name: String,
    pub value: String,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisterState {
    pub architecture: String,
    pub registers: Vec<RegisterValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryRegion {
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub size: usize,
    pub data: Vec<u8>,
    pub hex: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryWriteResult {
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub bytes_written: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StackFrame {
    pub frame_number: u32,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub instruction_pointer: u64,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub return_address: u64,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub frame_offset: u64,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub stack_offset: u64,
    pub module: Option<String>,
    pub function: Option<String>,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub offset: u64,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StackTraceResult {
    pub frames: Vec<StackFrame>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModuleInfo {
    pub name: String,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub base_address: u64,
    pub size: Option<u64>,
    pub checksum: Option<u32>,
    pub timestamp: Option<u32>,
    pub image_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModuleListResult {
    pub modules: Vec<ModuleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointInfo {
    pub id: u32,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub enabled: bool,
    #[schemars(
        description = "Configured trigger pass count (the breakpoint fires on the Nth hit)."
    )]
    pub pass_count: u32,
    #[schemars(
        description = "Passes remaining before this breakpoint next triggers (dbgeng\n`CurrentPassCount`). This is NOT a cumulative hit tally — it counts down."
    )]
    pub current_pass_count: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointListResult {
    pub breakpoints: Vec<BreakpointInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointSetResult {
    pub id: u32,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SymbolInfo {
    pub name: String,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub module: Option<String>,
    pub size: Option<u64>,
    pub flags: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SymbolLookupResult {
    pub symbols: Vec<SymbolInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeInfo {
    pub name: String,
    pub size: u32,
    pub type_id: u32,
    pub fields: Vec<TypeField>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeField {
    pub name: String,
    pub offset: u32,
    pub size: u32,
    pub type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeResolveResult {
    pub types: Vec<TypeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Instruction {
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub length: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DisassemblyResult {
    pub instructions: Vec<Instruction>,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub start_address: u64,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub end_address: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriverInfo {
    pub name: String,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub base_address: u64,
    pub size: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriverListResult {
    pub drivers: Vec<DriverInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HandleInfo {
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub handle: u64,
    pub object_type: String,
    #[serde(with = "crate::hexfmt")]
    #[schemars(with = "String")]
    pub object: u64,
    pub granted_access: u32,
    pub process_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HandleListResult {
    pub handles: Vec<HandleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionResult {
    pub output: String,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EtwEvent {
    pub provider_id: String,
    pub event_id: u16,
    pub timestamp: String,
    pub process_id: u32,
    pub thread_id: u32,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EtwResult {
    pub events: Vec<EtwEvent>,
    pub status: String,
    #[serde(default)]
    pub dropped_events: u64,
    #[serde(default)]
    pub upstream_lost_events: u64,
    #[serde(default)]
    pub remaining_events: usize,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdPosition {
    pub sequence: u64,
    pub step: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdSeekResult {
    pub position: TtdPosition,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdOpenParams {
    pub trace_path: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdOpenResult {
    pub session_id: String,
    pub first: TtdPosition,
    pub last: TtdPosition,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub u64);

impl From<Address> for u64 {
    fn from(value: Address) -> Self {
        value.0
    }
}

impl Serialize for Address {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        hexfmt::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AddressVisitor;

        impl<'de> Visitor<'de> for AddressVisitor {
            type Value = Address;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an integer address or a hex/decimal string")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(Address(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value < 0 {
                    return Err(E::custom(format!("address cannot be negative: {value}")));
                }
                Ok(Address(value as u64))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_u64_str(value).map(Address).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(AddressVisitor)
    }
}

fn parse_u64_str(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("numeric string is empty".to_string());
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex value '{value}': {e}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|e| format!("invalid decimal value '{value}': {e}"))
    }
}

pub mod hexfmt {
    use serde::de::{self, Deserializer, Visitor};
    use serde::Serializer;
    use std::fmt;

    pub fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{value:x}"))
    }

    struct HexVisitor;
    impl<'de> Visitor<'de> for HexVisitor {
        type Value = u64;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a u64 as a hex/decimal string or a JSON number")
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            Ok(v)
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
            u64::try_from(v).map_err(|_| E::custom("value cannot be negative"))
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
            super::parse_u64_str(v).map_err(E::custom)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        d.deserialize_any(HexVisitor)
    }

    pub mod opt {
        use serde::de::Deserializer;
        use serde::{Deserialize, Serializer};

        pub fn serialize<S: Serializer>(value: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
            match value {
                Some(v) => super::serialize(v, s),
                None => s.serialize_none(),
            }
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum HexOrNum {
            Num(u64),
            Str(String),
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
            let opt: Option<HexOrNum> = Option::deserialize(d)?;
            match opt {
                None => Ok(None),
                Some(HexOrNum::Num(n)) => Ok(Some(n)),
                Some(HexOrNum::Str(s)) => super::super::parse_u64_str(&s)
                    .map(Some)
                    .map_err(serde::de::Error::custom),
            }
        }
    }
}

impl JsonSchema for Address {
    fn schema_name() -> Cow<'static, str> {
        "Address".into()
    }

    fn schema_id() -> Cow<'static, str> {
        concat!(module_path!(), "::Address").into()
    }

    fn json_schema(gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "anyOf": [
                gen.subschema_for::<String>().to_value(),
                gen.subschema_for::<u64>().to_value(),
            ],
            "description": "An integer address or a hex/decimal string (e.g. 0xfffff8045ae0ff80)."
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionCreateParams {
    pub target_type: String,
    pub target: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GenericSessionParams {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EtwEventsParams {
    pub session_id: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KernelHandleListParams {
    pub session_id: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryReadParams {
    pub session_id: String,
    pub address: Address,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryWriteParams {
    pub session_id: String,
    pub address: Address,
    #[schemars(
        description = "Bytes to write. Accepts either a JSON array of byte values\n(`[144, 195]`) or a hex string (`\"0x90c3\"` / `\"90 c3\"`)."
    )]
    #[serde(deserialize_with = "crate::bytes_flexible")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StackTraceParams {
    pub session_id: String,
    pub max_frames: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SymbolLookupParams {
    pub session_id: String,
    pub symbol: String,
    pub module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DisassembleParams {
    pub session_id: String,
    pub address: Address,
    pub count: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointSetParams {
    pub session_id: String,
    pub address: Address,
    pub flags: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointRemoveParams {
    pub session_id: String,
    pub id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionInvokeParams {
    pub session_id: String,
    pub extension: String,
    pub command: String,
    pub args: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EtwStartParams {
    pub session_id: String,
    pub provider_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdSeekParams {
    pub session_id: String,
    pub sequence: u64,
    pub step: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PdbResolveTypeParams {
    pub pdb_path: String,
    pub type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PdbListTypesParams {
    pub pdb_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ResolveTypeParams {
    pub session_id: String,
    pub type_name: String,
}

#[cfg(test)]
mod tests {
    use super::Address;

    #[test]
    fn schema_retains_parameter_and_breakpoint_descriptions() {
        let breakpoint = schemars::schema_for!(super::BreakpointInfo).to_value();
        assert_eq!(
            breakpoint["properties"]["pass_count"]["description"],
            "Configured trigger pass count (the breakpoint fires on the Nth hit)."
        );
        assert_eq!(breakpoint["properties"]["current_pass_count"]["description"], "Passes remaining before this breakpoint next triggers (dbgeng\n`CurrentPassCount`). This is NOT a cumulative hit tally — it counts down.");
        let write = schemars::schema_for!(super::MemoryWriteParams).to_value();
        assert_eq!(write["properties"]["data"]["description"], "Bytes to write. Accepts either a JSON array of byte values\n(`[144, 195]`) or a hex string (`\"0x90c3\"` / `\"90 c3\"`).");
    }

    fn parse(s: &str) -> serde_json::Result<Address> {
        serde_json::from_str(s)
    }

    #[test]
    fn address_accepts_integer() {
        assert_eq!(parse("18446735296321093504").unwrap().0, 0xfffff8045ae0ff80);
    }

    #[test]
    fn address_accepts_hex_string() {
        assert_eq!(
            parse("\"0xfffff8045ae0ff80\"").unwrap().0,
            0xfffff8045ae0ff80
        );
    }

    #[test]
    fn address_accepts_uppercase_hex_prefix() {
        assert_eq!(parse("\"0XDeadBeef\"").unwrap().0, 0xdeadbeef);
    }

    #[test]
    fn address_accepts_owned_strings() {
        let input = serde_json::json!(" 0XDeadBeef ");
        assert_eq!(
            serde_json::from_value::<Address>(input).unwrap(),
            Address(0xdeadbeef)
        );
        assert!(serde_json::from_value::<Address>(serde_json::json!("0xgg")).is_err());
    }

    #[test]
    fn address_streams_as_lowercase_hex_without_padding() {
        let mut output = Vec::new();
        serde_json::to_writer(&mut output, &[Address(0), Address(10), Address(u64::MAX)]).unwrap();
        assert_eq!(output, br#"["0x0","0xa","0xffffffffffffffff"]"#);
    }

    #[test]
    fn address_accepts_decimal_string() {
        assert_eq!(
            parse("\"18446735296321093504\"").unwrap().0,
            0xfffff8045ae0ff80
        );
    }

    #[test]
    fn address_rejects_invalid_hex() {
        assert!(parse("\"0xGGG\"").is_err());
    }

    #[test]
    fn address_rejects_garbage_string() {
        assert!(parse("\"not-an-address\"").is_err());
    }

    #[test]
    fn address_rejects_negative_integer() {
        assert!(parse("-1").is_err());
    }

    #[test]
    fn address_rejects_empty_string() {
        assert!(parse("\"\"").is_err());
    }

    #[test]
    fn address_serializes_as_hex_string() {
        assert_eq!(
            serde_json::to_value(Address(0xdeadbeef)).unwrap(),
            serde_json::json!("0xdeadbeef")
        );
    }

    #[test]
    fn large_pointer_fields_round_trip_as_hex_strings() {
        let addr = 0xfffff8045ae0ff80u64;
        let r = super::MemoryWriteResult {
            address: addr,
            bytes_written: 4,
            status: "ok".to_string(),
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["address"], serde_json::json!("0xfffff8045ae0ff80"));
        let back: super::MemoryWriteResult = serde_json::from_value(v).unwrap();
        assert_eq!(back.address, addr);
    }

    #[test]
    fn optional_pointer_fields_serialize_as_hex_or_null() {
        let t = super::ThreadInfo {
            tid: 1,
            pid: Some(4),
            teb: Some(0xfffff80012340000),
            start_address: None,
            state: "unknown".to_string(),
            priority: None,
        };
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!(v["teb"], serde_json::json!("0xfffff80012340000"));
        assert_eq!(v["start_address"], serde_json::Value::Null);
    }

    #[test]
    fn write_data_accepts_hex_string_or_byte_array() {
        let a: super::MemoryWriteParams =
            serde_json::from_str(r#"{"session_id":"s","address":"0x1000","data":"0x90c3"}"#)
                .unwrap();
        assert_eq!(a.data, vec![0x90, 0xc3]);
        let b: super::MemoryWriteParams =
            serde_json::from_str(r#"{"session_id":"s","address":"0x1000","data":"90 c3"}"#)
                .unwrap();
        assert_eq!(b.data, vec![0x90, 0xc3]);
        let c: super::MemoryWriteParams =
            serde_json::from_str(r#"{"session_id":"s","address":"0x1000","data":[144,195]}"#)
                .unwrap();
        assert_eq!(c.data, vec![144, 195]);
    }

    #[test]
    fn byte_strings_reject_signs_in_any_pair() {
        for data in ["+1", "0x+f", "aa+1", "00 + a 23", "00-1"] {
            assert!(
                super::bytes_flexible(serde_json::json!(data)).is_err(),
                "{data}"
            );
        }
    }

    #[test]
    fn byte_strings_preserve_all_values_and_whitespace() {
        let input: Vec<_> = (0..=u8::MAX).collect();
        let mut text = String::from(" 0X");
        for b in &input {
            text.push_str(&format!("{b:02X}\u{2003}"));
        }
        assert_eq!(
            super::bytes_flexible(serde_json::json!(text)).unwrap(),
            input
        );
        let split_pair = super::bytes_flexible(serde_json::json!("a \t F\n 0 1")).unwrap();
        assert_eq!(split_pair, [0xaf, 1]);
        assert!(super::bytes_flexible(serde_json::json!([256])).is_err());
    }

    #[test]
    fn write_data_rejects_non_ascii_without_panicking() {
        for data in ["aéb", "😀", "0xéé", "abc", "gg"] {
            let input = serde_json::json!({"session_id":"s","address":"0x1000","data":data});
            assert!(serde_json::from_value::<super::MemoryWriteParams>(input).is_err());
        }
    }
}
