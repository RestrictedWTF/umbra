pub mod assetripper;
pub mod catalogue;
pub mod cpp2il;
pub mod il2cpp_binary;
pub mod il2cpp_dumper_rs;
pub mod il2cpp_engine;
pub mod il2cpp_meta;
pub mod il2cppdumper;
pub mod metadata;
pub mod simd;

pub use il2cpp_engine::Il2CppManager;

use common::Result;
use serde_json::Value;

pub async fn call_cpp2il(operation: &str, arguments: Value) -> Result<Value> {
    cpp2il::dispatch(operation, arguments).await
}

pub async fn call_il2cppdumper(operation: &str, arguments: Value) -> Result<Value> {
    il2cppdumper::dispatch(operation, arguments).await
}

pub async fn call_il2cpp_dumper_rs(operation: &str, arguments: Value) -> Result<Value> {
    il2cpp_dumper_rs::dispatch(operation, arguments).await
}

pub async fn call_assetripper(operation: &str, arguments: Value) -> Result<Value> {
    assetripper::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{
        assetripper_entries, cpp2il_entries, il2cpp_dumper_rs_entries, il2cpp_entries,
        il2cppdumper_entries, Dispatcher,
    };
    use super::{call_assetripper, call_cpp2il, call_il2cpp_dumper_rs, call_il2cppdumper};
    use common::DebugError;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn unity_catalogue_entries_are_unique_and_partitioned() {
        for (entries, expected_r, expected_c) in [
            (il2cpp_entries(), 9, 4),
            (cpp2il_entries(), 2, 1),
            (il2cppdumper_entries(), 2, 1),
            (il2cpp_dumper_rs_entries(), 2, 1),
            (assetripper_entries(), 2, 1),
        ] {
            let mut seen = BTreeSet::new();
            let (mut r, mut c) = (0, 0);
            for entry in entries {
                assert!(seen.insert(entry.operation));
                assert!(entry.schema.is_object());
                match entry.dispatcher {
                    Dispatcher::Read => {
                        assert!(!entry.mutates_state);
                        r += 1;
                    }
                    Dispatcher::Call => {
                        assert!(entry.mutates_state);
                        c += 1;
                    }
                }
            }
            assert_eq!((r, c), (expected_r, expected_c));
        }
    }

    #[tokio::test]
    async fn unity_offline_metadata_query_bundle_and_guards() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp = std::env::temp_dir().join(format!("umbra_unity_unit_{stamp}"));
        let dump_sub = temp.join("dump_rs").join("Dump0");
        std::fs::create_dir_all(&dump_sub).unwrap();

        let mut meta = vec![0u8; 256];
        meta[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
        meta[4..8].copy_from_slice(&39u32.to_le_bytes());
        meta[24..28].copy_from_slice(&200u32.to_le_bytes());
        meta[28..32].copy_from_slice(&32u32.to_le_bytes());
        let sample = b"Assembly-CSharp\0PlayerCtrl\0\0";
        meta[200..200 + sample.len()].copy_from_slice(sample);
        let meta_path = temp.join("global-metadata.dat");
        std::fs::write(&meta_path, &meta).unwrap();

        let parsed = call_cpp2il(
            "inspect_metadata",
            json!({ "path": meta_path, "sample_strings": 10 }),
        )
        .await
        .unwrap();
        assert_eq!(parsed["magic"], "0xfab11baf");
        assert_eq!(parsed["version"], 39);
        assert_eq!(parsed["supported_version_hint"], true);
        assert_eq!(
            parsed["sample_strings"],
            json!(["Assembly-CSharp", "PlayerCtrl"])
        );

        let mut bad_meta = meta.clone();
        bad_meta[0] = 0x00;
        let bad_path = temp.join("bad.dat");
        std::fs::write(&bad_path, &bad_meta).unwrap();
        let err = call_cpp2il("inspect_metadata", json!({ "path": bad_path }))
            .await
            .unwrap_err();
        assert!(matches!(err, DebugError::InvalidParameter { .. }));

        std::fs::write(
            dump_sub.join("script.json"),
            json!({
                "ScriptMethod": [
                    { "Address": 4096, "Name": "Player$$Move", "Signature": "void Move()" }
                ],
                "ScriptMetadata": []
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            dump_sub.join("stringliteral.json"),
            json!([{ "value": "secret_token", "address": "0x100" }]).to_string(),
        )
        .unwrap();
        std::fs::write(
            dump_sub.join("dump.cs"),
            "public class Player // TypeDefIndex: 1\n{\n\tpublic int hp; // 0x67676767\n}\n",
        )
        .unwrap();

        let sum = call_il2cpp_dumper_rs(
            "query_dump",
            json!({ "dump_dir": temp.join("dump_rs"), "kind": "summary" }),
        )
        .await
        .unwrap();
        assert_eq!(sum["counts"]["methods"], 1);
        assert_eq!(sum["suspicious_0x67676767_offsets"], 1);

        let methods = call_il2cppdumper(
            "query_dump",
            json!({ "dump_dir": dump_sub, "kind": "methods", "query": "move" }),
        )
        .await
        .unwrap();
        assert_eq!(methods["total"], 1);

        let strs = call_il2cppdumper(
            "query_dump",
            json!({ "dump_dir": dump_sub, "kind": "strings", "query": "secret" }),
        )
        .await
        .unwrap();
        assert_eq!(strs["total"], 1);

        let mut bundle = Vec::new();
        bundle.extend_from_slice(b"UnityFS\0");
        bundle.extend_from_slice(&8u32.to_be_bytes());
        bundle.extend_from_slice(b"5.x.x\0");
        bundle.extend_from_slice(b"2022.3.10f1\0");
        bundle.extend_from_slice(&1234u64.to_be_bytes());
        bundle.extend_from_slice(&64u32.to_be_bytes());
        bundle.extend_from_slice(&128u32.to_be_bytes());
        bundle.extend_from_slice(&0x43u32.to_be_bytes());
        let bundle_path = temp.join("data.bundle");
        std::fs::write(&bundle_path, &bundle).unwrap();

        let bi = call_assetripper("inspect", json!({ "path": bundle_path }))
            .await
            .unwrap();
        assert_eq!(bi["kind"], "unity_bundle");
        assert_eq!(bi["signature"], "UnityFS");
        assert_eq!(bi["format_version"], 8);
        assert_eq!(bi["generator_version"], "2022.3.10f1");

        let err = call_assetripper("info", json!({ "executable": temp.join("missing_ar.exe") }))
            .await
            .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
