pub mod apktool;
pub mod catalogue;
pub mod jadx;

use common::Result;
use serde_json::Value;

pub async fn call_jadx(operation: &str, arguments: Value) -> Result<Value> {
    jadx::dispatch(operation, arguments).await
}

pub async fn call_apktool(operation: &str, arguments: Value) -> Result<Value> {
    apktool::dispatch(operation, arguments).await
}

#[cfg(test)]
mod tests {
    use super::catalogue::{apktool_entries, jadx_entries, Dispatcher};
    use super::{call_apktool, call_jadx};
    use common::DebugError;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn android_catalogue_entries_are_unique_and_partitioned() {
        let mut seen = BTreeSet::new();
        let jadx = jadx_entries();
        assert_eq!(jadx.len(), 4);
        let mut r = 0;
        let mut c = 0;
        for entry in jadx {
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
        assert_eq!((r, c), (3, 1));

        seen.clear();
        let apk = apktool_entries();
        assert_eq!(apk.len(), 4);
        let (mut r, mut c) = (0, 0);
        for entry in apk {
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
        assert_eq!((r, c), (2, 2));
    }

    #[tokio::test]
    async fn android_offline_dex_manifest_search_and_guards() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp = std::env::temp_dir().join(format!("umbra_android_unit_{stamp}"));
        std::fs::create_dir_all(temp.join("smali")).unwrap();

        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n039\0");
        dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        dex[56..60].copy_from_slice(&12u32.to_le_bytes());
        dex[88..92].copy_from_slice(&7u32.to_le_bytes());
        let dex_path = temp.join("classes.dex");
        std::fs::write(&dex_path, &dex).unwrap();

        let dex_info = call_jadx("inspect", json!({ "path": dex_path }))
            .await
            .unwrap();
        assert_eq!(dex_info["format"], "dex");
        assert_eq!(dex_info["dex_version"], "039");
        assert_eq!(dex_info["counts"]["string_ids"], 12);
        assert_eq!(dex_info["counts"]["method_ids"], 7);

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.umbra.probe" android:versionCode="2" android:versionName="1.2">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:debuggable="true" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true" />
        <service android:name=".BgService" android:exported="false" />
    </application>
</manifest>"#;
        std::fs::write(temp.join("AndroidManifest.xml"), manifest).unwrap();
        std::fs::write(
            temp.join("apktool.yml"),
            "versionCode: '2'\nversionName: 1.2\n",
        )
        .unwrap();
        let parsed = call_apktool("inspect_manifest", json!({ "path": temp }))
            .await
            .unwrap();
        assert_eq!(parsed["package"], "com.umbra.probe");
        assert_eq!(parsed["debuggable"], true);
        assert_eq!(
            parsed["permissions"],
            json!(["android.permission.INTERNET"])
        );
        assert_eq!(parsed["activities"][0]["exported"], true);
        assert_eq!(parsed["services"][0]["exported"], false);

        std::fs::write(
            temp.join("smali").join("Probe.smali"),
            ".class public Lcom/umbra/Probe;\n",
        )
        .unwrap();
        let found = call_jadx(
            "search",
            json!({ "directory": temp, "query": "umbra/probe" }),
        )
        .await
        .unwrap();
        assert_eq!(found["total_matches"], 1);

        let err = call_jadx(
            "info",
            json!({ "jadx_path": temp.join("missing_jadx.bat") }),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let err = call_apktool("info", json!({ "apktool_path": temp.join("missing.jar") }))
            .await
            .unwrap_err();
        assert!(matches!(err, DebugError::NotSupported { .. }));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
