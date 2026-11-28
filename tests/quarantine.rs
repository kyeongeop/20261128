mod common;

use artifact_quarantine::error::Error;
use artifact_quarantine::{ArtifactStore, QuarantineInput};
use common::TempStore;
use serde_json::Value;

fn input(version: &str) -> QuarantineInput {
    QuarantineInput {
        artifact: "app".to_owned(),
        version: version.to_owned(),
        reason: "检测到已知恶意构建指纹".to_owned(),
        operator: "alice".to_owned(),
    }
}

#[test]
fn quarantine_removes_entries_and_preserves_package_with_evidence() {
    let env = TempStore::from_fixture();

    let record = env.store.quarantine(&input("1.1.0")).expect("quarantine");

    // 原始包从 packages 移出，并在隔离区原样保留。
    assert!(
        !env.path("packages/app/1.1.0/app-bin").exists(),
        "原始包目录不应再保留制品文件"
    );
    let quarantined = env.path("quarantine/app@1.1.0/package/app-bin");
    assert!(quarantined.is_file(), "隔离区必须保留原始包");

    // 证据哈希与实际保留包一致。
    let bytes = std::fs::read(&quarantined).unwrap();
    let actual_sha = sha256_hex(&bytes);
    assert_eq!(record.sha256, actual_sha);
    assert_eq!(record.size as usize, bytes.len());

    // object 证据：真实 ELF 夹具应识别出格式、架构与 build-id。
    assert_eq!(record.object_format.as_deref(), Some("Elf64"));
    assert!(record.object_arch.is_some());
    assert!(record.build_id.is_some(), "ELF build-id 应被 object 提取");

    // 下载入口：beta 中的 1.1.0 被移除，其它条目保留。
    let catalog = env.store.catalog_snapshot().unwrap();
    let beta = catalog["channels"]["beta"].as_array().unwrap();
    assert!(beta
        .iter()
        .all(|e| e["versionId"] != Value::from("app@1.1.0")));
    assert_eq!(catalog["channels"]["stable"][0]["versionId"], "app@1.0.0");

    // 记录中保留被移出的渠道证据。
    assert_eq!(record.removed_from_channels, vec!["beta".to_owned()]);
    assert!(record.recovered.is_none());
}

#[test]
fn quarantine_removes_version_from_every_channel() {
    let env = TempStore::from_fixture();
    let record = env.store.quarantine(&input("1.0.0")).expect("quarantine");

    let catalog = env.store.catalog_snapshot().unwrap();
    for channel in ["stable", "beta", "canary"] {
        let entries = catalog["channels"][channel].as_array().unwrap();
        assert!(entries
            .iter()
            .all(|e| e["versionId"] != Value::from("app@1.0.0")));
    }
    let mut removed = record.removed_from_channels.clone();
    removed.sort();
    assert_eq!(removed, vec!["beta".to_owned(), "stable".to_owned()]);
}

#[test]
fn quarantined_version_cannot_be_promoted_again() {
    let env = TempStore::from_fixture();
    env.store.quarantine(&input("1.1.0")).unwrap();

    let err = env
        .store
        .publish("canary", "app", "1.1.0", "alice")
        .expect_err("冻结版本不得推广");
    assert_eq!(err.code(), "E1004");

    // 未隔离版本的常规推广仍然可用。
    env.store
        .publish("canary", "app", "1.0.0", "alice")
        .expect("未隔离版本可推广");
}

#[test]
fn duplicate_and_missing_quarantine_have_stable_codes() {
    let env = TempStore::from_fixture();
    env.store.quarantine(&input("1.1.0")).unwrap();

    let duplicate = env.store.quarantine(&input("1.1.0")).unwrap_err();
    assert_eq!(duplicate.code(), "E1002");

    let missing = env
        .store
        .quarantine(&QuarantineInput {
            artifact: "app".to_owned(),
            version: "9.9.9".to_owned(),
            reason: "x".to_owned(),
            operator: "alice".to_owned(),
        })
        .unwrap_err();
    assert_eq!(missing.code(), "E1001");
}

#[test]
fn open_without_catalog_uses_stable_code() {
    let temp = std::env::temp_dir().join(format!(
        "aq-test-empty-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp).unwrap();
    let err = ArtifactStore::open(&temp).unwrap_err();
    assert_eq!(err.code(), "E1000");
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn invalid_identity_is_rejected() {
    let env = TempStore::from_fixture();
    let err = env
        .store
        .quarantine(&QuarantineInput {
            artifact: "app".to_owned(),
            version: "1.1.0".to_owned(),
            reason: "x".to_owned(),
            operator: "".to_owned(),
        })
        .unwrap_err();
    assert!(matches!(err, Error { .. }));
    assert_eq!(err.code(), "E1012");
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}
