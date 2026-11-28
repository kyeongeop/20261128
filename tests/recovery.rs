mod common;

use artifact_quarantine::{QuarantineInput, RecoveryDecisionInput, RecoveryRequestInput};
use common::TempStore;

fn quarantine_1_1_0(store: &artifact_quarantine::ArtifactStore) {
    store
        .quarantine(&QuarantineInput {
            artifact: "app".to_owned(),
            version: "1.1.0".to_owned(),
            reason: "污染".to_owned(),
            operator: "alice".to_owned(),
        })
        .unwrap();
}

fn request(channel: &str) -> RecoveryRequestInput {
    RecoveryRequestInput {
        version_id: "app@1.1.0".to_owned(),
        target_channel: channel.to_owned(),
        requester: "alice".to_owned(),
        reason: "清理完成，申请恢复".to_owned(),
    }
}

#[test]
fn full_recovery_requires_second_person_and_restores_channel() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);

    let req = env.store.request_recovery(&request("stable")).unwrap();
    assert_eq!(req.version_id, "app@1.1.0");
    assert!(env
        .path(&format!("recovery/requests/{}.json", req.request_id))
        .is_file());

    // 申请阶段不得改变下载入口与隔离包。
    assert!(env.path("quarantine/app@1.1.0/package/app-bin").is_file());
    let catalog = env.store.catalog_snapshot().unwrap();
    assert!(catalog["channels"]["stable"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["versionId"] != "app@1.1.0"));

    // 同一人确认被拒绝（稳定错误码 E1009）。
    let same_person = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id.clone(),
            confirmer: "alice".to_owned(),
            approved: true,
            note: String::new(),
        })
        .expect_err("申请人不能自我确认");
    assert_eq!(same_person.code(), "E1009");
    assert!(
        !env.path(&format!("recovery/decisions/{}.json", req.request_id))
            .exists(),
        "被拒绝的确认不得写入结论"
    );

    // 第二人批准后恢复到指定渠道。
    let (decision, entry) = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id.clone(),
            confirmer: "bob".to_owned(),
            approved: true,
            note: "复核通过".to_owned(),
        })
        .unwrap();
    assert!(decision.approved);
    let entry = entry.expect("批准恢复应返回新下载条目");
    assert_eq!(entry["versionId"], "app@1.1.0");
    assert_eq!(entry["recoveredFromQuarantine"], true);

    // 原始包回到原路径，内容与隔离证据哈希一致。
    let restored = env.path("packages/app/1.1.0/app-bin");
    assert!(restored.is_file());
    let record = env.store.find_quarantine("app@1.1.0").unwrap().unwrap();
    let (actual_sha, _) = artifact_quarantine::inspect::sha256_file(&restored).unwrap();
    assert_eq!(actual_sha, record.sha256);

    // catalog 的 stable 渠道出现恢复条目。
    let catalog = env.store.catalog_snapshot().unwrap();
    assert!(catalog["channels"]["stable"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["versionId"] == "app@1.1.0"));

    // 隔离证据追加恢复标记，审计链完整。
    let completion = record.recovered.expect("恢复完成标记");
    assert_eq!(completion.channel, "stable");
    assert_eq!(completion.requester, "alice");
    assert_eq!(completion.confirmer, "bob");
    assert_eq!(completion.request_id, req.request_id);
}

#[test]
fn rejected_request_leaves_quarantine_intact() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    let req = env.store.request_recovery(&request("stable")).unwrap();

    let (decision, entry) = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id.clone(),
            confirmer: "bob".to_owned(),
            approved: false,
            note: "证据不足".to_owned(),
        })
        .unwrap();
    assert!(!decision.approved);
    assert!(entry.is_none());

    // 隔离包与下载入口维持原状，冻结仍然生效。
    assert!(env.path("quarantine/app@1.1.0/package/app-bin").is_file());
    let err = env
        .store
        .publish("canary", "app", "1.1.0", "carol")
        .unwrap_err();
    assert_eq!(err.code(), "E1004");

    // 拒绝后可以重新发起申请。
    let new_req = env.store.request_recovery(&request("canary")).unwrap();
    assert_ne!(new_req.request_id, req.request_id);
}

#[test]
fn decision_cannot_be_processed_twice() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    let req = env.store.request_recovery(&request("stable")).unwrap();
    env.store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id.clone(),
            confirmer: "bob".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap();

    let err = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id,
            confirmer: "carol".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap_err();
    assert_eq!(err.code(), "E1008");
}

#[test]
fn duplicate_pending_request_is_rejected() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    env.store.request_recovery(&request("stable")).unwrap();

    let err = env.store.request_recovery(&request("beta")).unwrap_err();
    assert_eq!(err.code(), "E1006");
}

#[test]
fn recovery_request_validation_codes_are_stable() {
    let env = TempStore::from_fixture();

    // 未隔离版本不能发起恢复。
    let not_quarantined = env.store.request_recovery(&request("stable")).unwrap_err();
    assert_eq!(not_quarantined.code(), "E1003");

    quarantine_1_1_0(&env.store);

    // 未知渠道。
    let bad_channel = env
        .store
        .request_recovery(&request("nightly-xyz"))
        .unwrap_err();
    assert_eq!(bad_channel.code(), "E1005");

    // 不存在的申请。
    let missing = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: "rr-does-not-exist".to_owned(),
            confirmer: "bob".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap_err();
    assert_eq!(missing.code(), "E1007");
}

#[test]
fn tampered_quarantine_package_blocks_recovery() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    let req = env.store.request_recovery(&request("stable")).unwrap();

    // 篡改隔离区原始包（模拟清理过程中被改动）。
    let package = env.path("quarantine/app@1.1.0/package/app-bin");
    let mut bytes = std::fs::read(&package).unwrap();
    bytes[0] ^= 0xFF;
    std::fs::write(&package, bytes).unwrap();

    let err = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id,
            confirmer: "bob".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap_err();
    assert_eq!(err.code(), "E1010");

    // 失败后隔离包仍保留在隔离区，下载入口未被污染。
    assert!(package.is_file());
    let catalog = env.store.catalog_snapshot().unwrap();
    assert!(catalog["channels"]["stable"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["versionId"] != "app@1.1.0"));
}

#[test]
fn recover_to_channel_that_already_has_entry_is_rejected() {
    let env = TempStore::from_fixture();
    // 1.1.0 隔离后，在它没有任何下载入口的情况下申请恢复到 stable。
    quarantine_1_1_0(&env.store);
    let req = env
        .store
        .request_recovery(&RecoveryRequestInput {
            version_id: "app@1.1.0".to_owned(),
            target_channel: "stable".to_owned(),
            requester: "alice".to_owned(),
            reason: "清理完成".to_owned(),
        })
        .unwrap();

    // 在第二人处理前，catalog 被并发改动：stable 已存在同版本条目。
    let catalog_path = env.path("catalog.json");
    let mut catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
    catalog["channels"]["stable"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({ "versionId": "app@1.1.0" }));
    std::fs::write(&catalog_path, serde_json::to_vec_pretty(&catalog).unwrap()).unwrap();

    let err = env
        .store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id,
            confirmer: "carol".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap_err();
    assert_eq!(err.code(), "E1011");

    // 被拦截后隔离包与冻结状态保持不变。
    assert!(env.path("quarantine/app@1.1.0/package/app-bin").is_file());
    assert!(env
        .store
        .find_quarantine("app@1.1.0")
        .unwrap()
        .unwrap()
        .recovered
        .is_none());
}

#[test]
fn completed_recovery_lifts_freeze_and_keeps_audit_trail() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    let req = env.store.request_recovery(&request("canary")).unwrap();
    env.store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id,
            confirmer: "bob".to_owned(),
            approved: true,
            note: String::new(),
        })
        .unwrap();

    // 恢复完成后冻结解除：常规推广恢复可用。
    env.store.publish("beta", "app", "1.1.0", "carol").unwrap();

    // 隔离证据仍然保留（审计链不删除）。
    let record = env.store.find_quarantine("app@1.1.0").unwrap().unwrap();
    assert!(record.recovered.is_some());
    assert!(env.path("quarantine/app@1.1.0/quarantine.json").is_file());
}

#[test]
fn recovery_cases_are_listed_with_decisions() {
    let env = TempStore::from_fixture();
    quarantine_1_1_0(&env.store);
    let req = env.store.request_recovery(&request("stable")).unwrap();
    env.store
        .decide_recovery(&RecoveryDecisionInput {
            request_id: req.request_id.clone(),
            confirmer: "bob".to_owned(),
            approved: false,
            note: "驳回".to_owned(),
        })
        .unwrap();

    let cases = env.store.list_recovery_cases().unwrap();
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].request.request_id, req.request_id);
    let decision = cases[0].decision.as_ref().expect("结论已落盘");
    assert_eq!(decision.confirmer, "bob");
    assert!(!decision.approved);
}
