use std::path::{Path, PathBuf};

use build_attribution::attribution::{AttributionIndex, render_report};
use build_attribution::error::ErrorCode;
use build_attribution::model::{BuildManifest, SecurityReport};
use build_attribution::model::{resolve_output_under_root, resolve_under_root};
use build_attribution::{DEFAULT_MANIFEST, DEFAULT_REPORT, attribute, load_fixtures};
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn report_value() -> Value {
    attribute(&repo_root(), DEFAULT_MANIFEST, DEFAULT_REPORT).expect("fixture pipeline succeeds")
}

fn find_issue<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| issue["id"] == id)
        .unwrap()
}

#[test]
fn every_issue_carries_project_and_target_jump_or_stable_error() {
    let report = report_value();
    for issue in report["issues"].as_array().unwrap() {
        if issue["status"] == "attributed" || issue["status"] == "resolved_by_hash" {
            let attribution = issue["attribution"].as_object().unwrap();
            assert!(attribution["project"].as_str().unwrap().contains('/'));
            assert!(!attribution["target_id"].as_str().unwrap().is_empty());
            assert!(
                attribution["artifact_path"]
                    .as_str()
                    .unwrap()
                    .starts_with("fixtures/")
            );
            assert!(!attribution["link_command"].as_str().unwrap().is_empty());
            assert!(!attribution["sources"].as_array().unwrap().is_empty());
        } else {
            let code = issue["errors"][0]["code"].as_str().unwrap();
            assert!(code.starts_with("E20"), "unexpected code {code}");
        }
    }
}

#[test]
fn unique_artifact_is_attributed_directly() {
    let report = report_value();
    let issue = find_issue(&report, "SEC-1001");
    assert_eq!(issue["status"], "attributed");
    assert_eq!(
        issue["attribution"]["target_id"],
        "services/gateway/gateway-bin"
    );
    assert_eq!(
        issue["attribution"]["sources"][0]["path"],
        "fixtures/projects/gateway/src/main.c"
    );
}

#[test]
fn name_collision_keeps_both_targets_and_hash_disambiguates() {
    let report = report_value();

    let by_hash = find_issue(&report, "SEC-1002");
    assert_eq!(by_hash["status"], "resolved_by_hash");
    assert_eq!(
        by_hash["attribution"]["target_id"],
        "services/billing/payment-bin"
    );
    assert_eq!(by_hash["candidates"].as_array().unwrap().len(), 2);

    let by_build_id = find_issue(&report, "SEC-1003");
    assert_eq!(by_build_id["status"], "resolved_by_hash");
    assert_eq!(
        by_build_id["attribution"]["target_id"],
        "services/legacy/legacy-payment-bin"
    );

    let ambiguous = find_issue(&report, "SEC-1004");
    assert_eq!(ambiguous["status"], "conflict");
    assert_eq!(ambiguous["errors"][0]["code"], "E2005");
    let candidate_ids: Vec<&str> = ambiguous["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|candidate| candidate["target_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        candidate_ids,
        vec![
            "services/billing/payment-bin",
            "services/legacy/legacy-payment-bin"
        ]
    );
}

#[test]
fn duplicate_target_for_same_output_path_is_preserved() {
    let report = report_value();
    let issue = find_issue(&report, "SEC-1005");
    assert_eq!(issue["status"], "conflict");
    assert_eq!(issue["candidates"].as_array().unwrap().len(), 2);

    let agent = report["artifact_index"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["artifact_name"] == "agent")
        .unwrap();
    assert_eq!(agent["targets"].as_array().unwrap().len(), 2);
    let conflict_kinds = agent["conflict_kinds"].as_array().unwrap();
    assert!(
        conflict_kinds
            .iter()
            .any(|kind| kind == "duplicate-target-same-path")
    );
    for target in agent["targets"].as_array().unwrap() {
        assert!(
            target["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error["code"] == "E2005")
        );
    }
}

#[test]
fn missing_artifact_is_unattributed_with_file_not_found_code() {
    let report = report_value();
    let issue = find_issue(&report, "SEC-1006");
    assert_eq!(issue["status"], "unattributed");
    assert_eq!(issue["errors"][0]["code"], ErrorCode::FileNotFound.code());

    let report_artifact = report["artifact_index"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["artifact_name"] == "report")
        .unwrap();
    assert_eq!(report_artifact["targets"][0]["errors"][0]["code"], "E2002");
}

#[test]
fn issue_counts_match_resolved_statuses() {
    let report = report_value();
    let counts = &report["issue_counts"];
    assert_eq!(counts["total"], 6);
    assert_eq!(counts["attributed"], 1);
    assert_eq!(counts["resolved_by_hash"], 2);
    assert_eq!(counts["conflict"], 2);
    assert_eq!(counts["unattributed"], 1);
}

#[test]
fn artifact_index_exposes_hashes_build_ids_and_embedded_sources() {
    let fixtures =
        load_fixtures(&repo_root(), DEFAULT_MANIFEST, DEFAULT_REPORT).expect("fixtures load");
    let rendered = render_report(&fixtures.root, &fixtures.index, &fixtures.report);
    let gateway = rendered["artifact_index"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["artifact_name"] == "gateway")
        .unwrap();
    let target = &gateway["targets"][0];
    assert_eq!(target["sha256"].as_str().unwrap().len(), 64);
    assert!(target["build_id"].as_str().unwrap().len() >= 16);
    assert!(
        target["embedded_sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path.as_str().unwrap().ends_with("gateway/src/main.c"))
    );
}

#[test]
fn stable_error_codes_are_never_renumbered() {
    assert_eq!(ErrorCode::PathTraversal.code(), "E2001");
    assert_eq!(ErrorCode::FileNotFound.code(), "E2002");
    assert_eq!(ErrorCode::InvalidJson.code(), "E2003");
    assert_eq!(ErrorCode::InvalidSchema.code(), "E2004");
    assert_eq!(ErrorCode::DuplicateTarget.code(), "E2005");
    assert_eq!(ErrorCode::UnsupportedObject.code(), "E2006");
    assert_eq!(ErrorCode::InvalidArgument.code(), "E2007");
}

#[test]
fn malformed_json_and_bad_schema_map_to_stable_codes() {
    let root = repo_root();
    let temp = root.join("target/tmp-fixtures");
    std::fs::create_dir_all(&temp).unwrap();
    let bad_json = temp.join("bad.json");
    std::fs::write(&bad_json, "{ not json").unwrap();

    let read = |path: &Path| {
        build_attribution::model::resolve_under_root(&root, &path.display().to_string()).and_then(
            |resolved| {
                let bytes = std::fs::read(&resolved).unwrap();
                serde_json::from_slice::<Value>(&bytes).map_err(|err| {
                    build_attribution::error::Error::new(ErrorCode::InvalidJson, err.to_string())
                })
            },
        )
    };
    let error = read(&bad_json).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidJson);

    let schema_error = BuildManifest::from_value(serde_json::json!({
        "projects": [
            {"project": "tools/x", "targets": [{"name": "x-bin"}]}
        ]
    }));
    assert!(schema_error.is_err());
    assert_eq!(schema_error.unwrap_err().code, ErrorCode::InvalidSchema);

    let report_error = SecurityReport::from_value(serde_json::json!({}));
    assert_eq!(report_error.unwrap_err().code, ErrorCode::InvalidSchema);
}

#[test]
fn unsupported_object_is_reported_not_fatal() {
    let root = repo_root();
    let temp = root.join("target/tmp-fixtures");
    std::fs::create_dir_all(&temp).unwrap();
    let fake_artifact = temp.join("plain.txt");
    std::fs::write(&fake_artifact, b"not an object file").unwrap();

    let manifest = BuildManifest {
        targets: vec![build_attribution::model::BuildTarget {
            project: "tools/plain".to_owned(),
            name: "plain-bin".to_owned(),
            kind: "bin".to_owned(),
            artifact: "target/tmp-fixtures/plain.txt".to_owned(),
            link_command: "echo nothing".to_owned(),
            sources: vec![],
        }],
    };
    let index = AttributionIndex::build(&root, &manifest).unwrap();
    let report = SecurityReport { issues: vec![] };
    let rendered = render_report(&root, &index, &report);
    let artifact = &rendered["artifact_index"][0];
    assert_eq!(artifact["targets"][0]["errors"][0]["code"], "E2006");
    assert_eq!(artifact["targets"][0]["inspected"], false);
}

#[test]
fn fixture_paths_escaping_root_are_rejected_with_e2001() {
    let root = repo_root();
    let error = resolve_under_root(&root, "../../../../etc/passwd").unwrap_err();
    assert_eq!(error.code, ErrorCode::PathTraversal);

    let error =
        resolve_output_under_root(&root, Path::new("/tmp/attribution-escape.json")).unwrap_err();
    assert_eq!(error.code, ErrorCode::PathTraversal);
}

#[test]
fn output_paths_inside_root_are_created_and_resolved() {
    let root = repo_root();
    let output =
        resolve_output_under_root(&root, Path::new("target/tmp-fixtures/nested/out.json")).unwrap();
    assert!(output.starts_with(root.canonicalize().unwrap()));
    assert!(output.parent().unwrap().is_dir());
}
