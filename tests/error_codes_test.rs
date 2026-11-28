mod common;

use std::fs;
use std::path::PathBuf;

use rollback_impact::export::ExportFormat;
use rollback_impact::graph::{build_graph, GraphRequest};
use rollback_impact::ImpactError;

use common::{broken_ref_dir, demo_dir, fixtures_dir, FIXED_NOW};

fn request_at<'a>(dir: &'a PathBuf, product: &'a str, version: &'a str) -> GraphRequest<'a> {
    GraphRequest {
        fixture_dir: dir,
        product,
        version,
        generated_at: FIXED_NOW,
    }
}

#[test]
fn e1001_when_fixture_dir_missing() {
    let dir = fixtures_dir().join("does-not-exist");
    let err = build_graph(&request_at(&dir, "p", "v")).unwrap_err();
    assert!(matches!(err, ImpactError::FixtureDirMissing(_)));
    assert_eq!(err.code(), "E1001");
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn e1002_when_required_file_missing() {
    let root = std::env::temp_dir().join("rollback_impact_e1002");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("blobs")).unwrap();
    fs::write(root.join("releases.json"), "[]").unwrap();
    // 缺少其余五个必需文件。
    let err = build_graph(&request_at(&root, "p", "v")).unwrap_err();
    assert_eq!(err.code(), "E1002");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn e1003_when_json_malformed() {
    let root = std::env::temp_dir().join("rollback_impact_e1003");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    for name in [
        "releases.json",
        "artifacts.json",
        "dependencies.json",
        "mirror_replicas.json",
        "test_environments.json",
        "credentials.json",
    ] {
        fs::write(root.join(name), "{ not valid json").unwrap();
    }
    let err = build_graph(&request_at(&root, "p", "v")).unwrap_err();
    assert_eq!(err.code(), "E1003");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn e1004_when_reference_broken() {
    let dir = broken_ref_dir();
    let err = build_graph(&request_at(&dir, "payments-gateway", "1.4.0")).unwrap_err();
    assert_eq!(err.code(), "E1004");
}

#[test]
fn e1005_when_release_not_found() {
    let dir = demo_dir();
    let err = build_graph(&request_at(&dir, "payments-gateway", "9.9.9")).unwrap_err();
    assert_eq!(err.code(), "E1005");
}

#[test]
fn e1009_when_export_path_unwritable() {
    let graph = build_graph(&request_at(&demo_dir(), "payments-gateway", "1.4.0")).unwrap();
    let output = PathBuf::from("/nonexistent-dir-rollback/checklist.json");
    let err =
        rollback_impact::export::write_checklist(&output, &graph, ExportFormat::Json).unwrap_err();
    assert_eq!(err.code(), "E1009");
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn e1006_when_artifact_blob_missing() {
    let root = std::env::temp_dir().join("rollback_impact_e1006");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("blobs")).unwrap();
    fs::write(
        root.join("releases.json"),
        r#"[{"product":"p","version":"1","released_at":"2026-11-01T00:00:00Z","yanked":false}]"#,
    )
    .unwrap();
    fs::write(
        root.join("artifacts.json"),
        r#"[{"artifact_id":"a1","product":"p","version":"1","blob_path":"blobs/missing","sha256":"00"}]"#,
    )
    .unwrap();
    for name in [
        "dependencies.json",
        "mirror_replicas.json",
        "test_environments.json",
        "credentials.json",
    ] {
        fs::write(root.join(name), "[]").unwrap();
    }

    let err = build_graph(&request_at(&root, "p", "1")).unwrap_err();
    assert_eq!(err.code(), "E1006");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn error_display_contains_stable_code() {
    let err = ImpactError::ReleaseNotFound("x@1".to_string());
    let text = err.to_string();
    assert!(text.starts_with("E1005:"));
}
