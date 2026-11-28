mod common;

use std::fs;

use rollback_impact::export::{overall_disposition, render, write_checklist, ExportFormat};
use rollback_impact::graph::{build_graph, GraphRequest};
use rollback_impact::model::Disposition;

use common::{demo_dir, FIXED_NOW};

fn graph() -> rollback_impact::ImpactGraph {
    let dir = demo_dir();
    let request = GraphRequest {
        fixture_dir: &dir,
        product: "payments-gateway",
        version: "1.4.0",
        generated_at: FIXED_NOW,
    };
    build_graph(&request).unwrap()
}

#[test]
fn json_checklist_round_trips() {
    let graph = graph();
    let rendered = render(&graph, ExportFormat::Json);
    let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(value["export_format"], "json");
    assert_eq!(value["graph"]["target_version"], "1.4.0");
    assert_eq!(value["graph"]["immediate_count"], 3);
    assert_eq!(value["graph"]["manual_count"], 6);
    assert_eq!(
        value["graph"]["rollback_candidate"],
        serde_json::json!("1.3.0")
    );
}

#[test]
fn markdown_checklist_contains_both_sections() {
    let graph = graph();
    let rendered = render(&graph, ExportFormat::Markdown);
    assert!(rendered.contains("# 发布回滚清单"));
    assert!(rendered.contains("## 可立即回滚"));
    assert!(rendered.contains("## 需人工协调"));
    assert!(rendered.contains("mirror-eu-central"));
    assert!(rendered.contains("cred-partner-a"));
    assert!(rendered.contains("## 制品校验"));
    assert!(rendered.contains("ea76cd10acb1c1bd9f9000cae05f485b16d123cc4a2d9188d27695dc1e46ee6b"));
}

#[test]
fn writes_checklist_to_disk() {
    let graph = graph();
    let dir = std::env::temp_dir().join("rollback_impact_export_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let output = dir.join("checklist.md");

    write_checklist(&output, &graph, ExportFormat::Markdown).unwrap();
    let content = fs::read_to_string(&output).unwrap();
    assert!(content.starts_with("# 发布回滚清单"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overall_disposition_is_manual_when_any_blocker_exists() {
    let graph = graph();
    assert_eq!(overall_disposition(&graph), Disposition::ManualCoordination);
}
