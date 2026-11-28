mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use common::{demo_dir, lone_release_dir, FIXED_NOW};

fn bin_path() -> PathBuf {
    let exe = env!("CARGO_BIN_EXE_rollback-impact");
    PathBuf::from(exe)
}

#[test]
fn cli_prints_json_graph_and_zero_exit() {
    let output = Command::new(bin_path())
        .arg("graph")
        .arg("--fixture")
        .arg(demo_dir())
        .arg("--product")
        .arg("payments-gateway")
        .arg("--version")
        .arg("1.4.0")
        .arg("--at")
        .arg(FIXED_NOW)
        .output()
        .expect("CLI 可执行");

    assert!(output.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("标准输出为合法 JSON 清单");
    assert_eq!(value["graph"]["target_version"], "1.4.0");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("manual_coordination"));
}

#[test]
fn cli_exports_markdown_checklist_to_output() {
    let dir = std::env::temp_dir().join("rollback_impact_cli_export");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let output = dir.join("rollback-checklist.md");

    let status = Command::new(bin_path())
        .arg("graph")
        .arg("--fixture")
        .arg(demo_dir())
        .arg("--product")
        .arg("payments-gateway")
        .arg("--version")
        .arg("1.4.0")
        .arg("--format")
        .arg("markdown")
        .arg("--output")
        .arg(&output)
        .arg("--at")
        .arg(FIXED_NOW)
        .status()
        .unwrap();
    assert!(status.success());

    let content = fs::read_to_string(&output).unwrap();
    assert!(content.contains("# 发布回滚清单"));
    assert!(content.contains("## 需人工协调"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_emits_stable_error_code_on_stderr_and_nonzero_exit() {
    let output = Command::new(bin_path())
        .arg("graph")
        .arg("--fixture")
        .arg(lone_release_dir())
        .arg("--product")
        .arg("greenfield-api")
        .arg("--version")
        .arg("0.1.0")
        .arg("--require-candidate")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error_code"], "E1008");
}

#[test]
fn cli_help_succeeds() {
    let output = Command::new(bin_path()).arg("--help").output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("发布回滚影响图"));
}
