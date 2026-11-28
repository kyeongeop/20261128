//! CLI tests covering the stable exit-code contract.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use release_gate::exit_code;

fn fixture_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/bin");
    assert!(dir.is_dir(), "fixtures missing; run `sh fixtures/build.sh`");
    dir
}

/// Compose a package in a temp dir from in-repo fixtures only.
fn compose_package(name: &str, files: &[&str]) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("release-gate-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for file in files {
        fs::copy(fixture_dir().join(file), dir.join(file)).unwrap();
    }
    dir
}

fn run_gate(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_release-gate"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn exit_pass_when_all_targets_hardened() {
    let dir = compose_package("pass", &["app-hardened", "libhardened.so", "libgood.a"]);
    let (code, stdout, _) = run_gate(&["check", dir.to_str().unwrap()]);
    assert_eq!(code, exit_code::PASS, "stdout: {stdout}");
    assert!(stdout.contains("gate: PASS"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn exit_gate_failed_and_lists_blocking_files() {
    let dir = compose_package("fail", &["app-hardened", "app-no-pie", "libweak.so"]);
    let (code, stdout, _) = run_gate(&["check", dir.to_str().unwrap()]);
    assert_eq!(code, exit_code::GATE_FAILED, "stdout: {stdout}");
    assert!(stdout.contains("app-no-pie"));
    assert!(stdout.contains("libweak.so"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn exit_usage_on_bad_arguments() {
    let (code, _, _) = run_gate(&[]);
    assert_eq!(code, exit_code::USAGE);
    let (code, _, _) = run_gate(&["check"]);
    assert_eq!(code, exit_code::USAGE);
    let (code, _, _) = run_gate(&["bogus"]);
    assert_eq!(code, exit_code::USAGE);
}

#[test]
fn exit_io_error_on_missing_package() {
    let missing = Path::new("/nonexistent-release-gate-dir");
    let (code, _, _) = run_gate(&["check", missing.to_str().unwrap()]);
    assert_eq!(code, exit_code::IO_ERROR);
}

#[test]
fn exit_report_error_on_unwritable_report_path() {
    let dir = compose_package("report", &["app-hardened"]);
    let (code, _, _) = run_gate(&[
        "check",
        dir.to_str().unwrap(),
        "--json",
        "/nonexistent-dir/report.json",
    ]);
    assert_eq!(code, exit_code::REPORT_ERROR);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn writes_json_and_html_reports() {
    let dir = compose_package("reports", &["app-hardened", "libplain.a"]);
    let json_path = dir.join("report.json");
    let html_path = dir.join("report.html");
    let (code, _, _) = run_gate(&[
        "check",
        dir.to_str().unwrap(),
        "--json",
        json_path.to_str().unwrap(),
        "--html",
        html_path.to_str().unwrap(),
    ]);
    assert_eq!(code, exit_code::GATE_FAILED);

    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(json["schema"], "release-gate/v1");
    assert_eq!(json["verdict"], "fail");
    let failed = json["failed_files"].as_array().unwrap();
    assert!(failed.iter().any(|f| f == "libplain.a"));

    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("libplain.a"));
    fs::remove_dir_all(&dir).ok();
}
