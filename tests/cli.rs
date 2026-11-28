use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn temp_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "release-provenance-cli-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    path
}

fn run(args: &[&str], out: &Path) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_release-provenance"))
        .current_dir(manifest())
        .args(args)
        .arg("--output")
        .arg(out)
        .output()
        .expect("run release-provenance");
    assert!(
        output.status.code().is_some(),
        "process terminated by signal"
    );
    output
}

fn read_report(out: &Path) -> serde_json::Value {
    let bytes = fs::read(out.join("provenance-report.json")).expect("json report");
    serde_json::from_slice(&bytes).expect("valid report json")
}

#[test]
fn cli_verified_fixture_exits_zero_and_writes_page() {
    let out = temp_dir("verified");
    let output = run(
        &["verify", "--release", "fixtures/releases/valid.json"],
        &out,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = read_report(&out);
    assert_eq!(report["status"], "verified");
    let html = fs::read_to_string(out.join("index.html")).expect("html report");
    assert!(html.contains("验证通过"));
    assert!(html.contains("data-stage=\"builder\""));
}

#[test]
fn cli_unknown_format_exits_three_and_requires_manual_review() {
    let out = temp_dir("unknown");
    let output = run(
        &[
            "verify",
            "--release",
            "fixtures/releases/unknown-format.json",
        ],
        &out,
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report = read_report(&out);
    assert_eq!(report["status"], "manual_review");
    assert_eq!(report["provenance"]["format"], "unknown");
    assert_eq!(report["checks"]["builder"]["status"], "pending");
    let html = fs::read_to_string(out.join("index.html")).expect("html report");
    assert!(html.contains("待人工确认"));
    assert!(!html.contains("验证通过"));
}

#[test]
fn cli_failed_verification_exits_one() {
    let out = temp_dir("failed");
    let output = run(
        &[
            "verify",
            "--release",
            "fixtures/releases/artifact-mismatch.json",
        ],
        &out,
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = read_report(&out);
    assert_eq!(report["status"], "failed");
    assert_eq!(report["problems"][0]["label"], "PV-E1009");
}

#[test]
fn cli_usage_error_exits_two() {
    let out = temp_dir("usage");
    let output = run(
        &[
            "verify",
            "--release",
            "fixtures/releases/does-not-exist.json",
        ],
        &out,
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(!out.join("provenance-report.json").exists());
}

#[test]
fn cli_direct_mode_checks_artifact_provenance_builder_and_material() {
    let out = temp_dir("direct");
    let output = run(
        &[
            "verify",
            "--artifact",
            "fixtures/artifacts/widget.o",
            "--provenance",
            "fixtures/provenance/slsa-valid.json",
            "--builder",
            "internal-builder",
            "--material",
            "git+https://git.internal/widget/src/widget.c=fixtures/materials/widget.c",
            "--package",
            "direct-widget",
            "--version",
            "2.0.0",
        ],
        &out,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = read_report(&out);
    assert_eq!(report["status"], "verified");
    assert_eq!(report["package"], "direct-widget");
    assert_eq!(report["materials"][0]["status"], "passed");
}
