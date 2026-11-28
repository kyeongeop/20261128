use std::path::PathBuf;
use std::process::Command;

mod common;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_release-sbom"))
}

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "release-sbom-cli-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_generates_and_uploads_sbom_for_valid_fixture() {
    let case_dir = common::fixture_dir("valid");
    let work = unique_dir("valid");
    let output = Command::new(binary())
        .arg(case_dir.join("inputs").join("release-request.json"))
        .arg("--artifact-root")
        .arg(&case_dir)
        .arg("--stage-dir")
        .arg(work.join("stage"))
        .arg("--upload-dir")
        .arg(work.join("upload"))
        .output()
        .expect("binary runs");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(work.join("upload").join("release.cdx.json").is_file());
    assert!(work.join("stage").join("release.cdx.json").is_file());
    assert!(work.join("stage").join("sbom-build.log").is_file());

    let doc: serde_json::Value = serde_json::from_slice(
        &std::fs::read(work.join("upload").join("release.cdx.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(doc["bomFormat"], "CycloneDX");
}

#[test]
fn cli_fails_with_nonzero_exit_and_keeps_log_for_missing_artifact() {
    let case_dir = common::fixture_dir("missing-artifact");
    let work = unique_dir("missing");
    let output = Command::new(binary())
        .arg(case_dir.join("inputs").join("release-request.json"))
        .arg("--artifact-root")
        .arg(&case_dir)
        .arg("--stage-dir")
        .arg(work.join("stage"))
        .arg("--upload-dir")
        .arg(work.join("upload"))
        .output()
        .expect("binary runs");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("SBOM-E1008"), "got: {stderr}");
    assert!(work.join("stage").join("sbom-build.log").is_file());
    assert!(
        !work.join("upload").is_dir(),
        "upload directory never created"
    );
}

#[test]
fn cli_rejects_unknown_flags() {
    let output = Command::new(binary())
        .arg("--not-a-real-flag")
        .output()
        .expect("binary runs");
    assert!(!output.status.success());
}
