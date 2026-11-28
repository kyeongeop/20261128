use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run_compare(name: &str, extra: &[&str]) -> (std::process::Output, PathBuf) {
    let out_dir = repo_root().join("target").join(format!("test-report-{name}"));
    let _ = std::fs::remove_dir_all(&out_dir);
    let mut args: Vec<String> = vec![
        "compare".into(),
        "--left".into(),
        repo_root().join("fixtures/build-a").display().to_string(),
        "--right".into(),
        repo_root().join("fixtures/build-b").display().to_string(),
        "--exceptions".into(),
        repo_root()
            .join("fixtures/exceptions.json")
            .display()
            .to_string(),
        "--out".into(),
        out_dir.display().to_string(),
        "--now".into(),
        "2026-11-28T12:00:00Z".into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let output = Command::new(env!("CARGO_BIN_EXE_repro-compare"))
        .args(&args)
        .output()
        .expect("run repro-compare");
    (output, out_dir)
}

fn report_json(out_dir: &std::path::Path) -> serde_json::Value {
    let raw = std::fs::read_to_string(out_dir.join("comparison.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn classifies_fixture_differences() {
    let (output, out_dir) = run_compare("main", &[]);
    // Uncovered differences remain (source, volatile, unexplained) -> exit 1.
    assert_eq!(output.status.code(), Some(1));

    let report = report_json(&out_dir);
    let diffs = report["differences"].as_array().unwrap();
    let by_path: std::collections::BTreeMap<&str, &serde_json::Value> = diffs
        .iter()
        .map(|d| (d["path"].as_str().unwrap(), d))
        .collect();

    assert_eq!(by_path["bin/app"]["category"], "toolchain");
    assert_eq!(by_path["bin/app"]["exception"], "EXC-0001");
    assert_eq!(by_path["bin/helper"]["category"], "volatile_metadata");
    assert_eq!(by_path["bin/tool.sh"]["category"], "volatile_metadata");
    assert_eq!(by_path["lib/config.txt"]["category"], "volatile_metadata");
    assert_eq!(by_path["lib/data.bin"]["category"], "unexplained");
    assert!(by_path["lib/data.bin"].get("exception").is_none());
    assert_eq!(by_path["share/only-in-a.txt"]["category"], "source");
    assert_eq!(by_path["share/only-in-b.txt"]["category"], "source");
    assert!(!by_path.contains_key("etc/settings.conf"));

    assert_eq!(report["summary"]["by_category"]["source"], 2);
    assert_eq!(report["summary"]["by_category"]["toolchain"], 1);
    assert_eq!(report["summary"]["by_category"]["volatile_metadata"], 3);
    assert_eq!(report["summary"]["by_category"]["unexplained"], 1);
    assert_eq!(report["summary"]["uncovered"], 6);

    assert_eq!(report["manifest_comparison"]["same_commit"], true);
    assert_eq!(report["manifest_comparison"]["same_toolchain"], false);

    // Expired exception is reported but never applied.
    let expired = report["exceptions"]["expired"].as_array().unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["id"], "EXC-0002");

    assert!(out_dir.join("index.html").exists());
}

#[test]
fn expired_exceptions_never_apply() {
    // After EXC-0001 expires too, every difference is uncovered.
    let (output, out_dir) = run_compare("expired", &["--now", "2027-07-01T00:00:00Z"]);
    assert_eq!(output.status.code(), Some(1));
    let report = report_json(&out_dir);
    assert_eq!(report["summary"]["uncovered"], 7);
    assert_eq!(
        report["exceptions"]["expired"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn missing_fixture_has_stable_error_code() {
    let output = Command::new(env!("CARGO_BIN_EXE_repro-compare"))
        .args([
            "compare",
            "--left",
            "fixtures/does-not-exist",
            "--right",
            "fixtures/build-b",
        ])
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("E1002"), "stderr was: {stderr}");
}

#[test]
fn invalid_args_have_stable_error_code() {
    let output = Command::new(env!("CARGO_BIN_EXE_repro-compare"))
        .args(["compare", "--left", "fixtures/build-a"])
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("E1001"), "stderr was: {stderr}");
}
