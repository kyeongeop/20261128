use std::path::{Path, PathBuf};
use std::process::Command;

use rpath_risk::config::PolicyConfig;
use rpath_risk::error::ErrorCode;
use rpath_risk::graph::{self, ArtifactIndex, SearchSource};
use rpath_risk::report::{self, Report};
use rpath_risk::risk::{self, RiskCode};

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/elf/bundle")
}

fn fixture_config() -> PolicyConfig {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/config/allowed_dirs.json");
    PolicyConfig::load(&path).expect("fixture config must parse")
}

fn scan() -> Report {
    report::build(&fixture_root(), &fixture_config()).expect("fixture scan must succeed")
}

fn risk_codes(report: &Report, file_name: &str) -> Vec<&'static str> {
    let artifact = report
        .artifacts
        .iter()
        .find(|a| a.path.ends_with(file_name))
        .unwrap_or_else(|| panic!("artifact {file_name} missing from report"));
    artifact.risks.iter().map(|r| r.code.as_str()).collect()
}

#[test]
fn parses_rpath_runpath_and_needed() {
    let index = ArtifactIndex::scan(&fixture_root()).expect("scan");
    let app = index
        .artifacts
        .iter()
        .find(|m| m.path.ends_with("app"))
        .expect("app fixture");
    assert_eq!(app.rpath, vec!["$ORIGIN/lib", "", "/opt/legacy/lib"]);
    assert!(app.runpath.is_empty());
    assert!(app.needed.iter().any(|n| n == "libmid.so"));
    assert_eq!(app.sha256.len(), 64);

    let mid = index.lookup("libmid.so").expect("libmid fixture");
    assert_eq!(mid.runpath, vec!["$ORIGIN/../vendor", ""]);
    assert!(mid.rpath.is_empty());
    assert_eq!(mid.soname.as_deref(), Some("libmid.so"));
}

#[test]
fn expands_origin_against_owner_dir() {
    let owner = Path::new("/opt/bundle/lib");
    assert_eq!(
        graph::expand_origin("$ORIGIN/../vendor", owner),
        "/opt/bundle/lib/../vendor"
    );
    assert_eq!(
        graph::expand_origin("${ORIGIN}/sub", owner),
        "/opt/bundle/lib/sub"
    );
    assert_eq!(graph::expand_origin("/abs/path", owner), "/abs/path");
}

#[test]
fn normalizes_dotdot_lexically() {
    let p = risk::normalize(Path::new("/a/b/../vendor"));
    assert_eq!(p, Path::new("/a/vendor"));
}

#[test]
fn flags_empty_path_entries() {
    let report = scan();
    assert!(risk_codes(&report, "/app").contains(&"DLR-EMPTY-PATH"));
    assert!(risk_codes(&report, "libmid.so").contains(&"DLR-EMPTY-PATH"));
}

#[test]
fn flags_disallowed_and_relative_dirs() {
    let report = scan();
    assert!(risk_codes(&report, "/app").contains(&"DLR-DIR-NOT-ALLOWED"));
    let codes = risk_codes(&report, "librel.so");
    assert!(codes.contains(&"DLR-RELATIVE-PATH"));
    assert!(codes.contains(&"DLR-DIR-NOT-ALLOWED"));
}

#[test]
fn flags_missing_dependency() {
    let report = scan();
    assert!(risk_codes(&report, "libbroken.so").contains(&"DLR-MISSING-DEP"));
}

#[test]
fn clean_artifact_has_no_risks() {
    let report = scan();
    assert!(risk_codes(&report, "libplain.so").is_empty());
    assert!(risk_codes(&report, "libleaf.so.1").is_empty());
}

#[test]
fn resolves_multi_level_chain_with_ancestor_rpath() {
    let report = scan();
    let app = report
        .artifacts
        .iter()
        .find(|a| a.path.ends_with("/app"))
        .expect("app");
    let mid = app
        .dependencies
        .iter()
        .find(|d| d.name == "libmid.so")
        .expect("app depends on libmid");
    assert!(mid.resolved_path.is_some());
    let leaf = mid
        .children
        .iter()
        .find(|d| d.name == "libleaf.so.1")
        .expect("libmid depends on libleaf");
    assert!(leaf.resolved_path.is_some());
    // The leaf edge inherits app's RPATH transitively...
    assert!(leaf
        .search_dirs
        .iter()
        .any(|d| matches!(&d.source, SearchSource::RpathAncestor(name) if name == "app")));
    // ...ordered before libmid's own RUNPATH.
    let first_ancestor = leaf
        .search_dirs
        .iter()
        .position(|d| matches!(d.source, SearchSource::RpathAncestor(_)))
        .expect("ancestor rpath present");
    let first_runpath = leaf
        .search_dirs
        .iter()
        .position(|d| matches!(d.source, SearchSource::Runpath))
        .expect("runpath present");
    assert!(first_ancestor < first_runpath);
    // Priorities are dense and start at 1.
    for (idx, dir) in leaf.search_dirs.iter().enumerate() {
        assert_eq!(dir.priority, idx + 1);
    }
}

#[test]
fn risk_codes_are_stable() {
    assert_eq!(RiskCode::EmptyPathEntry.as_str(), "DLR-EMPTY-PATH");
    assert_eq!(RiskCode::RelativePath.as_str(), "DLR-RELATIVE-PATH");
    assert_eq!(RiskCode::DirNotAllowed.as_str(), "DLR-DIR-NOT-ALLOWED");
    assert_eq!(RiskCode::MissingDependency.as_str(), "DLR-MISSING-DEP");
    assert_eq!(ErrorCode::Io.as_str(), "DLE-IO");
    assert_eq!(ErrorCode::Parse.as_str(), "DLE-PARSE");
    assert_eq!(ErrorCode::Config.as_str(), "DLE-CONFIG");
    assert_eq!(ErrorCode::Usage.as_str(), "DLE-USAGE");
}

#[test]
fn summary_counts_and_digest() {
    let report = scan();
    assert_eq!(report.artifacts.len(), 6);
    let total: usize = report.summary.by_code.values().sum();
    assert_eq!(total, report.summary.risks);
    assert_eq!(report.digest.len(), 64);
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rpath-risk"))
        .args(args)
        .output()
        .expect("spawn rpath-risk")
}

#[test]
fn cli_exit_codes_are_stable() {
    let root = fixture_root().to_string_lossy().into_owned();
    let config = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/config/allowed_dirs.json")
        .to_string_lossy()
        .into_owned();

    let out = run_cli(&["scan", "--root", &root, "--config", &config]);
    assert_eq!(out.status.code(), Some(1), "risks found -> exit 1");

    let out = run_cli(&["scan", "--root", "/nonexistent-dir"]);
    assert_eq!(out.status.code(), Some(2), "io error -> exit 2");
    assert!(String::from_utf8_lossy(&out.stderr).contains("DLE-IO"));

    let out = run_cli(&["scan", "--root", &root, "--config", "/nonexistent.json"]);
    assert_eq!(out.status.code(), Some(2), "config error -> exit 2");
    assert!(String::from_utf8_lossy(&out.stderr).contains("DLE-CONFIG"));

    let out = run_cli(&["bogus"]);
    assert_eq!(out.status.code(), Some(64), "usage error -> exit 64");
    assert!(String::from_utf8_lossy(&out.stderr).contains("DLE-USAGE"));
}
