//! Gate evaluation tests against the in-repo ELF fixtures.
//! Regenerate fixtures with `sh fixtures/build.sh` if they are missing.

use std::path::PathBuf;

use release_gate::gate::scan_package;
use release_gate::model::{CheckId, CheckStatus, GateReport, TargetKind};
use release_gate::report;

fn fixture_report() -> GateReport {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/bin");
    assert!(dir.is_dir(), "fixtures missing; run `sh fixtures/build.sh`");
    scan_package(&dir).expect("fixture package must scan")
}

fn status(report: &GateReport, path: &str, check: CheckId) -> CheckStatus {
    let target = report
        .targets
        .iter()
        .find(|t| t.path == path)
        .unwrap_or_else(|| panic!("target {path} not classified"));
    target
        .check(check)
        .unwrap_or_else(|| panic!("check missing for {path}"))
        .status
}

#[test]
fn classifies_every_target_kind() {
    let report = fixture_report();
    let kind_of = |path: &str| {
        report
            .targets
            .iter()
            .find(|t| t.path == path)
            .map(|t| t.kind)
    };
    assert_eq!(kind_of("app-hardened"), Some(TargetKind::Executable));
    assert_eq!(kind_of("app-no-pie"), Some(TargetKind::Executable));
    assert_eq!(kind_of("libhardened.so"), Some(TargetKind::SharedLibrary));
    assert_eq!(kind_of("libweak.so"), Some(TargetKind::SharedLibrary));
    assert_eq!(kind_of("libgood.a"), Some(TargetKind::StaticLibrary));
    assert_eq!(kind_of("libplain.a"), Some(TargetKind::StaticLibrary));
}

#[test]
fn hardened_executable_passes_all_checks() {
    let report = fixture_report();
    for check in [
        CheckId::Pie,
        CheckId::Nx,
        CheckId::Relro,
        CheckId::BindNow,
        CheckId::Symbols,
    ] {
        assert_eq!(status(&report, "app-hardened", check), CheckStatus::Pass);
    }
    let target = report
        .targets
        .iter()
        .find(|t| t.path == "app-hardened")
        .unwrap();
    assert!(target.passes());
    assert_eq!(target.sha256.len(), 64);
}

#[test]
fn detects_each_executable_hardening_gap() {
    let report = fixture_report();
    assert_eq!(status(&report, "app-no-pie", CheckId::Pie), CheckStatus::Fail);
    assert_eq!(status(&report, "app-execstack", CheckId::Nx), CheckStatus::Fail);
    assert_eq!(
        status(&report, "app-partial-relro", CheckId::BindNow),
        CheckStatus::Fail
    );
    assert_eq!(
        status(&report, "app-partial-relro", CheckId::Relro),
        CheckStatus::Pass
    );
    for check in [CheckId::Pie, CheckId::Relro, CheckId::BindNow, CheckId::Symbols] {
        assert_eq!(status(&report, "app-unprotected", check), CheckStatus::Fail);
    }
}

#[test]
fn shared_library_checks_follow_library_rules() {
    let report = fixture_report();
    // PIE is reported for shared libraries but not required.
    let target = report
        .targets
        .iter()
        .find(|t| t.path == "libhardened.so")
        .unwrap();
    assert_eq!(target.check(CheckId::Pie).unwrap().status, CheckStatus::Pass);
    assert!(!target.check(CheckId::Pie).unwrap().required);
    assert!(target.passes());

    assert_eq!(status(&report, "libweak.so", CheckId::Relro), CheckStatus::Fail);
    assert_eq!(
        status(&report, "libweak.so", CheckId::BindNow),
        CheckStatus::Fail
    );
    assert_eq!(
        status(&report, "libweak.so", CheckId::Symbols),
        CheckStatus::Fail
    );
}

#[test]
fn static_library_only_requires_symbol_evidence() {
    let report = fixture_report();
    let good = report
        .targets
        .iter()
        .find(|t| t.path == "libgood.a")
        .unwrap();
    // Link-time checks are not applicable and surface as unknown.
    for check in [CheckId::Pie, CheckId::Nx, CheckId::Relro, CheckId::BindNow] {
        let result = good.check(check).unwrap();
        assert_eq!(result.status, CheckStatus::Unknown);
        assert!(!result.required);
    }
    assert_eq!(
        good.check(CheckId::Symbols).unwrap().status,
        CheckStatus::Pass
    );
    assert!(good.passes());

    let plain = report
        .targets
        .iter()
        .find(|t| t.path == "libplain.a")
        .unwrap();
    assert_eq!(
        plain.check(CheckId::Symbols).unwrap().status,
        CheckStatus::Fail
    );
    assert!(!plain.passes());
}

#[test]
fn gate_blocks_release_and_lists_failing_files() {
    let report = fixture_report();
    assert!(!report.passes());
    let mut failed: Vec<&str> = report
        .failed_files()
        .iter()
        .map(|t| t.path.as_str())
        .collect();
    failed.sort();
    assert_eq!(
        failed,
        vec![
            "app-execstack",
            "app-no-pie",
            "app-partial-relro",
            "app-unprotected",
            "libplain.a",
            "libweak.so",
        ]
    );
}

#[test]
fn json_report_has_stable_shape() {
    let report = fixture_report();
    let json = report::to_json(&report);
    assert_eq!(json["schema"], "release-gate/v1");
    assert_eq!(json["verdict"], "fail");
    let failed = json["failed_files"].as_array().unwrap();
    assert!(failed.iter().any(|f| f == "app-no-pie"));
    let target = json["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["path"] == "app-hardened")
        .unwrap();
    assert_eq!(target["kind"], "executable");
    assert_eq!(target["verdict"], "pass");
    assert_eq!(target["checks"][0]["status"], "pass");
}

#[test]
fn html_page_lists_blocking_files() {
    let report = fixture_report();
    let html = report::to_html(&report);
    assert!(html.contains("Files blocking the release"));
    for file in ["app-no-pie", "app-unprotected", "libweak.so", "libplain.a"] {
        assert!(html.contains(file), "page must list {file}");
    }
    assert!(html.contains("unknown"));
}
