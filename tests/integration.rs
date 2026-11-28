//! 端到端集成测试：只读取仓库内 `fixtures/` 目录的确定性夹具。

use archive_check::error_code;
use archive_check::fixtures::{build_tar, FixtureEntry};
use archive_check::inspect::inspect_tar;
use archive_check::report;
use archive_check::tar;
use serde_json::Value;
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "读取夹具 {} 失败: {error}（请先运行 make_fixtures）",
            path.display()
        )
    })
}

fn codes(findings: &[Value]) -> Vec<&str> {
    findings
        .iter()
        .map(|finding| finding["code"].as_str().unwrap())
        .collect()
}

#[test]
fn good_archive_has_no_findings() {
    let inspection = inspect_tar(&fixture("release-good.tar"), "release-good.tar");
    assert!(inspection.findings.is_empty());
    assert_eq!(inspection.members.len(), 8);
    let report = report::build_report(&inspection);
    assert_eq!(report["summary"]["ok"], Value::Bool(true));
}

#[test]
fn good_archive_contains_recognized_elf_member() {
    let inspection = inspect_tar(&fixture("release-good.tar"), "release-good.tar");
    let app = inspection
        .members
        .iter()
        .find(|member| member["path"] == "release-1.0.0/bin/app")
        .expect("app member");
    assert_eq!(app["binary"]["format"], Value::String("elf".to_owned()));
    assert_eq!(
        app["binary"]["architecture"],
        Value::String("x86_64".to_owned())
    );
    assert_eq!(app["binary"]["is_64"], Value::Bool(true));
    assert!(app["content_sha256"].as_str().unwrap().len() == 64);
}

#[test]
fn bad_archive_flags_every_check_with_member_index() {
    let inspection = inspect_tar(&fixture("release-bad.tar"), "release-bad.tar");
    let found = codes(&inspection.findings);
    for expected in [
        error_code::ABSOLUTE_PATH,
        error_code::PATH_TRAVERSAL,
        error_code::LINK_TARGET_ESCAPE,
        error_code::DUPLICATE_PATH,
        error_code::ABNORMAL_PERMISSION,
    ] {
        assert!(
            found.contains(&expected),
            "缺少错误码 {expected}，实际: {found:?}"
        );
    }
    for finding in &inspection.findings {
        assert!(finding["member_index"].is_u64());
        assert!(finding["path"].is_string());
        assert_eq!(finding["severity"], "error");
    }
    // 每个问题都必须能定位回具体成员
    let member_indices: Vec<u64> = inspection
        .members
        .iter()
        .map(|member| member["index"].as_u64().unwrap())
        .collect();
    for finding in &inspection.findings {
        let index = finding["member_index"].as_u64().unwrap();
        assert!(
            member_indices.contains(&index),
            "问题 {} 无法定位到成员 {index}",
            finding["code"]
        );
    }
}

#[test]
fn findings_are_attached_to_expected_members() {
    let inspection = inspect_tar(&fixture("release-bad.tar"), "release-bad.tar");
    let by_path = |path: &str| {
        inspection
            .findings
            .iter()
            .filter(|finding| finding["path"] == path)
            .map(|finding| finding["code"].as_str().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(by_path("/etc/cron.d/evil"), vec![error_code::ABSOLUTE_PATH]);
    assert_eq!(by_path("../escape.txt"), vec![error_code::PATH_TRAVERSAL]);
    assert!(by_path("release-1.0.0/lib/passwd").contains(&error_code::LINK_TARGET_ESCAPE));
    assert!(by_path("release-1.0.0/bin/hostlink").contains(&error_code::LINK_TARGET_ESCAPE));
    assert!(by_path("release-1.0.0/./conf/config.toml").contains(&error_code::DUPLICATE_PATH));
    assert!(by_path("release-1.0.0/bin/app").contains(&error_code::ABNORMAL_PERMISSION));
    assert!(by_path("release-1.0.0/noxdir/").contains(&error_code::ABNORMAL_PERMISSION));
}

#[test]
fn malformed_archives_report_e2001() {
    for name in ["truncated.tar", "trailing-garbage.tar"] {
        let inspection = inspect_tar(&fixture(name), name);
        assert_eq!(
            codes(&inspection.findings),
            vec![error_code::MALFORMED_ARCHIVE],
            "{name} 应只产生 E2001"
        );
    }
}

#[test]
fn long_names_support_gnu_and_pax_extensions() {
    let parsed = tar::parse_tar(&fixture("longname.tar")).expect("longname tar parses");
    assert_eq!(parsed.members.len(), 3);
    let paths: Vec<&str> = parsed
        .members
        .iter()
        .map(|member| member.raw_path.as_str())
        .collect();
    assert!(paths
        .iter()
        .any(|path| path.ends_with("long-file-name.txt")));
    assert!(paths.iter().any(|path| path.ends_with(".dat")));
    let inspection = inspect_tar(&fixture("longname.tar"), "longname.tar");
    assert!(inspection.findings.is_empty());
}

#[test]
fn fixed_archive_diff_tracks_residual_findings() {
    let bad = inspect_tar(&fixture("release-bad.tar"), "release-bad.tar");
    let bad_report = report::build_report(&bad);

    let fixed = inspect_tar(&fixture("release-fixed.tar"), "release-fixed.tar");
    let fixed_report = report::build_report_with_diff(&fixed, &bad_report);
    assert!(fixed.findings.is_empty());
    let diff = &fixed_report["structure_diff"];
    assert_eq!(diff["summary"]["unresolved_count"], 0);
    assert!(diff["removed"].as_array().unwrap().len() >= 10);

    let partial = inspect_tar(
        &fixture("release-partial-fix.tar"),
        "release-partial-fix.tar",
    );
    let partial_report = report::build_report_with_diff(&partial, &bad_report);
    let diff = &partial_report["structure_diff"];
    assert_eq!(diff["summary"]["unresolved_count"], 2);
    let unresolved_codes = diff["unresolved_findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(unresolved_codes.contains(&error_code::LINK_TARGET_ESCAPE));
    assert!(unresolved_codes.contains(&error_code::DUPLICATE_PATH));
    assert!(diff["modified"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["path"] == "release-1.0.0/bin/app"));
}

#[test]
fn outer_and_member_hashes_are_deterministic() {
    let first = inspect_tar(&fixture("release-good.tar"), "release-good.tar");
    let second = inspect_tar(&fixture("release-good.tar"), "release-good.tar");
    assert_eq!(first.archive["sha256"], second.archive["sha256"]);
    assert_eq!(
        first.members[4]["content_sha256"],
        second.members[4]["content_sha256"]
    );
}

#[test]
fn error_code_contract_is_stable() {
    assert_eq!(error_code::ABSOLUTE_PATH, "E1001");
    assert_eq!(error_code::PATH_TRAVERSAL, "E1002");
    assert_eq!(error_code::LINK_TARGET_ESCAPE, "E1003");
    assert_eq!(error_code::DUPLICATE_PATH, "E1004");
    assert_eq!(error_code::ABNORMAL_PERMISSION, "E1005");
    assert_eq!(error_code::MALFORMED_ARCHIVE, "E2001");
}

#[test]
fn empty_archive_is_valid() {
    let inspection = inspect_tar(&build_tar(&[]), "empty.tar");
    assert!(inspection.findings.is_empty());
    assert!(inspection.members.is_empty());
}

#[test]
fn windows_absolute_path_is_detected() {
    let bytes = build_tar(&[FixtureEntry::regular(
        "C:\\Windows\\system32\\evil.dll",
        0o644,
        b"x".to_vec(),
    )]);
    let inspection = inspect_tar(&bytes, "windows.tar");
    assert_eq!(codes(&inspection.findings), vec![error_code::ABSOLUTE_PATH]);
}

#[test]
fn incomplete_end_marker_and_bad_checksum_are_e2001() {
    let mut good = build_tar(&[FixtureEntry::regular("a.txt", 0o644, b"hello".to_vec())]);
    good[10] ^= 0xFF;
    assert!(matches!(
        tar::parse_tar(&good).unwrap_err(),
        tar::TarError::BadChecksum(0)
    ));

    let single_zero_block = vec![0u8; tar::BLOCK];
    assert!(matches!(
        tar::parse_tar(&single_zero_block).unwrap_err(),
        tar::TarError::UnexpectedEof
    ));
}
