use std::path::PathBuf;

use release_provenance::error::{
    ARTIFACT_DIGEST_MISMATCH, ARTIFACT_READ, BUILDER_MISMATCH, BUILDER_NOT_TRUSTED,
    MATERIAL_DIGEST_MISMATCH, MATERIAL_UNRESOLVED, PROVENANCE_FIELD_MISSING, PROVENANCE_PARSE,
    PROVENANCE_UNKNOWN_FORMAT,
};
use release_provenance::render::render_html;
use release_provenance::{
    ChainStatus, ReleaseSpec, VerificationStatus, VerifyOptions, load_release, verify,
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("releases")
        .join(name)
}

fn load(name: &str) -> ReleaseSpec {
    load_release(&fixture(name))
        .expect("fixture descriptor")
        .spec
}

fn run(name: &str) -> release_provenance::VerificationReport {
    let spec = load(name);
    verify(&spec, &VerifyOptions::for_builder(spec.builder.clone()))
}

#[test]
fn valid_slsa_release_verifies_all_three_anchors() {
    let report = run("valid.json");
    assert_eq!(report.status, VerificationStatus::Verified);
    assert_eq!(report.artifact.format, "elf");
    assert_eq!(report.artifact.architecture, "x86_64");
    assert_eq!(report.provenance_format, "slsa");
    assert_eq!(report.artifact_digest.status, ChainStatus::Passed);
    assert_eq!(report.builder.outcome.status, ChainStatus::Passed);
    assert_eq!(report.material_digest.status, ChainStatus::Passed);
    assert_eq!(report.materials.len(), 1);
    assert_eq!(report.materials[0].status, ChainStatus::Passed);
    assert_eq!(
        report.materials[0].declared_sha256,
        report.materials[0].actual_sha256
    );
    assert!(report.problems.is_empty());

    let stages: Vec<&str> = report
        .chain
        .iter()
        .map(|link| link.stage.as_str())
        .collect();
    assert_eq!(
        stages,
        [
            "artifact",
            "provenance",
            "subject",
            "builder",
            "materials",
            "decision"
        ]
    );
    assert!(
        report
            .chain
            .iter()
            .all(|link| link.status == ChainStatus::Passed)
    );
}

#[test]
fn compact_provenance_shape_is_supported() {
    let report = run("compact-valid.json");
    assert_eq!(report.status, VerificationStatus::Verified);
    assert_eq!(report.provenance_format, "compact");
    assert_eq!(report.builder.declared.as_deref(), Some("internal-builder"));
    assert_eq!(report.materials.len(), 1);
    assert_eq!(report.materials[0].status, ChainStatus::Passed);
}

#[test]
fn builder_mismatch_fails_with_stable_code() {
    let report = run("builder-mismatch.json");
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(BUILDER_MISMATCH));
    assert_eq!(report.builder.declared.as_deref(), Some("public-builder"));
    assert_eq!(report.builder.outcome.status, ChainStatus::Failed);
}

#[test]
fn builder_must_also_be_in_trusted_set() {
    let spec = load("builder-not-allowed.json");
    let options = VerifyOptions::default().trusted_builders(vec!["internal-builder".to_owned()]);
    let report = verify(&spec, &options);
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(BUILDER_NOT_TRUSTED));
    assert!(!report.builder.trusted);
}

#[test]
fn artifact_digest_mismatch_fails() {
    let report = run("artifact-mismatch.json");
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(ARTIFACT_DIGEST_MISMATCH));
    assert_eq!(report.artifact_digest.status, ChainStatus::Failed);
}

#[test]
fn local_material_digest_mismatch_fails() {
    let report = run("material-mismatch.json");
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(MATERIAL_DIGEST_MISMATCH));
    assert_eq!(report.material_digest.status, ChainStatus::Failed);
    assert_eq!(report.materials[0].status, ChainStatus::Failed);
}

#[test]
fn unreadable_artifact_fails_only_the_artifact_check() {
    let mut spec = load("valid.json");
    spec.artifact = PathBuf::from("fixtures/artifacts/not-present.o");
    let report = verify(&spec, &VerifyOptions::for_builder(spec.builder.clone()));
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(ARTIFACT_READ));
    assert_eq!(report.artifact_digest.status, ChainStatus::Failed);
    assert_eq!(report.chain[0].status, ChainStatus::Failed);
    assert_eq!(report.chain[1].status, ChainStatus::Passed);
}

#[test]
fn unknown_format_is_manual_review_and_never_verified() {
    let report = run("unknown-format.json");
    assert_eq!(report.status, VerificationStatus::ManualReview);
    assert_eq!(report.provenance_format, "unknown");
    assert!(report.problem_code(PROVENANCE_UNKNOWN_FORMAT));
    assert_eq!(report.builder.declared, None);
    assert_eq!(report.builder.outcome.status, ChainStatus::Pending);
    assert_eq!(report.artifact_digest.status, ChainStatus::Pending);
    assert_eq!(report.material_digest.status, ChainStatus::Pending);
    assert!(
        report
            .chain
            .iter()
            .all(|link| link.status != ChainStatus::Passed)
    );
    assert_eq!(
        report.chain.last().map(|link| link.status),
        Some(ChainStatus::Pending)
    );

    let html = render_html(&report);
    assert!(html.contains("data-status=\"manual_review\""));
    assert!(html.contains("待人工确认"));
    assert!(!html.contains("验证通过"));
    assert!(!html.contains("data-status=\"verified\""));
}

#[test]
fn invalid_json_fails_but_keeps_a_release_report() {
    let report = run("invalid-json.json");
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(PROVENANCE_PARSE));
    assert_eq!(report.chain[1].stage, "provenance");
    assert_eq!(report.chain[1].status, ChainStatus::Failed);
    assert_eq!(report.chain.last().unwrap().status, ChainStatus::Failed);
    let html = render_html(&report);
    assert!(html.contains("PV-E1004"));
    assert!(html.contains("验证失败"));
}

#[test]
fn missing_fields_are_not_treated_as_unknown_success() {
    let report = run("missing-fields.json");
    assert_eq!(report.status, VerificationStatus::Failed);
    assert!(report.problem_code(PROVENANCE_FIELD_MISSING));
    assert_eq!(report.provenance_format, "slsa");
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.message.contains("builder_id"))
    );
}

#[test]
fn material_content_can_be_required_for_manual_review() {
    let spec = load("material-unresolved.json");
    let options = VerifyOptions::for_builder(spec.builder.clone()).require_material_content(true);
    let report = verify(&spec, &options);
    assert_eq!(report.status, VerificationStatus::ManualReview);
    assert!(report.problem_code(MATERIAL_UNRESOLVED));
    assert_eq!(report.material_digest.status, ChainStatus::Pending);
    assert_eq!(report.materials[0].status, ChainStatus::Pending);
    assert!(
        report
            .chain
            .iter()
            .any(|link| link.stage == "decision" && link.status == ChainStatus::Pending)
    );
}

#[test]
fn declared_only_materials_are_accepted_by_default() {
    let report = run("material-unresolved.json");
    assert_eq!(report.status, VerificationStatus::Verified);
    assert_eq!(report.materials[0].status, ChainStatus::Info);
    assert!(report.materials[0].actual_sha256.is_none());
}

#[test]
fn rendered_html_escapes_provenance_controlled_text() {
    let mut spec = load("unknown-format.json");
    spec.package = "<script>alert(1)</script>".to_owned();
    let report = verify(&spec, &VerifyOptions::for_builder(spec.builder.clone()));
    let html = render_html(&report);
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}
