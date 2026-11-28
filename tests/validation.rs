mod common;

use std::fs;

use release_signature_admission::{
    AdmissionEngine, ArtifactFormat, Verdict, codes, policy_set_from_json_str,
    policy::scope_matches, request_from_json_str,
};

fn has_code(reasons: &[release_signature_admission::PolicyReason], code: &str) -> bool {
    reasons.iter().any(|reason| reason.code == code)
}

#[test]
fn revoked_status_in_signature_is_enforced() {
    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&common::revoked_request(), &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    let baseline = report
        .policy_chain
        .iter()
        .find(|entry| entry.policy_id == "payments-baseline")
        .unwrap();
    assert!(has_code(
        &baseline.rejected_signatures,
        codes::SIGNATURE_REVOKED
    ));
}

#[test]
fn signature_must_bind_to_the_artifact_digest() {
    let mut request = common::allow_request();
    request.signatures[1].sha256 = "0".repeat(64);
    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&request, &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    let baseline = report
        .policy_chain
        .iter()
        .find(|entry| entry.policy_id == "payments-baseline")
        .unwrap();
    assert!(has_code(
        &baseline.rejected_signatures,
        codes::SIGNATURE_DIGEST_MISMATCH
    ));
}

#[test]
fn manifest_artifact_digest_mismatch_is_a_stable_error() {
    let mut request = common::allow_request();
    request.artifact_sha256 = "0".repeat(64);
    let engine = AdmissionEngine::new(common::policy_set());
    let error = engine
        .admit(&request, &common::artifact())
        .expect_err("manifest and artifact must agree");

    assert_eq!(error.code, codes::ARTIFACT_DIGEST_MISMATCH);
}

#[test]
fn invalid_policy_and_request_keep_stable_error_codes() {
    let invalid_policy = r#"{
        "schema_version": 1,
        "policies": [{
            "id": "empty",
            "product_lines": ["p/*"],
            "publishers": ["publisher"],
            "required_signatures": 0
        }]
    }"#;
    let error = policy_set_from_json_str(invalid_policy).unwrap_err();
    assert_eq!(error.code, codes::INVALID_POLICY);

    let input = fs::read_to_string(common::fixture_path("release_allow.json"))
        .expect("repo fixture release must load");
    let malformed = input.replace(
        "99918cec889eb0695a4653d5db69f9a3aa566593ce62c030407fbdbe2833a000",
        "not-a-sha256",
    );
    let error = request_from_json_str(&malformed).unwrap_err();
    assert_eq!(error.code, codes::INVALID_REQUEST);
}

#[test]
fn scope_patterns_support_wildcards_and_reject_partial_matches() {
    assert!(scope_matches("payments/*", "payments/checkout"));
    assert!(scope_matches("p?yments/*", "payments/checkout"));
    assert!(scope_matches("*", "payments/checkout"));
    assert!(!scope_matches("payments/*", "paymentsx/checkout"));
    assert!(!scope_matches("mobile/*", "payments/checkout"));
}

#[test]
fn opaque_artifacts_are_still_digest_bound() {
    let artifact = common::artifact();
    assert_eq!(artifact.format, ArtifactFormat::Opaque);
    assert_eq!(artifact.sha256.len(), 64);
    assert!(artifact.size > 0);
}
