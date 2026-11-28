mod common;

use release_signature_admission::{
    AdmissionEngine, AdmissionReport, PolicyEvaluation, PolicyReason, Revocation, Verdict,
    codes, publish_if_allowed,
};

fn evaluation<'a>(report: &'a AdmissionReport, policy_id: &str) -> &'a PolicyEvaluation {
    report
        .policy_chain
        .iter()
        .find(|entry| entry.policy_id == policy_id)
        .expect("policy must be present in the hit chain")
}

fn has_code(reasons: &[PolicyReason], code: &str) -> bool {
    reasons.iter().any(|reason| reason.code == code)
}

#[test]
fn allows_a_release_with_multiple_valid_signatures() {
    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&common::allow_request(), &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Allow);
    assert_eq!(report.policy_chain.len(), 2);
    assert_eq!(report.policy_chain[0].policy_id, "payments-baseline");
    assert_eq!(report.policy_chain[1].policy_id, "payments-partner-extra");
    assert_eq!(report.aggregate.allow_count, 2);
    assert_eq!(report.aggregate.deny_count, 0);
    assert_eq!(
        evaluation(&report, "payments-baseline").accepted_signature_ids,
        ["sig-release", "sig-partner"]
    );

    let json = report.to_json_value();
    assert_eq!(json["decision"], "allow");
    assert_eq!(json["aggregate"]["rule"], "strictest");
    assert_eq!(json["policy_chain"].as_array().unwrap().len(), 2);
}

#[test]
fn conflict_is_resolved_with_the_strictest_result() {
    let mut policy_set = common::policy_set();
    let mut blocker = policy_set.policies[0].clone();
    blocker.id = "payments-release-blocker".to_owned();
    blocker.required_publishers = vec!["security/release".to_owned()];
    policy_set.policies.push(blocker);

    let engine = AdmissionEngine::new(policy_set);
    let report = engine
        .admit(&common::allow_request(), &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    assert_eq!(report.aggregate.allow_count, 2);
    assert_eq!(report.aggregate.deny_count, 1);
    assert_eq!(
        evaluation(&report, "payments-release-blocker").verdict,
        Verdict::Deny
    );
    assert!(has_code(
        &evaluation(&report, "payments-release-blocker").reasons,
        codes::REQUIRED_PUBLISHER_MISSING
    ));
}

#[test]
fn publisher_scope_rejects_out_of_scope_signers() {
    let mut request = common::allow_request();
    request.signatures[1].publisher = "untrusted/partner".to_owned();

    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&request, &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    let baseline = evaluation(&report, "payments-baseline");
    assert!(has_code(
        &baseline.rejected_signatures,
        codes::PUBLISHER_OUT_OF_SCOPE
    ));
    assert!(has_code(&baseline.reasons, codes::INSUFFICIENT_SIGNATURES));
}

#[test]
fn future_and_expired_signatures_do_not_count() {
    let mut future = common::allow_request();
    future.signatures[1].issued_at = future.evaluation_time + 1;
    let engine = AdmissionEngine::new(common::policy_set());
    let future_report = engine
        .admit(&future, &common::artifact())
        .expect("well-formed fixture must produce a report");
    assert_eq!(future_report.decision, Verdict::Deny);
    assert!(has_code(
        &evaluation(&future_report, "payments-baseline").rejected_signatures,
        codes::SIGNATURE_NOT_YET_VALID
    ));

    let mut expired = common::allow_request();
    expired.signatures[1].expires_at = expired.evaluation_time;
    let expired_report = engine
        .admit(&expired, &common::artifact())
        .expect("well-formed fixture must produce a report");
    assert_eq!(expired_report.decision, Verdict::Deny);
    assert!(has_code(
        &evaluation(&expired_report, "payments-baseline").rejected_signatures,
        codes::SIGNATURE_EXPIRED
    ));
}

#[test]
fn policy_revocation_list_is_enforced() {
    let mut policy_set = common::policy_set();
    policy_set.revocations.push(Revocation {
        signature_id: "sig-release".to_owned(),
        revoked_at: Some(400),
        reason: Some("compromised".to_owned()),
    });
    let engine = AdmissionEngine::new(policy_set);
    let report = engine
        .admit(&common::allow_request(), &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    assert!(has_code(
        &evaluation(&report, "payments-baseline").rejected_signatures,
        codes::SIGNATURE_REVOKED
    ));
}

#[test]
fn duplicate_signature_ids_cannot_satisfy_multiple_signatures() {
    let mut request = common::allow_request();
    request.signatures[1].id = request.signatures[0].id.clone();
    request.signatures[1].publisher = request.signatures[0].publisher.clone();

    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&request, &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    assert!(has_code(
        &evaluation(&report, "payments-baseline").rejected_signatures,
        codes::DUPLICATE_SIGNATURE_ID
    ));
}

#[test]
fn no_effective_policy_fails_closed() {
    let mut request = common::allow_request();
    request.evaluation_time = 950;

    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine
        .admit(&request, &common::artifact())
        .expect("well-formed fixture must produce a report");

    assert_eq!(report.decision, Verdict::Deny);
    assert!(report.policy_chain.is_empty());
    assert!(has_code(&report.reasons, codes::NO_MATCHING_POLICY));
}

#[test]
fn publish_guard_requires_an_allowed_matching_report() {
    let artifact = common::artifact();
    let request = common::allow_request();
    let engine = AdmissionEngine::new(common::policy_set());
    let report = engine.admit(&request, &artifact).unwrap();

    let mut published = false;
    publish_if_allowed(&report, &request, &artifact, || {
        published = true;
        Ok(())
    })
    .expect("allowed admission should permit publishing");
    assert!(published);

    let revoked = common::revoked_request();
    let denied_report = engine.admit(&revoked, &artifact).unwrap();
    let mut denied_was_published = false;
    let error = publish_if_allowed(&denied_report, &revoked, &artifact, || {
        denied_was_published = true;
        Ok(())
    })
    .expect_err("denied admission must block publishing");
    assert!(!denied_was_published);
    assert_eq!(error.code, codes::POLICY_DENIED);
}
