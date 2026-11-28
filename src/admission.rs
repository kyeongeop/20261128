use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::artifact::{Artifact, normalize_sha256};
use crate::error::{AdmissionError, Result, codes};
use crate::model::{PolicySet, ReleaseRequest, ReleaseSignature, SignaturePolicy, Verdict};
use crate::policy::{
    DecisionAggregate, aggregate_decisions, any_scope_matches, policy_matches_product,
    publisher_is_allowed,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReason {
    pub code: &'static str,
    pub message: String,
    pub signature_id: Option<String>,
    pub publisher: Option<String>,
}

impl PolicyReason {
    fn policy(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            signature_id: None,
            publisher: None,
        }
    }

    fn signature(
        code: &'static str,
        signature: &ReleaseSignature,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            signature_id: Some(signature.id.clone()),
            publisher: Some(signature.publisher.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub policy_id: String,
    pub verdict: Verdict,
    pub accepted_signature_ids: Vec<String>,
    pub accepted_publishers: Vec<String>,
    pub rejected_signatures: Vec<PolicyReason>,
    pub reasons: Vec<PolicyReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionReport {
    pub release_id: String,
    pub product_line: String,
    pub evaluation_time: i64,
    pub artifact_sha256: String,
    pub artifact_size: usize,
    pub artifact_format: String,
    pub decision: Verdict,
    pub aggregate: DecisionAggregate,
    pub policy_chain: Vec<PolicyEvaluation>,
    pub reasons: Vec<PolicyReason>,
}

impl AdmissionReport {
    pub fn is_allowed(&self) -> bool {
        self.decision == Verdict::Allow
    }

    pub fn authorize_publish(
        &self,
        request: &ReleaseRequest,
        artifact: &Artifact,
    ) -> Result<()> {
        if !self.is_allowed() {
            return Err(AdmissionError::new(
                codes::POLICY_DENIED,
                format!(
                    "release {} was denied; inspect the policy chain before publishing",
                    self.release_id
                ),
            ));
        }
        let digest = normalize_sha256(&artifact.sha256, "artifact digest")
            .map_err(|error| AdmissionError::new(codes::INVALID_ARTIFACT, error.message))?;
        if self.release_id != request.release_id
            || self.product_line != request.product_line
            || self.artifact_sha256 != digest
        {
            return Err(AdmissionError::new(
                codes::POLICY_DENIED,
                "admission report does not match the release request and artifact",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionEngine {
    policy_set: PolicySet,
}

impl AdmissionEngine {
    pub fn new(policy_set: PolicySet) -> Self {
        Self { policy_set }
    }

    pub fn policy_set(&self) -> &PolicySet {
        &self.policy_set
    }

    pub fn admit(&self, request: &ReleaseRequest, artifact: &Artifact) -> Result<AdmissionReport> {
        let claimed_digest = normalize_sha256(&request.artifact_sha256, "request artifact digest")
            .map_err(|error| AdmissionError::new(codes::INVALID_REQUEST, error.message))?;
        let actual_digest = normalize_sha256(&artifact.sha256, "artifact digest")
            .map_err(|error| AdmissionError::new(codes::INVALID_ARTIFACT, error.message))?;
        if claimed_digest != actual_digest {
            return Err(AdmissionError::new(
                codes::ARTIFACT_DIGEST_MISMATCH,
                format!(
                    "release claims {claimed_digest}, but the artifact digest is {actual_digest}"
                ),
            ));
        }

        let revoked_ids: BTreeSet<&str> = self
            .policy_set
            .revocations
            .iter()
            .map(|revocation| revocation.signature_id.as_str())
            .collect();
        let matching_policies: Vec<&SignaturePolicy> = self
            .policy_set
            .policies
            .iter()
            .filter(|policy| {
                policy_matches_product(policy, &request.product_line, request.evaluation_time)
            })
            .collect();

        let policy_chain: Vec<PolicyEvaluation> = matching_policies
            .iter()
            .map(|policy| evaluate_policy(policy, request, &actual_digest, &revoked_ids))
            .collect();
        let aggregate = aggregate_decisions(policy_chain.iter().map(|entry| entry.verdict));
        let mut reasons = Vec::new();
        if matching_policies.is_empty() {
            reasons.push(PolicyReason::policy(
                codes::NO_MATCHING_POLICY,
                format!(
                    "no effective policy matches product line {} at {}",
                    request.product_line, request.evaluation_time
                ),
            ));
        }

        Ok(AdmissionReport {
            release_id: request.release_id.clone(),
            product_line: request.product_line.clone(),
            evaluation_time: request.evaluation_time,
            artifact_sha256: actual_digest,
            artifact_size: artifact.size,
            artifact_format: artifact.format.as_str().to_owned(),
            decision: aggregate.decision,
            aggregate,
            policy_chain,
            reasons,
        })
    }
}

fn evaluate_policy(
    policy: &SignaturePolicy,
    request: &ReleaseRequest,
    artifact_sha256: &str,
    revoked_ids: &BTreeSet<&str>,
) -> PolicyEvaluation {
    let mut id_counts = BTreeMap::new();
    for signature in &request.signatures {
        *id_counts.entry(signature.id.as_str()).or_insert(0usize) += 1;
    }

    let mut accepted = Vec::new();
    let mut rejected_signatures = Vec::new();
    for signature in &request.signatures {
        let mut issues = Vec::new();

        if id_counts.get(signature.id.as_str()).copied().unwrap_or(0) > 1 {
            issues.push(PolicyReason::signature(
                codes::DUPLICATE_SIGNATURE_ID,
                signature,
                "the same signature id appears more than once",
            ));
        }

        if signature.revocation.is_revoked() || revoked_ids.contains(signature.id.as_str()) {
            let reason = signature
                .revocation
                .reason()
                .map(|reason| format!("signature is revoked: {reason}"))
                .unwrap_or_else(|| "signature is revoked".to_owned());
            issues.push(PolicyReason::signature(
                codes::SIGNATURE_REVOKED,
                signature,
                reason,
            ));
        }

        if request.evaluation_time < signature.issued_at {
            issues.push(PolicyReason::signature(
                codes::SIGNATURE_NOT_YET_VALID,
                signature,
                format!(
                    "signature becomes valid at {}, after release time {}",
                    signature.issued_at, request.evaluation_time
                ),
            ));
        }
        if request.evaluation_time >= signature.expires_at {
            issues.push(PolicyReason::signature(
                codes::SIGNATURE_EXPIRED,
                signature,
                format!(
                    "signature expired at {}, before release time {}",
                    signature.expires_at, request.evaluation_time
                ),
            ));
        }

        match normalize_sha256(&signature.sha256, "signature digest") {
            Ok(digest) if digest == artifact_sha256 => {}
            Ok(digest) => issues.push(PolicyReason::signature(
                codes::SIGNATURE_DIGEST_MISMATCH,
                signature,
                format!(
                    "signature covers digest {digest}, but artifact digest is {artifact_sha256}"
                ),
            )),
            Err(error) => issues.push(PolicyReason::signature(
                codes::SIGNATURE_DIGEST_MISMATCH,
                signature,
                error.message,
            )),
        }

        if !publisher_is_allowed(policy, &signature.publisher) {
            issues.push(PolicyReason::signature(
                codes::PUBLISHER_OUT_OF_SCOPE,
                signature,
                format!(
                    "publisher {} is outside policy {} scope",
                    signature.publisher, policy.id
                ),
            ));
        }

        if issues.is_empty() {
            accepted.push(signature);
        } else {
            rejected_signatures.extend(issues);
        }
    }

    let mut reasons = Vec::new();
    if accepted.len() < policy.required_signatures {
        reasons.push(PolicyReason::policy(
            codes::INSUFFICIENT_SIGNATURES,
            format!(
                "policy {} requires {} valid signatures, but only {} satisfy the policy",
                policy.id,
                policy.required_signatures,
                accepted.len()
            ),
        ));
    }

    let distinct_publishers: BTreeSet<&str> =
        accepted.iter().map(|signature| signature.publisher.as_str()).collect();
    if policy.distinct_publishers
        && accepted.len() >= policy.required_signatures
        && distinct_publishers.len() < policy.required_signatures
    {
        reasons.push(PolicyReason::policy(
            codes::INSUFFICIENT_DISTINCT_PUBLISHERS,
            format!(
                "policy {} requires {} distinct publishers, but only {} are represented",
                policy.id,
                policy.required_signatures,
                distinct_publishers.len()
            ),
        ));
    }

    for required_publisher in &policy.required_publishers {
        let covered = accepted
            .iter()
            .any(|signature| any_scope_matches(std::slice::from_ref(required_publisher), &signature.publisher));
        if !covered {
            reasons.push(PolicyReason::policy(
                codes::REQUIRED_PUBLISHER_MISSING,
                format!(
                    "policy {} requires a valid signature from publisher scope {}",
                    policy.id, required_publisher
                ),
            ));
        }
    }

    let verdict = if reasons.is_empty() {
        Verdict::Allow
    } else {
        Verdict::Deny
    };
    let accepted_signature_ids = accepted
        .iter()
        .map(|signature| signature.id.clone())
        .collect();
    let accepted_publishers = distinct_publishers
        .into_iter()
        .map(str::to_owned)
        .collect();

    PolicyEvaluation {
        policy_id: policy.id.clone(),
        verdict,
        accepted_signature_ids,
        accepted_publishers,
        rejected_signatures,
        reasons,
    }
}

impl AdmissionReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "schema_version": 1,
            "release_id": self.release_id,
            "product_line": self.product_line,
            "evaluation_time": self.evaluation_time,
            "artifact": {
                "sha256": self.artifact_sha256,
                "size": self.artifact_size,
                "format": self.artifact_format,
            },
            "decision": self.decision.as_str(),
            "aggregate": {
                "rule": "strictest",
                "decision": self.aggregate.decision.as_str(),
                "allow_count": self.aggregate.allow_count,
                "deny_count": self.aggregate.deny_count,
            },
            "policy_chain": self.policy_chain.iter().map(policy_to_json).collect::<Vec<_>>(),
            "reasons": self.reasons.iter().map(reason_to_json).collect::<Vec<_>>(),
        })
    }

    pub fn to_json_string(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.to_json_value()).map_err(|error| {
            AdmissionError::with_context(
                codes::INVALID_JSON,
                "cannot serialize admission report",
                error,
            )
        })
    }
}

fn policy_to_json(evaluation: &PolicyEvaluation) -> Value {
    json!({
        "policy_id": evaluation.policy_id,
        "verdict": evaluation.verdict.as_str(),
        "accepted_signature_ids": evaluation.accepted_signature_ids,
        "accepted_publishers": evaluation.accepted_publishers,
        "rejected_signatures": evaluation
            .rejected_signatures
            .iter()
            .map(reason_to_json)
            .collect::<Vec<_>>(),
        "reasons": evaluation.reasons.iter().map(reason_to_json).collect::<Vec<_>>(),
    })
}

fn reason_to_json(reason: &PolicyReason) -> Value {
    json!({
        "code": reason.code,
        "message": reason.message,
        "signature_id": reason.signature_id,
        "publisher": reason.publisher,
    })
}

pub fn publish_if_allowed<F>(
    report: &AdmissionReport,
    request: &ReleaseRequest,
    artifact: &Artifact,
    publish: F,
) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    report.authorize_publish(request, artifact)?;
    publish()
}
