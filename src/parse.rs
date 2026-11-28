use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

use crate::artifact::normalize_sha256;
use crate::error::{AdmissionError, Result, codes};
use crate::model::{
    PolicySet, ReleaseRequest, ReleaseSignature, Revocation, RevocationStatus, SignaturePolicy,
};

type JsonObject = Map<String, Value>;

pub fn policy_set_from_json_str(input: &str) -> Result<PolicySet> {
    let root: Value = serde_json::from_str(input).map_err(|error| {
        AdmissionError::with_context(codes::INVALID_JSON, "policy JSON", error)
    })?;
    parse_policy_set(&root)
}

pub fn request_from_json_str(input: &str) -> Result<ReleaseRequest> {
    let root: Value = serde_json::from_str(input).map_err(|error| {
        AdmissionError::with_context(codes::INVALID_JSON, "release JSON", error)
    })?;
    parse_request(&root)
}

pub fn load_policy_file(path: &Path) -> Result<PolicySet> {
    let input = fs::read_to_string(path).map_err(|error| {
        AdmissionError::with_context(
            codes::IO_FAILURE,
            format!("cannot read policy file {}", path.display()),
            error,
        )
    })?;
    policy_set_from_json_str(&input)
}

pub fn load_request_file(path: &Path) -> Result<ReleaseRequest> {
    let input = fs::read_to_string(path).map_err(|error| {
        AdmissionError::with_context(
            codes::IO_FAILURE,
            format!("cannot read release file {}", path.display()),
            error,
        )
    })?;
    request_from_json_str(&input)
}

fn parse_policy_set(root: &Value) -> Result<PolicySet> {
    let object = expect_object(root, "policy set")?;
    let schema_version = match object.get("schema_version") {
        Some(value) => expect_u64(value, "policy set.schema_version")?,
        None => 1,
    };
    if schema_version != 1 {
        return Err(AdmissionError::new(
            codes::UNSUPPORTED_SCHEMA,
            format!("unsupported policy schema version {schema_version}"),
        ));
    }

    let policies_value = required(object, "policies", "policy set")?;
    let policies_array = expect_array(policies_value, "policy set.policies")?;
    if policies_array.is_empty() {
        return Err(policy_error("policy set.policies must not be empty"));
    }

    let mut policies = Vec::with_capacity(policies_array.len());
    for (index, value) in policies_array.iter().enumerate() {
        policies.push(parse_policy(
            value,
            &format!("policy set.policies[{index}]"),
        )?);
    }
    ensure_unique_policy_ids(&policies)?;

    let revocations = match object.get("revocations") {
        Some(value) => parse_revocations(value, "policy set.revocations")?,
        None => Vec::new(),
    };

    Ok(PolicySet {
        schema_version,
        policies,
        revocations,
    })
}

fn parse_policy(value: &Value, path: &str) -> Result<SignaturePolicy> {
    let object = expect_object(value, path)?;
    let id = required_nonempty_string(object, "id", path)?;
    let description = optional_string(object, "description", path)?.map(str::to_owned);
    let enabled = optional_bool(object, "enabled", path)?.unwrap_or(true);
    let product_lines = required_string_list_alias(
        object,
        &["product_lines", "products"],
        path,
        "product_lines",
    )?;
    let publishers = required_string_list_alias(
        object,
        &["publishers", "allowed_publishers"],
        path,
        "publishers",
    )?;
    let required_signatures = required_usize_alias(
        object,
        &["required_signatures", "minimum_signatures"],
        path,
        "required_signatures",
    )?;
    if required_signatures == 0 {
        return Err(policy_error(format!(
            "{path}.required_signatures must be at least 1"
        )));
    }
    let distinct_publishers = optional_bool(object, "distinct_publishers", path)?.unwrap_or(true);
    let required_publishers =
        optional_string_list(object, "required_publishers", path)?.unwrap_or_default();
    let valid_from = optional_i64_alias(object, &["valid_from", "effective_from"], path)?;
    let valid_until = optional_i64_alias(
        object,
        &["valid_until", "effective_until", "expires_at"],
        path,
    )?;
    if let (Some(start), Some(end)) = (valid_from, valid_until) {
        if start >= end {
            return Err(policy_error(format!(
                "{path}.valid_from must be earlier than valid_until"
            )));
        }
    }

    for pattern in product_lines.iter().chain(publishers.iter()) {
        if pattern.trim().is_empty() {
            return Err(policy_error(format!("{path} contains an empty scope pattern")));
        }
    }

    Ok(SignaturePolicy {
        id: id.to_owned(),
        description,
        enabled,
        product_lines,
        publishers,
        required_signatures,
        distinct_publishers,
        required_publishers,
        valid_from,
        valid_until,
    })
}

fn ensure_unique_policy_ids(policies: &[SignaturePolicy]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for policy in policies {
        if !seen.insert(policy.id.as_str()) {
            return Err(AdmissionError::new(
                codes::DUPLICATE_POLICY_ID,
                format!("duplicate policy id {}", policy.id),
            ));
        }
    }
    Ok(())
}

fn parse_revocations(value: &Value, path: &str) -> Result<Vec<Revocation>> {
    let array = expect_array(value, path)?;
    let mut revocations = Vec::with_capacity(array.len());
    for (index, item) in array.iter().enumerate() {
        let item_path = format!("{path}[{index}]");
        let object = expect_object(item, &item_path)?;
        let signature_id = required_nonempty_string(object, "signature_id", &item_path)?;
        let revoked_at = optional_i64_alias(object, &["revoked_at", "at"], &item_path)?;
        let reason = optional_string(object, "reason", &item_path)?.map(str::to_owned);
        revocations.push(Revocation {
            signature_id: signature_id.to_owned(),
            revoked_at,
            reason,
        });
    }
    Ok(revocations)
}

fn parse_request(root: &Value) -> Result<ReleaseRequest> {
    let object = expect_object(root, "release")?;
    let release_id = required_nonempty_string(object, "release_id", "release")?;
    let product_line = required_nonempty_string_alias(
        object,
        &["product_line", "product"],
        "release",
        "product_line",
    )?;
    let evaluation_time = required_i64(object, "evaluation_time", "release")?;
    let artifact_sha256 = request_artifact_digest(object)?;
    let signatures_value = required(object, "signatures", "release")?;
    let signatures_array = expect_array(signatures_value, "release.signatures")?;
    let mut signatures = Vec::with_capacity(signatures_array.len());
    for (index, value) in signatures_array.iter().enumerate() {
        signatures.push(parse_signature(
            value,
            &format!("release.signatures[{index}]"),
        )?);
    }

    Ok(ReleaseRequest {
        release_id: release_id.to_owned(),
        product_line: product_line.to_owned(),
        evaluation_time,
        artifact_sha256,
        signatures,
    })
}

fn request_artifact_digest(object: &JsonObject) -> Result<String> {
    let raw = if let Some(value) = object.get("artifact_sha256") {
        expect_string(value, "release.artifact_sha256")?
    } else if let Some(value) = object.get("digest") {
        expect_string(value, "release.digest")?
    } else if let Some(value) = object.get("artifact") {
        let artifact = expect_object(value, "release.artifact")?;
        let digest = required(artifact, "sha256", "release.artifact")?;
        expect_string(digest, "release.artifact.sha256")?
    } else {
        return Err(request_error(
            "release must declare artifact_sha256 or artifact.sha256",
        ));
    };
    normalize_sha256(raw, "release artifact digest")
        .map_err(|error| request_error(error.message))
}

fn parse_signature(value: &Value, path: &str) -> Result<ReleaseSignature> {
    let object = expect_object(value, path)?;
    let id = required_nonempty_string(object, "id", path)?;
    let publisher = required_nonempty_string_alias(
        object,
        &["publisher", "publisher_id"],
        path,
        "publisher",
    )?;
    let digest = required_string_alias(object, &["sha256", "digest", "artifact_sha256"], path)?;
    let sha256 = normalize_sha256(digest, &format!("{path}.sha256"))
        .map_err(|error| request_error(error.message))?;
    let issued_at = required_i64_alias(object, &["issued_at", "valid_from"], path)?;
    let expires_at = required_i64_alias(object, &["expires_at", "valid_until"], path)?;
    if issued_at >= expires_at {
        return Err(request_error(format!(
            "{path}.issued_at must be earlier than expires_at"
        )));
    }
    let revocation = parse_revocation_status(object, path)?;

    Ok(ReleaseSignature {
        id: id.to_owned(),
        publisher: publisher.to_owned(),
        sha256,
        issued_at,
        expires_at,
        revocation,
    })
}

fn parse_revocation_status(object: &JsonObject, path: &str) -> Result<RevocationStatus> {
    if let Some(value) = object.get("revocation") {
        match value {
            Value::Bool(revoked) => {
                return Ok(revoked_status(*revoked, None, None));
            }
            Value::String(status) => {
                if status.eq_ignore_ascii_case("revoked") {
                    return Ok(RevocationStatus::Revoked {
                        at: optional_i64_alias(object, &["revoked_at", "at"], path)?,
                        reason: optional_string(object, "revocation_reason", path)?
                            .map(str::to_owned),
                    });
                }
                if status.eq_ignore_ascii_case("active") {
                    return Ok(RevocationStatus::Active);
                }
                return Err(request_error(format!(
                    "{path}.revocation must be active or revoked"
                )));
            }
            Value::Object(details) => {
                let status = required(details, "status", &format!("{path}.revocation"))
                    .and_then(|value| expect_string(value, &format!("{path}.revocation.status")))?;
                if status.eq_ignore_ascii_case("active") {
                    return Ok(RevocationStatus::Active);
                }
                if !status.eq_ignore_ascii_case("revoked") {
                    return Err(request_error(format!(
                        "{path}.revocation.status must be active or revoked"
                    )));
                }
                return Ok(RevocationStatus::Revoked {
                    at: optional_i64_alias(details, &["at", "revoked_at"], &format!("{path}.revocation"))?,
                    reason: optional_string(details, "reason", &format!("{path}.revocation"))?
                        .map(str::to_owned),
                });
            }
            _ => {
                return Err(request_error(format!(
                    "{path}.revocation must be a boolean, string, or object"
                )));
            }
        }
    }

    let revoked = optional_bool(object, "revoked", path)?.unwrap_or(false);
    Ok(revoked_status(
        revoked,
        optional_i64_alias(object, &["revoked_at"], path)?,
        optional_string(object, "revocation_reason", path)?.map(str::to_owned),
    ))
}

fn revoked_status(revoked: bool, at: Option<i64>, reason: Option<String>) -> RevocationStatus {
    if revoked {
        RevocationStatus::Revoked { at, reason }
    } else {
        RevocationStatus::Active
    }
}

fn expect_object<'a>(value: &'a Value, path: &str) -> Result<&'a JsonObject> {
    value
        .as_object()
        .ok_or_else(|| input_error(path, "must be a JSON object"))
}

fn expect_array<'a>(value: &'a Value, path: &str) -> Result<&'a Vec<Value>> {
    value
        .as_array()
        .ok_or_else(|| input_error(path, "must be a JSON array"))
}

fn expect_string<'a>(value: &'a Value, path: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| input_error(path, "must be a JSON string"))
}

fn expect_u64(value: &Value, path: &str) -> Result<u64> {
    value
        .as_u64()
        .ok_or_else(|| input_error(path, "must be a non-negative integer"))
}

fn expect_i64(value: &Value, path: &str) -> Result<i64> {
    value
        .as_i64()
        .ok_or_else(|| input_error(path, "must be an integer"))
}

fn expect_usize(value: &Value, path: &str) -> Result<usize> {
    let value = value
        .as_u64()
        .ok_or_else(|| input_error(path, "must be a non-negative integer"))?;
    usize::try_from(value).map_err(|_| input_error(path, "integer is too large"))
}

fn expect_bool(value: &Value, path: &str) -> Result<bool> {
    value
        .as_bool()
        .ok_or_else(|| input_error(path, "must be a boolean"))
}

fn required<'a>(object: &'a JsonObject, key: &str, path: &str) -> Result<&'a Value> {
    object
        .get(key)
        .ok_or_else(|| input_error(&format!("{path}.{key}"), "is required"))
}

fn required_nonempty_string<'a>(
    object: &'a JsonObject,
    key: &str,
    path: &str,
) -> Result<&'a str> {
    let value = required(object, key, path)?;
    let value = expect_string(value, &format!("{path}.{key}"))?;
    if value.trim().is_empty() {
        return Err(input_error(&format!("{path}.{key}"), "must not be empty"));
    }
    Ok(value)
}

fn required_nonempty_string_alias<'a>(
    object: &'a JsonObject,
    keys: &[&str],
    path: &str,
    canonical: &str,
) -> Result<&'a str> {
    let value = first_present(object, keys)
        .ok_or_else(|| input_error(&format!("{path}.{canonical}"), "is required"))?;
    let value = expect_string(value, &format!("{path}.{canonical}"))?;
    if value.trim().is_empty() {
        return Err(input_error(
            &format!("{path}.{canonical}"),
            "must not be empty",
        ));
    }
    Ok(value)
}

fn required_string_alias<'a>(
    object: &'a JsonObject,
    keys: &[&str],
    path: &str,
) -> Result<&'a str> {
    let value = first_present(object, keys)
        .ok_or_else(|| input_error(path, format!("one of {keys:?} is required")))?;
    expect_string(value, path)
}

fn required_i64(object: &JsonObject, key: &str, path: &str) -> Result<i64> {
    expect_i64(required(object, key, path)?, &format!("{path}.{key}"))
}

fn required_i64_alias(object: &JsonObject, keys: &[&str], path: &str) -> Result<i64> {
    let value = first_present(object, keys)
        .ok_or_else(|| input_error(path, format!("one of {keys:?} is required")))?;
    expect_i64(value, path)
}

fn required_usize_alias(
    object: &JsonObject,
    keys: &[&str],
    path: &str,
    canonical: &str,
) -> Result<usize> {
    let value = first_present(object, keys)
        .ok_or_else(|| input_error(&format!("{path}.{canonical}"), "is required"))?;
    expect_usize(value, &format!("{path}.{canonical}"))
}

fn optional_i64_alias(object: &JsonObject, keys: &[&str], path: &str) -> Result<Option<i64>> {
    first_present(object, keys)
        .map(|value| expect_i64(value, path))
        .transpose()
}

fn optional_bool(object: &JsonObject, key: &str, path: &str) -> Result<Option<bool>> {
    object
        .get(key)
        .map(|value| expect_bool(value, &format!("{path}.{key}")))
        .transpose()
}

fn optional_string<'a>(
    object: &'a JsonObject,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>> {
    object
        .get(key)
        .map(|value| expect_string(value, &format!("{path}.{key}")))
        .transpose()
}

fn required_string_list_alias(
    object: &JsonObject,
    keys: &[&str],
    path: &str,
    canonical: &str,
) -> Result<Vec<String>> {
    let value = first_present(object, keys)
        .ok_or_else(|| input_error(&format!("{path}.{canonical}"), "is required"))?;
    let list = expect_string_list(value, &format!("{path}.{canonical}"))?;
    if list.is_empty() {
        return Err(input_error(
            &format!("{path}.{canonical}"),
            "must not be empty",
        ));
    }
    Ok(list)
}

fn optional_string_list(
    object: &JsonObject,
    key: &str,
    path: &str,
) -> Result<Option<Vec<String>>> {
    object
        .get(key)
        .map(|value| expect_string_list(value, &format!("{path}.{key}")))
        .transpose()
}

fn expect_string_list(value: &Value, path: &str) -> Result<Vec<String>> {
    let array = expect_array(value, path)?;
    let mut output = Vec::with_capacity(array.len());
    for (index, item) in array.iter().enumerate() {
        let item = expect_string(item, &format!("{path}[{index}]"))?;
        if item.trim().is_empty() {
            return Err(input_error(
                &format!("{path}[{index}]"),
                "must not be empty",
            ));
        }
        output.push(item.to_owned());
    }
    Ok(output)
}

fn first_present<'a>(object: &'a JsonObject, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| object.get(*key))
}

fn policy_error(message: impl Into<String>) -> AdmissionError {
    AdmissionError::new(codes::INVALID_POLICY, message)
}

fn request_error(message: impl Into<String>) -> AdmissionError {
    AdmissionError::new(codes::INVALID_REQUEST, message)
}

fn input_error(path: &str, message: impl std::fmt::Display) -> AdmissionError {
    let code = if path.starts_with("release") {
        codes::INVALID_REQUEST
    } else {
        codes::INVALID_POLICY
    };
    AdmissionError::new(
        code,
        format!("{path}: {message}"),
    )
}
