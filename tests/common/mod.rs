use std::path::PathBuf;

use release_signature_admission::{
    Artifact, PolicySet, ReleaseRequest, load_policy_file, load_request_file,
};

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

pub fn artifact() -> Artifact {
    Artifact::from_path(&fixture_path("artifact.txt")).expect("repo fixture artifact must load")
}

pub fn policy_set() -> PolicySet {
    load_policy_file(&fixture_path("policies.json")).expect("repo fixture policies must load")
}

pub fn allow_request() -> ReleaseRequest {
    load_request_file(&fixture_path("release_allow.json"))
        .expect("repo fixture release must load")
}

pub fn revoked_request() -> ReleaseRequest {
    load_request_file(&fixture_path("release_revoked.json"))
        .expect("repo fixture release must load")
}
