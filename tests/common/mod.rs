#![allow(dead_code)]

use std::path::{Path, PathBuf};

use release_sbom::error::SbomError;
use release_sbom::{DirUploader, ReleaseRequest, ReleaseRunner, SBOM_FILE_NAME, Uploader};

pub fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

pub fn fixture_dir(case: &str) -> PathBuf {
    fixtures_root().join(case)
}

pub fn read_request(case: &str) -> (ReleaseRequest, PathBuf) {
    let case_dir = fixture_dir(case);
    let request_path = case_dir.join("inputs").join("release-request.json");
    let bytes = std::fs::read(&request_path).expect("request fixture must be readable");
    let request = ReleaseRequest::parse_json(&bytes).expect("request fixture must parse");
    (request, case_dir)
}

pub fn unique_stage(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "release-sbom-test-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("stage dir");
    dir
}

pub struct FailingUploader;

impl Uploader for FailingUploader {
    fn upload(&self, _sbom_path: &Path) -> Result<(), SbomError> {
        Err(SbomError::new(
            release_sbom::error::SBOM_UPLOAD,
            "simulated upload outage",
        ))
    }
}

pub fn run_success(case: &str) -> (PathBuf, PathBuf, PathBuf) {
    let (request, case_dir) = read_request(case);
    let stage_dir = unique_stage(&format!("{case}-ok"));
    let upload_dir = stage_dir.join("upload");
    let uploader = DirUploader::new(upload_dir.clone());
    let mut runner = ReleaseRunner::new(case_dir, stage_dir.clone());
    let staged = runner
        .run(&request, &uploader)
        .expect("pipeline must succeed");
    (staged, stage_dir, upload_dir.join(SBOM_FILE_NAME))
}

pub fn run_failing_upload(case: &str) -> (SbomError, PathBuf) {
    let (request, case_dir) = read_request(case);
    let stage_dir = unique_stage(&format!("{case}-upload-fail"));
    let mut runner = ReleaseRunner::new(case_dir, stage_dir.clone());
    let err = runner
        .run(&request, &FailingUploader)
        .expect_err("upload must fail");
    (err, stage_dir)
}
