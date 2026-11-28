use std::path::PathBuf;

mod common;

use release_sbom::artifact::{hex_encode, inspect, safe_join};
use release_sbom::error::{
    ARTIFACT_MISSING, ARTIFACT_PATH_INVALID, BUILD_CONFIG_INVALID, PACKAGE_DUPLICATE,
    PACKAGE_INVALID, PROJECT_INVALID, REQUEST_MALFORMED, REQUEST_PARSE,
};
use release_sbom::model::ReleaseRequest;
use release_sbom::sbom::{package_ref, project_ref};

#[test]
fn safe_join_rejects_traversal_and_absolute_paths() {
    let root = common::fixture_dir("valid");

    let err = safe_join(&root, PathBuf::from("../Cargo.toml").as_path()).unwrap_err();
    assert_eq!(err.code, ARTIFACT_PATH_INVALID);

    let err = safe_join(&root, PathBuf::from("/etc/passwd").as_path()).unwrap_err();
    assert_eq!(err.code, ARTIFACT_PATH_INVALID);

    let err = safe_join(&root, PathBuf::from("bin/../bin/app").as_path()).unwrap_err();
    assert_eq!(err.code, ARTIFACT_PATH_INVALID);

    let joined = safe_join(&root, PathBuf::from("bin/app").as_path()).expect("normal path");
    assert!(joined.ends_with("app"));
}

struct SymlinkGuard {
    link: PathBuf,
}

impl SymlinkGuard {
    fn create(target: &str) -> Self {
        let link = common::fixture_dir("symlink-escape")
            .join("bin")
            .join("evil-link");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &link).unwrap();
        Self { link }
    }
}

impl Drop for SymlinkGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.link);
    }
}

#[test]
fn safe_join_rejects_symlinks_escaping_artifact_root() {
    let _guard = SymlinkGuard::create("/etc/passwd");
    let root = common::fixture_dir("symlink-escape");

    let err = safe_join(&root, PathBuf::from("bin/evil-link").as_path()).unwrap_err();
    assert_eq!(err.code, ARTIFACT_PATH_INVALID);

    let request_path = root.join("inputs").join("release-request.json");
    let request = ReleaseRequest::parse_json(&std::fs::read(request_path).unwrap()).unwrap();
    let stage_dir = common::unique_stage("symlink-escape");
    let mut runner = release_sbom::ReleaseRunner::new(root, stage_dir);
    let err = runner
        .run(&request, &common::FailingUploader)
        .expect_err("escaping symlink must abort the run");
    assert_eq!(err.code, ARTIFACT_PATH_INVALID);
}

#[test]
fn missing_artifact_uses_stable_code() {
    let root = common::fixture_dir("missing-artifact");
    let full = safe_join(&root, "bin/does-not-exist".as_ref()).unwrap_err();
    assert_eq!(full.code, ARTIFACT_MISSING);
}

#[test]
fn hex_encode_is_lowercase() {
    assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    assert_eq!(hex_encode(&[]), "");
}

#[test]
fn inspect_reports_fixture_formats() {
    let root = common::fixture_dir("valid");

    let elf = inspect("bin/app".as_ref(), &root.join("bin/app")).unwrap();
    assert_eq!(elf.format, "elf");
    assert_eq!(elf.architecture, "x86_64");
    assert_eq!(elf.relative_path, "bin/app");
    assert!(elf.bom_ref.starts_with("artifact:"));

    let wasm = inspect("bin/app.wasm".as_ref(), &root.join("bin/app.wasm")).unwrap();
    assert_eq!(wasm.format, "wasm");
    assert_eq!(wasm.architecture, "wasm32");

    let archive = inspect("lib/libapp.a".as_ref(), &root.join("lib/libapp.a")).unwrap();
    assert_eq!(archive.format, "ar");
    assert_eq!(archive.architecture, "unknown");

    let gzip = inspect(
        "dist/notes.txt.gz".as_ref(),
        &root.join("dist/notes.txt.gz"),
    )
    .unwrap();
    assert_eq!(gzip.format, "gzip");

    let data = inspect(
        "dist/manifest.txt".as_ref(),
        &root.join("dist/manifest.txt"),
    )
    .unwrap();
    assert_eq!(data.format, "data");
    assert_eq!(data.architecture, "unknown");

    let actual_digest = sha256_file(&root.join("bin/app"));
    assert_eq!(elf.sha256, actual_digest);
}

fn sha256_file(path: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).unwrap();
    hex_encode(Sha256::digest(&bytes).as_ref())
}

#[test]
fn tiny_and_empty_files_fall_back_to_data_format() {
    let root = common::unique_stage("tiny-files");
    let empty = root.join("empty.bin");
    let tiny = root.join("tiny.bin");
    std::fs::write(&empty, []).unwrap();
    std::fs::write(&tiny, b"abc").unwrap();

    let empty_summary = inspect("empty.bin".as_ref(), &empty).unwrap();
    assert_eq!(empty_summary.format, "data");
    assert_eq!(empty_summary.architecture, "unknown");
    assert_eq!(empty_summary.size, 0);
    assert_eq!(
        empty_summary.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let tiny_summary = inspect("tiny.bin".as_ref(), &tiny).unwrap();
    assert_eq!(tiny_summary.format, "data");
    assert_eq!(tiny_summary.size, 3);
}

#[test]
fn package_identity_keeps_versions_and_vendored_flag_distinct() {
    let request = common::read_request("valid").0;
    let refs: Vec<String> = request.packages.iter().map(package_ref).collect();
    assert!(refs.contains(&"pkg:cargo/serde@1.0.197".to_owned()));
    assert!(refs.contains(&"pkg:cargo/serde@1.0.210".to_owned()));
    assert!(refs.contains(&"pkg:cargo/ring@0.17.8".to_owned()));
    assert!(refs.contains(&"pkg:cargo/ring@0.17.8?vendored=true".to_owned()));
    assert_eq!(project_ref(&request.project), "project:edge-gateway@4.2.0");
}

#[test]
fn request_validation_maps_to_stable_codes() {
    let parse = |text: &str| ReleaseRequest::parse_json(text.as_bytes());

    let err = parse("{ not json").unwrap_err();
    assert_eq!(err.code, REQUEST_PARSE);

    let err = parse(r#"["not", "an", "object"]"#).unwrap_err();
    assert_eq!(err.code, REQUEST_MALFORMED);

    let err = parse(
        r#"{"project":{"name":"","version":"1"},"packages":[],"build":{"profile":"r","target":"t","rustc":"c","features":[],"flags":[]},"artifacts":[]}"#,
    )
    .unwrap_err();
    assert_eq!(err.code, PROJECT_INVALID);

    let err = parse(
        r#"{"project":{"name":"p","version":"1"},"packages":[{"name":"","version":"1","package_manager":"cargo"}],"build":{"profile":"r","target":"t","rustc":"c","features":[],"flags":[]},"artifacts":[]}"#,
    )
    .unwrap_err();
    assert_eq!(err.code, PACKAGE_INVALID);

    let err = parse(
        r#"{"project":{"name":"p","version":"1"},"packages":[{"name":"a","version":"1","package_manager":"cargo"},{"name":"a","version":"1","package_manager":"cargo"}],"build":{"profile":"r","target":"t","rustc":"c","features":[],"flags":[]},"artifacts":[]}"#,
    )
    .unwrap_err();
    assert_eq!(err.code, PACKAGE_DUPLICATE);

    let err = parse(
        r#"{"project":{"name":"p","version":"1"},"packages":[],"build":{"profile":"r","target":"t","rustc":"c","features":"not-array","flags":[]},"artifacts":[]}"#,
    )
    .unwrap_err();
    assert_eq!(err.code, BUILD_CONFIG_INVALID);

    let parsed = parse(
        r#"{"project":{"name":"p","version":"1"},"packages":[],"build":{"profile":"r","target":"t","rustc":"c","features":[],"flags":[]},"artifacts":[]}"#,
    )
    .expect("minimal valid request");
    assert!(parsed.packages.is_empty());
    assert!(parsed.artifacts.is_empty());
    assert!(parsed.build.source_revision.is_none());
}
