use serde_json::Value;

mod common;

use common::{FailingUploader, run_success};
use release_sbom::error::{
    ARTIFACT_MISSING, ARTIFACT_PATH_INVALID, PACKAGE_DUPLICATE, PROJECT_INVALID, REQUEST_PARSE,
    SBOM_UPLOAD,
};
use release_sbom::{LOG_FILE_NAME, ReleaseRequest, ReleaseRunner, SBOM_FILE_NAME};

fn read_json(path: &std::path::Path) -> Value {
    let bytes = std::fs::read(path).expect("json readable");
    serde_json::from_slice(&bytes).expect("valid json")
}

fn components<'a>(doc: &'a Value, component_type: &str) -> Vec<&'a Value> {
    doc["components"]
        .as_array()
        .expect("components array")
        .iter()
        .filter(|component| component["type"] == component_type)
        .collect()
}

fn bom_refs<'a>(components: &'a [&'a Value]) -> Vec<&'a str> {
    components
        .iter()
        .map(|component| component["bom-ref"].as_str().expect("bom-ref"))
        .collect()
}

#[test]
fn links_project_packages_build_config_and_artifact_digests() {
    let (staged, _stage_dir, uploaded) = run_success("valid");
    let doc = read_json(&uploaded);

    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.5");
    assert_eq!(doc["version"], 1);

    let metadata = &doc["metadata"];
    assert_eq!(metadata["component"]["name"], "edge-gateway");
    assert_eq!(metadata["component"]["version"], "4.2.0");
    assert_eq!(
        metadata["component"]["bom-ref"],
        "project:edge-gateway@4.2.0"
    );

    let props: Vec<(&str, &str)> = metadata["properties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["name"].as_str().unwrap(),
                entry["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(props.contains(&("release:build.profile", "release-lto")));
    assert!(props.contains(&("release:build.target", "x86_64-unknown-linux-gnu")));
    assert!(props.contains(&("release:build.rustc", "1.100.0")));
    assert!(props.contains(&("release:build.features", "metrics,tls")));
    assert!(props.contains(&("release:build.flags", "-C lto=fat")));
    assert!(props.contains(&(
        "release:build.source_revision",
        "ff17fcf8c123b039bee6a390cf117f5263b98ab8"
    )));
    assert!(props.contains(&("release:build.builder", "platform-pipeline")));

    let libraries = components(&doc, "library");
    let refs = bom_refs(&libraries);
    assert_eq!(libraries.len(), 5, "all five packages become components");
    assert!(refs.contains(&"pkg:cargo/serde@1.0.197"));
    assert!(refs.contains(&"pkg:cargo/serde@1.0.210"));
    assert!(refs.contains(&"pkg:cargo/ring@0.17.8"));
    assert!(refs.contains(&"pkg:cargo/ring@0.17.8?vendored=true"));
    assert!(refs.contains(&"pkg:cargo/tokio@1.40.0"));

    let files = components(&doc, "file");
    assert_eq!(files.len(), 5, "every artifact gets a file component");
    for file in &files {
        let hashes = file["hashes"].as_array().expect("hashes");
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0]["alg"], "SHA-256");
        let digest = hashes[0]["content"].as_str().expect("digest");
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    }

    let elf = files
        .iter()
        .find(|file| file["name"] == "app")
        .expect("elf artifact");
    let elf_props: Vec<(&str, &str)> = elf["properties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["name"].as_str().unwrap(),
                entry["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(elf_props.contains(&("release:artifact.format", "elf")));
    assert!(elf_props.contains(&("release:artifact.architecture", "x86_64")));

    let wasm = files
        .iter()
        .find(|file| file["name"] == "app.wasm")
        .expect("wasm artifact");
    assert_eq!(
        wasm["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "release:artifact.format")
            .unwrap()["value"],
        "wasm"
    );
    assert_eq!(
        wasm["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "release:artifact.architecture")
            .unwrap()["value"],
        "wasm32"
    );

    let archive = files
        .iter()
        .find(|file| file["name"] == "libapp.a")
        .expect("ar artifact");
    assert_eq!(
        archive["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "release:artifact.format")
            .unwrap()["value"],
        "ar"
    );

    let gzip = files
        .iter()
        .find(|file| file["name"] == "notes.txt.gz")
        .expect("gzip artifact");
    assert_eq!(
        gzip["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "release:artifact.format")
            .unwrap()["value"],
        "gzip"
    );

    let dependency = &doc["dependencies"][0];
    assert_eq!(dependency["ref"], "project:edge-gateway@4.2.0");
    let depends: Vec<&str> = dependency["dependsOn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    assert_eq!(depends.len(), 5);

    assert_eq!(
        staged.file_name().unwrap().to_str().unwrap(),
        SBOM_FILE_NAME
    );
}

#[test]
fn same_name_multi_version_and_vendored_packages_are_not_merged() {
    let (_staged, _stage_dir, uploaded) = run_success("valid");
    let doc = read_json(&uploaded);
    let libraries = components(&doc, "library");
    let refs = bom_refs(&libraries);

    let serde_versions: Vec<&str> = refs
        .iter()
        .copied()
        .filter(|reference| reference.starts_with("pkg:cargo/serde@"))
        .collect();
    assert_eq!(
        serde_versions,
        vec!["pkg:cargo/serde@1.0.197", "pkg:cargo/serde@1.0.210"]
    );

    let ring_entries: Vec<&str> = refs
        .iter()
        .copied()
        .filter(|reference| reference.starts_with("pkg:cargo/ring@"))
        .collect();
    assert_eq!(
        ring_entries,
        vec![
            "pkg:cargo/ring@0.17.8",
            "pkg:cargo/ring@0.17.8?vendored=true"
        ]
    );

    let all_unique = {
        let mut sorted = refs.clone();
        sorted.sort();
        sorted.dedup();
        sorted.len() == refs.len()
    };
    assert!(all_unique, "bom-ref values must be unique");
}

#[test]
fn document_is_deterministic_across_runs() {
    let (_staged, _stage_dir, first) = run_success("valid");
    let (_staged, _stage_dir, second) = run_success("valid");
    assert_eq!(
        std::fs::read(first).unwrap(),
        std::fs::read(second).unwrap(),
        "SBOM bytes must be reproducible"
    );
}

#[test]
fn upload_failure_blocks_publication_but_keeps_log_and_staged_sbom() {
    let (err, stage_dir) = common::run_failing_upload("valid");
    assert_eq!(err.code, SBOM_UPLOAD);

    let log_path = stage_dir.join(LOG_FILE_NAME);
    let log = std::fs::read_to_string(&log_path).expect("build log retained on failure");
    assert!(log.contains("project edge-gateway 4.2.0"));
    assert!(log.contains(&format!("FAILED {err}")));
    assert!(log.contains("SBOM upload blocked; build log retained"));

    assert!(
        stage_dir.join(SBOM_FILE_NAME).is_file(),
        "staged SBOM remains available for inspection"
    );

    let stray_temp = stage_dir.join(format!("{SBOM_FILE_NAME}.tmp"));
    assert!(!stray_temp.exists(), "no partial temp file is left behind");

    let _ = FailingUploader;
}

#[test]
fn stable_error_codes_for_invalid_fixtures() {
    let cases = [
        ("malformed", REQUEST_PARSE),
        ("bad-project", PROJECT_INVALID),
        ("duplicate-package", PACKAGE_DUPLICATE),
        ("traversal", ARTIFACT_PATH_INVALID),
        ("missing-artifact", ARTIFACT_MISSING),
    ];
    for (case, expected_code) in cases {
        let case_dir = common::fixture_dir(case);
        let request_path = case_dir.join("inputs").join("release-request.json");
        let bytes = std::fs::read(&request_path).unwrap();
        let stage_dir = common::unique_stage(&format!("{case}-err"));

        let result = ReleaseRequest::parse_json(&bytes);
        if let Ok(request) = result {
            let mut runner = ReleaseRunner::new(case_dir, stage_dir.clone());
            let err = runner
                .run(&request, &FailingUploader)
                .expect_err("pipeline must fail");
            assert_eq!(err.code, expected_code, "case `{case}`");
            let log = std::fs::read_to_string(stage_dir.join(LOG_FILE_NAME)).unwrap();
            assert!(log.contains("FAILED SBOM-E"));
            assert!(
                !stage_dir.join("upload").is_dir(),
                "nothing is uploaded on failure (case `{case}`)"
            );
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.code, expected_code, "case `{case}`");
        }
    }
}
