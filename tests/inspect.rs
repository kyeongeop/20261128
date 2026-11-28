mod common;

use artifact_quarantine::inspect::{inspect_object, sha256_file};
use common::TempStore;

#[test]
fn inspects_real_elf_fixture_and_matches_recorded_hash() {
    let env = TempStore::from_fixture();
    let bin = env.path("packages/app/1.1.0/app-bin");

    let (sha, size) = sha256_file(&bin).unwrap();
    let sums = std::fs::read_to_string(env.path("SHA256SUMS")).unwrap();
    let expected = sums
        .lines()
        .nth(1)
        .and_then(|line| line.split_whitespace().next())
        .expect("夹具校验和");
    assert_eq!(sha, expected);
    assert!(size > 0);

    let info = inspect_object(&bin).unwrap();
    assert_eq!(info.format.as_deref(), Some("Elf64"));
    assert!(info.arch.is_some());
    assert!(info.build_id.is_some(), "GNU build-id 应被提取");
}

#[test]
fn non_object_file_yields_empty_metadata_without_error() {
    let env = TempStore::from_fixture();
    let note = env.path("plain.txt");
    let content = b"not an object file at all, just plain text";
    std::fs::write(&note, content).unwrap();

    let info = inspect_object(&note).unwrap();
    assert!(info.format.is_none());
    assert!(info.arch.is_none());
    assert!(info.build_id.is_none());

    let (sha, size) = sha256_file(&note).unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(size, content.len() as u64);
}
