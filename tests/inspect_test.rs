mod common;

use rollback_impact::graph::{build_graph, GraphRequest};
use rollback_impact::inspect::sha256_hex;

use common::{broken_elf_dir, demo_dir, FIXED_NOW};

#[test]
fn computes_sha256_matching_fixture_declarations() {
    let dir = demo_dir();
    let request = GraphRequest {
        fixture_dir: &dir,
        product: "payments-gateway",
        version: "1.4.0",
        generated_at: FIXED_NOW,
    };
    let graph = build_graph(&request).unwrap();

    let bin = graph
        .blobs
        .iter()
        .find(|b| b.artifact_id == "art-pg-140-bin")
        .unwrap();
    assert_eq!(
        bin.sha256,
        "ea76cd10acb1c1bd9f9000cae05f485b16d123cc4a2d9188d27695dc1e46ee6b"
    );
    assert_eq!(bin.file_format, "Elf");
    assert_eq!(bin.architecture, "X86_64");
    assert!(bin.is_64_bit);
    assert!(!bin.is_shared_library, "PIE 可执行文件不应被判为共享库");
    assert!(bin.byte_size > 0);

    let lib = graph
        .blobs
        .iter()
        .find(|b| b.artifact_id == "art-pg-140-lib")
        .unwrap();
    assert!(lib.is_shared_library, ".so 共享库必须被识别");
}

#[test]
fn sha256_hex_uses_known_vector() {
    // sha256("abc") 的标准测试向量。
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn truncated_elf_reports_e1007() {
    let dir = broken_elf_dir();
    let request = GraphRequest {
        fixture_dir: &dir,
        product: "payments-gateway",
        version: "1.4.0",
        generated_at: FIXED_NOW,
    };
    let err = build_graph(&request).expect_err("截断 ELF 必须解析失败");
    assert_eq!(err.code(), "E1007");
}
