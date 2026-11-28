#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// 仓库内夹具根目录，测试只允许读取这里的数据。
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

pub fn demo_dir() -> PathBuf {
    fixtures_dir().join("demo-platform")
}

pub fn broken_elf_dir() -> PathBuf {
    fixtures_dir().join("broken-platform")
}

pub fn broken_ref_dir() -> PathBuf {
    fixtures_dir().join("broken-ref")
}

pub fn lone_release_dir() -> PathBuf {
    fixtures_dir().join("lone-release")
}

pub const FIXED_NOW: &str = "2026-11-28T08:00:00Z";
