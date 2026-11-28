//! 测试公共辅助：每个用例把仓库内只读夹具复制到临时目录后再操作，
//! 绝不写回 `tests/fixtures`。

use std::path::{Path, PathBuf};

use artifact_quarantine::ArtifactStore;

pub fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/store-alpha")
}

pub fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create temp dir");
    for entry in std::fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("read dir entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            copy_dir(&from, &to);
        } else if file_type.is_file() {
            std::fs::copy(&from, &to).expect("copy fixture file");
        }
    }
}

pub struct TempStore {
    pub temp: PathBuf,
    #[allow(dead_code)]
    pub store: ArtifactStore,
}

impl TempStore {
    /// 复制内置夹具并打开仓库。
    pub fn from_fixture() -> Self {
        let temp = std::env::temp_dir().join(format!(
            "aq-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        copy_dir(&fixture_root(), &temp);
        let store = ArtifactStore::open(&temp).expect("open copied store");
        TempStore { temp, store }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.temp.join(relative)
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}
