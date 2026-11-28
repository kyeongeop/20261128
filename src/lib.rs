//! 发布制品压缩包结构检查核心库。
//!
//! 仅依赖 `serde_json`、`sha2`、`object` 与标准库；tar 解析为仓库内自带实现，
//! 所有检查结果均通过稳定错误码（见 [`error_code`]）标记到具体压缩包成员。

pub mod diff;
pub mod error_code;
pub mod fixtures;
pub mod inspect;
pub mod object_meta;
pub mod path_check;
pub mod perm_check;
pub mod report;
pub mod tar;

use std::fs;
use std::path::Path;

use serde_json::Value;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 读取并检查仓库内（或调用方指定路径下）的 tar 制品。
pub fn check_file(path: &Path) -> std::io::Result<report_ready::Outcome> {
    let bytes = fs::read(path)?;
    let name = path
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let inspection = inspect::inspect_tar(&bytes, &name);
    Ok(report_ready::Outcome { inspection })
}

/// 加载上一版检查报告（修复包重新上传场景）。
pub fn load_previous_report(path: &Path) -> std::io::Result<Value> {
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// 轻量包装，避免 CLI 直接依赖内部结构体的构造细节。
pub mod report_ready {
    use crate::inspect::Inspection;

    pub struct Outcome {
        pub inspection: Inspection,
    }

    impl Outcome {
        pub fn report(&self) -> serde_json::Value {
            crate::report::build_report(&self.inspection)
        }

        pub fn report_with_diff(&self, previous: &serde_json::Value) -> serde_json::Value {
            crate::report::build_report_with_diff(&self.inspection, previous)
        }

        pub fn has_findings(&self) -> bool {
            !self.inspection.findings.is_empty()
        }
    }
}
