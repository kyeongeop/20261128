//! 稳定错误码。
//!
//! 错误码一经发布即保持稳定，CLI 与库都以 `E1xxx` 形式对外暴露，
//! 调用方可以依赖这些字符串做自动化判断，不要随意改号或复用。

use std::fmt;

/// 回滚影响图功能的全部错误类型，每个变体绑定一个稳定错误码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImpactError {
    /// 夹具目录不存在或无法读取。
    FixtureDirMissing(String),
    /// 必需的夹具 JSON 文件缺失。
    FixtureFileMissing(String),
    /// 夹具 JSON 语法或结构不合法。
    FixtureInvalid(String),
    /// 夹具内部引用了不存在的对象（外键断裂）。
    ReferenceBroken(String),
    /// 回滚目标版本不存在。
    ReleaseNotFound(String),
    /// 制品对应的二进制文件缺失。
    ArtifactBlobMissing(String),
    /// 制品二进制无法被 `object` 解析。
    ArtifactUnreadable(String),
    /// 找不到可回退的上一个版本。
    NoPreviousRelease(String),
    /// 导出清单写入失败。
    ExportFailed(String),
}

impl ImpactError {
    /// 稳定错误码，例如 `E1001`。
    pub fn code(&self) -> &'static str {
        match self {
            ImpactError::FixtureDirMissing(_) => "E1001",
            ImpactError::FixtureFileMissing(_) => "E1002",
            ImpactError::FixtureInvalid(_) => "E1003",
            ImpactError::ReferenceBroken(_) => "E1004",
            ImpactError::ReleaseNotFound(_) => "E1005",
            ImpactError::ArtifactBlobMissing(_) => "E1006",
            ImpactError::ArtifactUnreadable(_) => "E1007",
            ImpactError::NoPreviousRelease(_) => "E1008",
            ImpactError::ExportFailed(_) => "E1009",
        }
    }

    /// 面向排障的人类可读说明。
    pub fn message(&self) -> &str {
        match self {
            ImpactError::FixtureDirMissing(m)
            | ImpactError::FixtureFileMissing(m)
            | ImpactError::FixtureInvalid(m)
            | ImpactError::ReferenceBroken(m)
            | ImpactError::ReleaseNotFound(m)
            | ImpactError::ArtifactBlobMissing(m)
            | ImpactError::ArtifactUnreadable(m)
            | ImpactError::NoPreviousRelease(m)
            | ImpactError::ExportFailed(m) => m.as_str(),
        }
    }

    /// 进程退出码：输入/夹具类问题统一 2，导出失败为 3，便于脚本区分。
    pub fn exit_code(&self) -> i32 {
        match self {
            ImpactError::ExportFailed(_) => 3,
            _ => 2,
        }
    }
}

impl fmt::Display for ImpactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for ImpactError {}

/// 库内统一的 Result 别名。
pub type ImpactResult<T> = Result<T, ImpactError>;
