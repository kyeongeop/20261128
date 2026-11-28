//! 稳定错误码。
//!
//! 错误码是对外契约的一部分，一经发布不得修改或复用；新增错误只能追加新码。

use std::fmt;
use std::io;

/// 平台错误。`code` 为稳定字符串错误码，`message` 为面向调用方的说明。
#[derive(Debug)]
pub struct Error {
    code: &'static str,
    message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Error {
            code,
            message: message.into(),
        }
    }

    /// 稳定错误码，例如 `E1001`。
    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn store_not_initialized(root: &std::path::Path) -> Self {
        Error::new(
            "E1000",
            format!("制品仓库未初始化或缺少 catalog: {}", root.display()),
        )
    }

    pub fn artifact_not_found(version_id: &str) -> Self {
        Error::new("E1001", format!("指定版本制品不存在: {version_id}"))
    }

    pub fn already_quarantined(version_id: &str) -> Self {
        Error::new(
            "E1002",
            format!("版本已处于隔离区，不能重复隔离: {version_id}"),
        )
    }

    pub fn not_quarantined(version_id: &str) -> Self {
        Error::new(
            "E1003",
            format!("版本不在隔离区，无法执行隔离区操作: {version_id}"),
        )
    }

    pub fn promotion_frozen(version_id: &str) -> Self {
        Error::new(
            "E1004",
            format!("版本已被隔离冻结，禁止后续推广: {version_id}"),
        )
    }

    pub fn unknown_channel(channel: &str) -> Self {
        Error::new("E1005", format!("未知发布渠道: {channel}"))
    }

    pub fn duplicate_recovery_request(version_id: &str) -> Self {
        Error::new(
            "E1006",
            format!("该版本存在待处理的恢复申请，请先完成或拒绝: {version_id}"),
        )
    }

    pub fn recovery_request_not_found(request_id: &str) -> Self {
        Error::new("E1007", format!("恢复申请不存在: {request_id}"))
    }

    pub fn recovery_request_decided(request_id: &str) -> Self {
        Error::new(
            "E1008",
            format!("恢复申请已有第二人结论，不能重复处理: {request_id}"),
        )
    }

    pub fn same_person_not_allowed(identity: &str) -> Self {
        Error::new(
            "E1009",
            format!("恢复必须由第二人确认，确认人不得与申请人相同: {identity}"),
        )
    }

    pub fn digest_mismatch(expected: &str, actual: &str) -> Self {
        Error::new(
            "E1010",
            format!(
                "隔离包完整性校验失败（证据与当前文件不一致）: expected={expected}, actual={actual}"
            ),
        )
    }

    pub fn channel_already_present(channel: &str, version_id: &str) -> Self {
        Error::new(
            "E1011",
            format!("渠道 {channel} 已存在版本 {version_id} 的下载入口"),
        )
    }

    pub fn invalid_identity(identity: &str) -> Self {
        Error::new(
            "E1012",
            format!("操作人身份不能为空或包含空白字符: {identity:?}"),
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Error::new("E1900", format!("仓库读写失败: {err}"))
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::new("E1901", format!("仓库 JSON 数据损坏: {err}"))
    }
}

/// 平台结果类型。
pub type Result<T> = std::result::Result<T, Error>;
