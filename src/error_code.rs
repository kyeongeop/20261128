//! 稳定错误码定义。
//!
//! 错误码字符串属于对外契约，新增检查只能追加新码，不得修改或复用既有码。

/// 成员路径为绝对路径（含 POSIX `/...` 与 Windows `C:\...` / `\\...`）。
pub const ABSOLUTE_PATH: &str = "E1001";
/// 成员路径包含 `..` 且词法规范化后逃逸出压缩包根目录。
pub const PATH_TRAVERSAL: &str = "E1002";
/// 符号链接/硬链接目标为绝对路径，或相对目标逃逸出压缩包根目录。
pub const LINK_TARGET_ESCAPE: &str = "E1003";
/// 规范化后的成员路径与先前成员重复。
pub const DUPLICATE_PATH: &str = "E1004";
/// 成员权限异常：setuid/setgid、全局可写、0777、目录无执行位。
pub const ABNORMAL_PERMISSION: &str = "E1005";
/// 压缩包本身格式损坏（截断、校验和错误、结尾后存在脏数据等）。
pub const MALFORMED_ARCHIVE: &str = "E2001";

/// 错误码的固定元数据，用于文档与报告中的稳定描述。
pub fn describe(code: &str) -> Option<(&'static str, &'static str)> {
    Some(match code {
        ABSOLUTE_PATH => ("error", "成员路径为绝对路径，解压可能覆盖包外文件"),
        PATH_TRAVERSAL => ("error", "成员路径穿越压缩包根目录"),
        LINK_TARGET_ESCAPE => ("error", "链接目标指向压缩包根目录之外"),
        DUPLICATE_PATH => ("error", "压缩包内存在重复的成员路径"),
        ABNORMAL_PERMISSION => ("error", "成员权限位存在安全风险或无法正常使用"),
        MALFORMED_ARCHIVE => ("error", "压缩包结构损坏，无法完整解析成员"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(ABSOLUTE_PATH, "E1001");
        assert_eq!(PATH_TRAVERSAL, "E1002");
        assert_eq!(LINK_TARGET_ESCAPE, "E1003");
        assert_eq!(DUPLICATE_PATH, "E1004");
        assert_eq!(ABNORMAL_PERMISSION, "E1005");
        assert_eq!(MALFORMED_ARCHIVE, "E2001");
        for code in [
            ABSOLUTE_PATH,
            PATH_TRAVERSAL,
            LINK_TARGET_ESCAPE,
            DUPLICATE_PATH,
            ABNORMAL_PERMISSION,
            MALFORMED_ARCHIVE,
        ] {
            assert!(describe(code).is_some());
        }
    }
}
