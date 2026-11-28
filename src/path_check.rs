//! 路径词法检查：绝对路径识别与 `..` 穿越判定。

/// 判断压缩包成员路径是否为绝对路径。
///
/// 同时识别 POSIX 风格（`/etc/passwd`）与 Windows 风格（`C:\...`、`\\host\share`），
/// 避免在 POSIX 主机上解压 Windows 绝对路径成员时漏报。
pub fn is_absolute(raw: &str) -> bool {
    if raw.starts_with('/') {
        return true;
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 3 {
        let drive = bytes[0].is_ascii_alphabetic();
        let colon = bytes[1] == b':';
        let slash = matches!(bytes[2], b'/' | b'\\');
        if drive && colon && slash {
            return true;
        }
    }
    raw.starts_with("\\\\") || raw.starts_with("//")
}

/// 规范化结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Normalized {
    /// 路径仍位于压缩包根目录内，携带规范化后的 `/` 分隔路径。
    Inside(String),
    /// 路径中的 `..` 使其逃逸出压缩包根目录。
    Escapes,
}

/// 按 POSIX 词法规则规范化相对路径，不触碰文件系统。
///
/// `.` 与空分量被折叠，`..` 弹出上一级；若根目录之下再出现 `..`，
/// 判定为穿越并返回 [`Normalized::Escapes`]。尾部斜杠（目录）予以保留。
pub fn normalize(raw: &str) -> Normalized {
    let trailing_slash = raw.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for component in raw.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Normalized::Escapes;
                }
            }
            other => stack.push(other),
        }
    }
    let mut joined = stack.join("/");
    if trailing_slash && !joined.is_empty() {
        joined.push('/');
    }
    Normalized::Inside(joined)
}

/// 用于重复路径比较的键：规范化后统一去掉尾部 `/`。
pub fn duplicate_key(raw: &str) -> Option<String> {
    match normalize(raw) {
        Normalized::Inside(path) => Some(path.trim_end_matches('/').to_owned()),
        Normalized::Escapes => None,
    }
}

/// 解析链接目标：绝对目标直接判逃逸；相对目标按成员所在目录拼接后再规范化。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkVerdict {
    /// 目标仍在包内，携带相对包根的规范化目标路径（无尾部斜杠）。
    Inside(String),
    /// 绝对链接目标。
    Absolute,
    /// 相对目标穿越包根。
    Escapes,
}

pub fn evaluate_link(member_path: &str, target: &str) -> LinkVerdict {
    if is_absolute(target) {
        return LinkVerdict::Absolute;
    }
    let parent = match member_path.rsplit_once('/') {
        Some((prefix, _)) => prefix,
        None => "",
    };
    let combined = if parent.is_empty() {
        target.to_owned()
    } else {
        format!("{parent}/{target}")
    };
    match normalize(&combined) {
        Normalized::Inside(path) => LinkVerdict::Inside(path.trim_end_matches('/').to_owned()),
        Normalized::Escapes => LinkVerdict::Escapes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_detection() {
        assert!(is_absolute("/etc/passwd"));
        assert!(is_absolute("C:\\Windows\\system32"));
        assert!(is_absolute("D:/data"));
        assert!(is_absolute("\\\\host\\share"));
        assert!(!is_absolute("release/bin/app"));
        assert!(!is_absolute("./release/app"));
    }

    #[test]
    fn normalization_stays_inside() {
        assert_eq!(
            normalize("release/./bin/../bin/app"),
            Normalized::Inside("release/bin/app".to_owned())
        );
        assert_eq!(
            normalize("release/lib/"),
            Normalized::Inside("release/lib/".to_owned())
        );
    }

    #[test]
    fn normalization_detects_escape() {
        assert_eq!(normalize("../secret"), Normalized::Escapes);
        assert_eq!(normalize("release/../../secret"), Normalized::Escapes);
    }

    #[test]
    fn duplicate_keys_ignore_slashes_and_dots() {
        assert_eq!(
            duplicate_key("release/./bin/"),
            duplicate_key("release/bin")
        );
    }

    #[test]
    fn link_evaluation() {
        assert_eq!(
            evaluate_link("release/bin/app", "../lib/libx.so"),
            LinkVerdict::Inside("release/lib/libx.so".to_owned())
        );
        assert_eq!(
            evaluate_link("release/bin/app", "../../../etc/passwd"),
            LinkVerdict::Escapes
        );
        assert_eq!(
            evaluate_link("release/bin/app", "/etc/passwd"),
            LinkVerdict::Absolute
        );
        assert_eq!(
            evaluate_link("release-1.0.0/bin/hostlink", "../../../etc/hosts"),
            LinkVerdict::Escapes
        );
        assert_eq!(
            evaluate_link("release-1.0.0/lib/libx.so", "../bin/app"),
            LinkVerdict::Inside("release-1.0.0/bin/app".to_owned())
        );
    }
}
