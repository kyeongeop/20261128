//! 成员权限位异常检查。

use crate::tar::{MemberKind, TarMember};

const SETUID: u32 = 0o4000;
const SETGID: u32 = 0o2000;
const ANY_EXECUTE: u32 = 0o111;
const WORLD_WRITE: u32 = 0o002;
const FULL_ACCESS: u32 = 0o777;

/// 返回权限异常原因列表；空列表表示权限正常。
pub fn permission_reasons(member: &TarMember) -> Vec<&'static str> {
    // 符号链接的模式位在解压时不被使用，参与检查只会产生误报。
    if member.kind == MemberKind::SymbolicLink {
        return Vec::new();
    }
    let mode = member.mode;
    let mut reasons = Vec::new();
    if mode & SETUID != 0 {
        reasons.push("setuid 位被置位");
    }
    if mode & SETGID != 0 {
        reasons.push("setgid 位被置位");
    }
    if mode & FULL_ACCESS == FULL_ACCESS {
        reasons.push("权限为 0777，对所有人开放读写执行");
    } else if mode & WORLD_WRITE != 0 {
        reasons.push("全局可写，任意用户均可修改该成员");
    }
    if member.kind == MemberKind::Directory && mode & ANY_EXECUTE == 0 {
        reasons.push("目录缺少执行位，解压后无法进入");
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(kind: MemberKind, mode: u32) -> TarMember {
        TarMember {
            raw_path: "x".to_owned(),
            raw_link: String::new(),
            kind,
            mode,
            uid: 0,
            gid: 0,
            size: 0,
            data: Vec::new(),
            index: 0,
        }
    }

    #[test]
    fn safe_modes_pass() {
        assert!(permission_reasons(&member(MemberKind::Regular, 0o644)).is_empty());
        assert!(permission_reasons(&member(MemberKind::Directory, 0o755)).is_empty());
        assert!(permission_reasons(&member(MemberKind::SymbolicLink, 0o777)).is_empty());
    }

    #[test]
    fn risky_modes_are_flagged() {
        assert_eq!(
            permission_reasons(&member(MemberKind::Regular, 0o4755)),
            vec!["setuid 位被置位"]
        );
        assert!(permission_reasons(&member(MemberKind::Regular, 0o2777))
            .iter()
            .any(|reason| reason.contains("setgid")));
        assert!(permission_reasons(&member(MemberKind::Regular, 0o666))
            .iter()
            .any(|reason| reason.contains("全局可写")));
        assert!(permission_reasons(&member(MemberKind::Directory, 0o644))
            .iter()
            .any(|reason| reason.contains("执行位")));
    }
}
