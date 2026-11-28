use serde::{Deserialize, Serialize};

use crate::classify::Category;
use crate::error::{AppError, ErrorCode, Result};
use crate::time;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExceptionSet {
    #[serde(default)]
    pub exceptions: Vec<Exception>,
}

/// An administrator-granted waiver for one category of difference, valid
/// until `expires_at` (RFC 3339). Expired exceptions never apply.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Exception {
    pub id: String,
    pub category: String,
    /// Simple glob over the artifact-relative path; `*` matches any suffix.
    pub path_pattern: String,
    pub reason: String,
    pub created_by: String,
    pub expires_at: String,
}

pub struct LoadedExceptions {
    pub active: Vec<Exception>,
    pub expired: Vec<Exception>,
}

pub fn load(path: &std::path::Path, now: i64) -> Result<LoadedExceptions> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        AppError::new(
            ErrorCode::ExceptionsInvalid,
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    let set: ExceptionSet = serde_json::from_str(&raw).map_err(|e| {
        AppError::new(
            ErrorCode::ExceptionsInvalid,
            format!("invalid {}: {e}", path.display()),
        )
    })?;
    let mut active = Vec::new();
    let mut expired = Vec::new();
    for exc in set.exceptions {
        let expires = time::require_rfc3339(&exc.expires_at, "expires_at")?;
        if expires > now {
            active.push(exc);
        } else {
            expired.push(exc);
        }
    }
    Ok(LoadedExceptions { active, expired })
}

pub fn find_match(active: &[Exception], category: Category, path: &str) -> Option<String> {
    active
        .iter()
        .find(|e| e.category == category.as_str() && glob_match(&e.path_pattern, path))
        .map(|e| e.id.clone())
}

/// `*` matches any (possibly empty) suffix; `?` matches one char.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    glob_inner(&p, &v)
}

fn glob_inner(p: &[char], v: &[char]) -> bool {
    if p.is_empty() {
        return v.is_empty();
    }
    match p[0] {
        '*' => (0..=v.len()).any(|i| glob_inner(&p[1..], &v[i..])),
        '?' => !v.is_empty() && glob_inner(&p[1..], &v[1..]),
        c => !v.is_empty() && v[0] == c && glob_inner(&p[1..], &v[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob_match("bin/*", "bin/app"));
        assert!(glob_match("*", "anything/at/all"));
        assert!(glob_match("lib/?.so", "lib/a.so"));
        assert!(!glob_match("bin/*", "lib/app"));
        assert!(glob_match("bin/app", "bin/app"));
        assert!(!glob_match("bin/app", "bin/app2"));
    }
}
