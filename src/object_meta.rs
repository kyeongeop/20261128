//! 使用 `object` crate 识别成员内的二进制制品（ELF/Mach-O/PE/ar/WASM）。

use object::{Object, ObjectKind};
use serde_json::json;

#[derive(Debug, Clone)]
pub struct BinaryMeta {
    pub format: String,
    pub architecture: String,
    pub is_64: bool,
    pub kind: String,
}

/// 解析成员数据；非目标对象格式（普通文本、压缩数据等）返回 `None`，不算错误。
pub fn inspect(data: &[u8]) -> Option<BinaryMeta> {
    let file = object::File::parse(data).ok()?;
    if file.kind() == ObjectKind::Unknown {
        return None;
    }
    let format = format!("{:?}", file.format()).to_lowercase();
    let architecture = format!("{:?}", file.architecture()).to_lowercase();
    let kind = match file.kind() {
        ObjectKind::Executable => "executable",
        ObjectKind::Dynamic => "dynamic_library",
        ObjectKind::Relocatable => "object",
        ObjectKind::Core => "core",
        _ => "unknown",
    };
    Some(BinaryMeta {
        format,
        architecture,
        is_64: file.is_64(),
        kind: kind.to_owned(),
    })
}

pub fn to_json(meta: &BinaryMeta) -> serde_json::Value {
    json!({
        "format": meta.format,
        "architecture": meta.architecture,
        "is_64": meta.is_64,
        "kind": meta.kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_not_an_object() {
        assert!(inspect(b"hello world\n").is_none());
    }
}
