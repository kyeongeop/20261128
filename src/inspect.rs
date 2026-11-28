//! 制品哈希与对象文件检查（基于 `sha2` 与 `object`）。

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use object::{Object, ObjectSection};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// 对象文件检查结果；非对象文件各字段为 `None`。
#[derive(Debug, Clone, Default)]
pub struct ObjectInfo {
    pub format: Option<String>,
    pub arch: Option<String>,
    pub build_id: Option<String>,
}

/// 计算文件的 SHA-256（小写十六进制）与字节长度。
pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    let digest = hasher.finalize();
    Ok((hex_lower(&digest), total))
}

/// 仅比对哈希，用于恢复前的完整性校验。
pub fn verify_sha256(path: &Path, expected: &str) -> Result<()> {
    let (actual, _) = sha256_file(path)?;
    if actual != expected {
        Err(Error::digest_mismatch(expected, &actual))
    } else {
        Ok(())
    }
}

/// 用 `object` 识别对象文件格式、架构与 GNU build-id。
/// 非对象文件（如纯文本、压缩包）返回全 `None`，不视为错误。
pub fn inspect_object(path: &Path) -> Result<ObjectInfo> {
    let bytes = std::fs::read(path)?;
    let kind = match object::FileKind::parse(bytes.as_slice()) {
        Ok(kind) => kind,
        // 无法识别为对象文件：按“非对象制品”处理，证据中不记录对象元数据。
        Err(_) => return Ok(ObjectInfo::default()),
    };
    let format = Some(format!("{kind:?}"));
    let file = match object::File::parse(&*bytes) {
        Ok(file) => file,
        Err(_) => {
            // 能识别类型但无法完整解析（如裁剪过的夹具）：保留格式信息。
            return Ok(ObjectInfo {
                format,
                arch: None,
                build_id: None,
            });
        }
    };
    let arch = Some(format!("{:?}", file.architecture()));
    let build_id = file
        .sections()
        .filter_map(|section| {
            let name = section.name().unwrap_or_default();
            if name == ".note.gnu.build-id" || name == ".note.macho.build-id" {
                section.data().ok()
            } else {
                None
            }
        })
        .find_map(|data| extract_build_id(data))
        .or_else(|| file.build_id().ok().flatten().map(hex_lower));
    Ok(ObjectInfo {
        format,
        arch,
        build_id,
    })
}

/// 从 `.note.gnu.build-id` 节载荷中抽取 build-id 字节。
/// 注释结构为: namesz(4) descsz(4) type(4) name(padded) desc(padded)。
fn extract_build_id(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let read_u32 = |offset: usize| {
        u32::from_ne_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize
    };
    let namesz = read_u32(0);
    let descsz = read_u32(4);
    let name_padding = namesz.div_ceil(4) * 4;
    let desc_offset = 12 + name_padding;
    let desc = data.get(desc_offset..desc_offset + descsz)?;
    if desc.is_empty() {
        None
    } else {
        Some(hex_lower(desc))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
