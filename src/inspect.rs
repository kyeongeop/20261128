//! 制品二进制检查：sha256 摘要与 `object` 元数据解析。

use std::fs;
use std::path::Path;

use object::Object;
use sha2::{Digest, Sha256};

use crate::error::{ImpactError, ImpactResult};
use crate::model::{Artifact, BlobInspection, FixtureStore};

/// 计算字节内容的 sha256 十六进制摘要。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 检查夹具中的全部制品：核对摘要并解析二进制元数据。
pub fn inspect_artifacts(
    fixture_dir: &Path,
    store: &FixtureStore,
) -> ImpactResult<Vec<BlobInspection>> {
    store
        .artifacts
        .iter()
        .map(|artifact| inspect_one(fixture_dir, artifact))
        .collect()
}

fn inspect_one(fixture_dir: &Path, artifact: &Artifact) -> ImpactResult<BlobInspection> {
    let blob_path = fixture_dir.join(&artifact.blob_path);
    let bytes = fs::read(&blob_path).map_err(|err| {
        ImpactError::ArtifactBlobMissing(format!(
            "无法读取制品 {} 的 blob {}: {err}",
            artifact.artifact_id,
            blob_path.display()
        ))
    })?;

    let actual = sha256_hex(&bytes);
    if actual != artifact.sha256 {
        return Err(ImpactError::FixtureInvalid(format!(
            "制品 {} 摘要不匹配: 夹具声明 {} 实算 {}",
            artifact.artifact_id, artifact.sha256, actual
        )));
    }

    let parsed = object::File::parse(bytes.as_slice()).map_err(|err| {
        ImpactError::ArtifactUnreadable(format!(
            "制品 {} 无法被 object 解析: {err}",
            artifact.artifact_id
        ))
    })?;

    let file_format = format!("{:?}", parsed.format());
    let architecture = format!("{:?}", parsed.architecture());
    // PIE 可执行文件在 ELF 层同样是 ET_DYN，需直接读取 e_type，
    // 结合是否含 PT_INTERP 才能与共享库区分；这里以 ELF 头类型为准。
    let is_shared_library = is_elf_shared_object(&bytes);

    Ok(BlobInspection {
        artifact_id: artifact.artifact_id.clone(),
        blob_path: artifact.blob_path.clone(),
        sha256: actual,
        file_format,
        architecture,
        is_64_bit: parsed.is_64(),
        is_shared_library,
        byte_size: bytes.len() as u64,
    })
}

/// 读取 ELF 头的 `e_type`，仅当为 `ET_DYN` 且不携带解释器时视为共享库。
/// 非 ELF 或头部信息不足时返回 false，交由 `object` 的主解析结果兜底。
fn is_elf_shared_object(bytes: &[u8]) -> bool {
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    const ET_DYN: u16 = 3;
    const PT_INTERP: u32 = 3;

    if bytes.len() < 18 || bytes[0..4] != ELF_MAGIC {
        return false;
    }
    let big_endian = bytes[5] == 2;
    let read_u16 = |offset: usize| -> u16 {
        if big_endian {
            u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
        } else {
            u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
        }
    };
    let read_u32 = |offset: usize| -> u32 {
        if big_endian {
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
        } else {
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
        }
    };
    let read_u64 = |offset: usize| -> u64 {
        if big_endian {
            u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
        } else {
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
        }
    };

    if read_u16(16) != ET_DYN {
        return false;
    }

    let is_64 = bytes[4] == 2;
    let (phoff, phentsize_offset, phnum_offset) = if is_64 {
        (read_u64(32) as usize, 54, 56)
    } else {
        (read_u32(28) as usize, 42, 44)
    };
    if bytes.len() < phentsize_offset + 2 {
        return true;
    }
    let phentsize = read_u16(phentsize_offset) as usize;
    let phnum = read_u16(phnum_offset) as usize;
    for index in 0..phnum {
        let header = phoff + index * phentsize;
        if header + 4 > bytes.len() {
            break;
        }
        if read_u32(header) == PT_INTERP {
            return false;
        }
    }
    true
}
