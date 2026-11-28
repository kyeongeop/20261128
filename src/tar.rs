//! 最小化 tar 解析器（纯标准库，仅处理未压缩 tar）。
//!
//! 支持 ustar 前缀路径、GNU `L`/`K` 长名扩展与 PAX 本地/全局扩展头，
//! 解析失败统一返回 [`TarError`]，由上层映射为稳定错误码。

pub const BLOCK: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarError {
    /// 文件在读取完整成员前结束，参数为已解析的成员数。
    UnexpectedEof,
    /// 头部校验和不匹配，参数为成员序号（从 0 开始）。
    BadChecksum(u64),
    /// 头部数值字段不是合法八进制，参数为字段名与成员序号。
    BadNumber(&'static str, u64),
    /// 两个零块结束标记之后仍存在非零数据。
    TrailingGarbage,
    /// 成员大小超出解析器允许的上限。
    EntryTooLarge(u64),
}

impl std::fmt::Display for TarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TarError::UnexpectedEof => write!(f, "archive truncated before a complete entry"),
            TarError::BadChecksum(idx) => write!(f, "bad header checksum at entry {idx}"),
            TarError::BadNumber(field, idx) => {
                write!(f, "invalid octal field `{field}` at entry {idx}")
            }
            TarError::TrailingGarbage => write!(f, "non-zero data after end-of-archive marker"),
            TarError::EntryTooLarge(size) => write!(f, "entry size {size} exceeds the limit"),
        }
    }
}

impl std::error::Error for TarError {}

/// tar 成员类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    Regular,
    HardLink,
    SymbolicLink,
    CharDevice,
    BlockDevice,
    Directory,
    Fifo,
    /// GNU/PAX 等元数据扩展头，不会出现在最终成员列表中。
    Metadata,
}

#[derive(Debug, Clone)]
pub struct TarMember {
    /// 头部中记录的原始路径（可能含 `./`、尾部 `/`、长名扩展后的完整路径）。
    pub raw_path: String,
    pub raw_link: String,
    pub kind: MemberKind,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub size: u64,
    pub data: Vec<u8>,
    /// 在压缩包中的序号（仅统计真实成员，扩展头不计数）。
    pub index: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedTar {
    pub members: Vec<TarMember>,
    /// 压缩包总字节数。
    pub archive_size: u64,
}

/// 解析时单个成员允许的最大尺寸（512 MiB），防止畸形 size 字段导致 OOM。
pub const MAX_ENTRY_SIZE: u64 = 512 * 1024 * 1024;

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TarError> {
        if self.pos + n > self.buf.len() {
            return Err(TarError::UnexpectedEof);
        }
        let chunk = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(chunk)
    }

    fn take_block(&mut self) -> Result<&'a [u8; BLOCK], TarError> {
        let chunk = self.take(BLOCK)?;
        chunk.try_into().map_err(|_| TarError::UnexpectedEof)
    }
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn octal(field: &[u8], name: &'static str, index: u64) -> Result<u64, TarError> {
    let mut value: u64 = 0;
    let mut any = false;
    for byte in field {
        match byte {
            b' ' | 0 => {
                if any {
                    break;
                }
            }
            b'0'..=b'7' => {
                any = true;
                value = value
                    .checked_mul(8)
                    .and_then(|v| v.checked_add((byte - b'0') as u64))
                    .ok_or(TarError::BadNumber(name, index))?;
            }
            // GNU base-256 等扩展编码不在支持范围内。
            _ => return Err(TarError::BadNumber(name, index)),
        }
    }
    Ok(value)
}

fn checksum_ok(header: &[u8; BLOCK]) -> bool {
    let stored = octal(&header[148..156], "checksum", 0).unwrap_or(u64::MAX);
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (offset, byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&offset) {
            b' '
        } else {
            *byte
        };
        unsigned += value as u64;
        signed += value as i8 as i64;
    }
    stored == unsigned || stored == signed as u64
}

fn is_zero_block(block: &[u8; BLOCK]) -> bool {
    block.iter().all(|b| *b == 0)
}

fn parse_pax_records(data: &[u8]) -> Vec<(String, String)> {
    let mut records = Vec::new();
    let mut rest = data;
    while let Some(space) = rest.iter().position(|b| *b == b' ') {
        let len_str = String::from_utf8_lossy(&rest[..space]);
        let Ok(record_len) = len_str.parse::<usize>() else {
            break;
        };
        if record_len == 0 || record_len > rest.len() {
            break;
        }
        let record = &rest[..record_len];
        if let Some(eq) = record.iter().position(|b| *b == b'=') {
            let key = String::from_utf8_lossy(&record[space + 1..eq]).into_owned();
            let mut value_end = record.len();
            if matches!(record.last(), Some(0) | Some(b'\n')) {
                value_end -= 1;
            }
            let value = String::from_utf8_lossy(&record[eq + 1..value_end]).into_owned();
            records.push((key, value));
        }
        rest = &rest[record_len..];
    }
    records
}

/// 解析整个 tar 文件。
pub fn parse_tar(bytes: &[u8]) -> Result<ParsedTar, TarError> {
    let mut cursor = Cursor { buf: bytes, pos: 0 };
    let archive_size = bytes.len() as u64;
    let mut members: Vec<TarMember> = Vec::new();
    let mut global_pax: Vec<(String, String)> = Vec::new();
    let mut local_pax: Vec<(String, String)> = Vec::new();
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;
    let mut entry_index: u64 = 0;

    loop {
        let block = match cursor.take_block() {
            Ok(block) => block,
            Err(TarError::UnexpectedEof) => {
                if cursor.pos == 0 {
                    break;
                }
                return Err(TarError::UnexpectedEof);
            }
            Err(other) => return Err(other),
        };
        if is_zero_block(block) {
            // 标准结束标记为两个连续零块；只出现一个零块属于截断。
            let second = cursor.take_block()?;
            if !is_zero_block(second) {
                return Err(TarError::UnexpectedEof);
            }
            // 结束标记之后只允许零填充。
            while cursor.pos < bytes.len() {
                let next = cursor.take_block()?;
                if !is_zero_block(next) {
                    return Err(TarError::TrailingGarbage);
                }
            }
            break;
        }
        if !checksum_ok(block) {
            return Err(TarError::BadChecksum(entry_index));
        }

        let typeflag = block[156];
        let mode = octal(&block[100..108], "mode", entry_index)? as u32;
        let uid = octal(&block[108..116], "uid", entry_index)?;
        let gid = octal(&block[116..124], "gid", entry_index)?;
        let size = octal(&block[124..136], "size", entry_index)?;
        if size > MAX_ENTRY_SIZE {
            return Err(TarError::EntryTooLarge(size));
        }
        let padded = (size as usize).div_ceil(BLOCK) * BLOCK;
        let data = cursor.take(padded)?.to_vec();
        let data = data[..size as usize].to_vec();

        let magic = &block[257..263];
        let is_ustar = magic.starts_with(b"ustar");
        let mut path = cstr(&block[0..100]);
        if is_ustar {
            let prefix = cstr(&block[345..500]);
            if !prefix.is_empty() {
                path = if path.starts_with('/') {
                    path
                } else {
                    format!("{prefix}/{path}")
                };
            }
        }
        let link = cstr(&block[157..257]);

        match typeflag {
            b'x' | b'g' => {
                let records = parse_pax_records(&data);
                if typeflag == b'g' {
                    global_pax = records;
                } else {
                    local_pax = records;
                }
                continue;
            }
            b'L' => {
                gnu_long_name = Some(String::from_utf8_lossy(trim_nul(&data)).into_owned());
                continue;
            }
            b'K' => {
                gnu_long_link = Some(String::from_utf8_lossy(trim_nul(&data)).into_owned());
                continue;
            }
            _ => {}
        }

        for (key, value) in global_pax.iter().chain(local_pax.iter()) {
            if key == "path" {
                path = value.clone();
            }
        }
        if let Some(long) = gnu_long_name.take() {
            path = long;
        }

        let kind = match typeflag {
            b'0' | b'\0' => MemberKind::Regular,
            b'1' => MemberKind::HardLink,
            b'2' => MemberKind::SymbolicLink,
            b'3' => MemberKind::CharDevice,
            b'4' => MemberKind::BlockDevice,
            b'5' => MemberKind::Directory,
            b'6' => MemberKind::Fifo,
            _ => MemberKind::Regular,
        };
        let mut link_target = link;
        if matches!(kind, MemberKind::HardLink | MemberKind::SymbolicLink) {
            if let Some(long) = gnu_long_link.take() {
                link_target = long;
            } else if let Some((_, pax_link)) = local_pax
                .iter()
                .chain(global_pax.iter())
                .find(|(key, _)| key == "linkpath")
            {
                link_target = pax_link.clone();
            }
        } else {
            gnu_long_link = None;
        }
        if matches!(kind, MemberKind::Directory) && !path.ends_with('/') {
            path.push('/');
        }

        members.push(TarMember {
            raw_path: path,
            raw_link: link_target,
            kind,
            mode,
            uid,
            gid,
            size,
            data,
            index: entry_index,
        });
        entry_index += 1;
        local_pax.clear();
    }

    if cursor.pos != bytes.len() {
        return Err(TarError::UnexpectedEof);
    }
    Ok(ParsedTar {
        members,
        archive_size,
    })
}

fn trim_nul(data: &[u8]) -> &[u8] {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    &data[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_parsing() {
        assert_eq!(octal(b"0000644\x00", "mode", 0).unwrap(), 0o644);
        assert_eq!(octal(b"  777\x00", "mode", 0).unwrap(), 0o777);
        assert!(octal(b"999", "mode", 0).is_err());
    }

    #[test]
    fn empty_input_is_empty_archive() {
        let parsed = parse_tar(&[]).unwrap();
        assert!(parsed.members.is_empty());
    }

    #[test]
    fn truncated_header_is_rejected() {
        let mut bad = vec![0u8; 100];
        bad[0] = b'a';
        assert!(matches!(
            parse_tar(&bad).unwrap_err(),
            TarError::UnexpectedEof
        ));
    }
}
