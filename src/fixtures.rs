//! 仓库内确定性测试夹具的构造器（内存生成，不依赖系统 tar）。

use object::write::Object;
use object::{Architecture, BinaryFormat, Endianness, SectionKind};

use crate::tar::BLOCK;

#[derive(Debug, Clone, Copy)]
pub enum FixtureKind {
    Regular,
    Directory,
    SymbolicLink,
    HardLink,
}

#[derive(Debug, Clone)]
pub struct FixtureEntry {
    pub path: String,
    pub kind: FixtureKind,
    pub mode: u32,
    pub data: Vec<u8>,
    pub link_target: String,
}

impl FixtureEntry {
    pub fn directory(path: &str, mode: u32) -> Self {
        Self {
            path: path.to_owned(),
            kind: FixtureKind::Directory,
            mode,
            data: Vec::new(),
            link_target: String::new(),
        }
    }

    pub fn regular(path: &str, mode: u32, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.to_owned(),
            kind: FixtureKind::Regular,
            mode,
            data: data.into(),
            link_target: String::new(),
        }
    }

    pub fn symlink(path: &str, target: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: FixtureKind::SymbolicLink,
            mode: 0o777,
            data: Vec::new(),
            link_target: target.to_owned(),
        }
    }

    pub fn hardlink(path: &str, target: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: FixtureKind::HardLink,
            mode: 0o644,
            data: Vec::new(),
            link_target: target.to_owned(),
        }
    }
}

fn octal_field(buffer: &mut [u8], value: u64) {
    let width = buffer.len();
    for (offset, byte) in buffer.iter_mut().enumerate().take(width - 1) {
        let shift = 3 * (width - 2 - offset);
        *byte = b'0' + ((value >> shift) & 7) as u8;
    }
    buffer[width - 1] = 0;
}

fn write_cstr(buffer: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let limit = buffer.len().saturating_sub(1);
    let copied = bytes.len().min(limit);
    buffer[..copied].copy_from_slice(&bytes[..copied]);
}

fn typeflag(kind: FixtureKind) -> u8 {
    match kind {
        FixtureKind::Regular => b'0',
        FixtureKind::Directory => b'5',
        FixtureKind::SymbolicLink => b'2',
        FixtureKind::HardLink => b'1',
    }
}

fn build_header_with_flag(
    entry: &FixtureEntry,
    name: &str,
    link: &str,
    size: u64,
    flag: u8,
) -> [u8; BLOCK] {
    let mut header = [0u8; BLOCK];
    write_cstr(&mut header[0..100], name);
    octal_field(&mut header[100..108], entry.mode as u64);
    octal_field(&mut header[108..116], 1000);
    octal_field(&mut header[116..124], 1000);
    octal_field(&mut header[124..136], size);
    octal_field(&mut header[136..148], 0);
    header[156] = flag;
    write_cstr(&mut header[157..257], link);
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    write_cstr(&mut header[265..297], "builder");
    write_cstr(&mut header[297..329], "staff");
    octal_field(&mut header[329..337], 0);
    octal_field(&mut header[337..345], 0);

    let checksum: u64 = header
        .iter()
        .enumerate()
        .map(|(offset, byte)| {
            if (148..156).contains(&offset) {
                b' ' as u64
            } else {
                *byte as u64
            }
        })
        .sum();
    let rendered = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(rendered.as_bytes());
    header
}

fn build_header(entry: &FixtureEntry, name: &str, link: &str, size: u64) -> [u8; BLOCK] {
    build_header_with_flag(entry, name, link, size, typeflag(entry.kind))
}

fn gnu_longname_header(long_path: &str, flag: u8) -> (Vec<u8>, usize) {
    let mut payload = long_path.as_bytes().to_vec();
    payload.push(0);
    let padded = payload.len().div_ceil(BLOCK) * BLOCK;
    payload.resize(padded, 0);
    let meta = FixtureEntry {
        path: String::new(),
        kind: FixtureKind::Regular,
        mode: 0o644,
        data: Vec::new(),
        link_target: String::new(),
    };
    let header = build_header_with_flag(&meta, "././@LongName", "", padded as u64, flag);
    let mut out = header.to_vec();
    out.extend_from_slice(&payload);
    (out, padded)
}

fn pax_header(record_path: &str) -> Vec<u8> {
    let body = format!("path={record_path}\n");
    // PAX 记录长度字段包含自身与一个空格，需迭代至自洽（数字位数变化时收敛）。
    let mut record_len = body.len() + 3;
    loop {
        let candidate = format!("{record_len} {body}");
        if candidate.len() == record_len {
            break;
        }
        record_len = candidate.len();
    }
    let record = format!("{record_len} {body}");
    let mut payload = record.into_bytes();
    let padded = payload.len().div_ceil(BLOCK) * BLOCK;
    payload.resize(padded, 0);
    let meta = FixtureEntry {
        path: String::new(),
        kind: FixtureKind::Regular,
        mode: 0o644,
        data: Vec::new(),
        link_target: String::new(),
    };
    let header = build_header_with_flag(&meta, "pax_header", "", padded as u64, b'x');
    let mut out = header.to_vec();
    out.extend_from_slice(&payload);
    out
}

/// 生成一个最小的 x86_64 ELF 可重定位对象（含 `.text` 段），供 `object` 识别。
pub fn minimal_elf() -> Vec<u8> {
    let mut object = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let section = object.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
    object.set_section_data(section, vec![0x90u8; 32], 1);
    object.write().expect("minimal ELF generation")
}

/// 将夹具条目列表序列化为完整 tar（含两个零块结束标记）。
pub fn build_tar(entries: &[FixtureEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let needs_gnu = entry.path.len() > 100 || entry.link_target.len() > 100;
        let needs_pax = entry.path.len() > 200;
        if needs_pax {
            out.extend_from_slice(&pax_header(&entry.path));
        } else if needs_gnu {
            let (block, _) = gnu_longname_header(&entry.path, b'L');
            out.extend_from_slice(&block);
            if entry.link_target.len() > 100 {
                let (block, _) = gnu_longname_header(&entry.link_target, b'K');
                out.extend_from_slice(&block);
            }
        }
        let header_name = if needs_gnu || needs_pax {
            "pax"
        } else {
            entry.path.as_str()
        };
        let header = build_header(
            entry,
            header_name,
            &entry.link_target,
            entry.data.len() as u64,
        );
        out.extend_from_slice(&header);
        out.extend_from_slice(&entry.data);
        let padded = entry.data.len().div_ceil(BLOCK) * BLOCK;
        out.extend(std::iter::repeat_n(0u8, padded - entry.data.len()));
    }
    out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
    out
}

/// 正常发布包 `release-1.0.0/`，所有检查均通过。
pub fn good_tar() -> Vec<u8> {
    let entries = vec![
        FixtureEntry::directory("release-1.0.0/", 0o755),
        FixtureEntry::directory("release-1.0.0/bin/", 0o755),
        FixtureEntry::directory("release-1.0.0/lib/", 0o755),
        FixtureEntry::directory("release-1.0.0/conf/", 0o755),
        FixtureEntry::regular("release-1.0.0/bin/app", 0o755, minimal_elf()),
        FixtureEntry::regular(
            "release-1.0.0/conf/config.toml",
            0o644,
            b"version = \"1.0.0\"\n".to_vec(),
        ),
        FixtureEntry::regular(
            "release-1.0.0/README.md",
            0o644,
            b"# release 1.0.0\n".to_vec(),
        ),
        FixtureEntry::symlink("release-1.0.0/lib/libapp.so", "../bin/app"),
    ];
    build_tar(&entries)
}

/// 问题发布包：覆盖全部五类检查的错误码。
pub fn bad_tar() -> Vec<u8> {
    let entries = vec![
        FixtureEntry::directory("release-1.0.0/", 0o755),
        // E1001 绝对路径
        FixtureEntry::regular("/etc/cron.d/evil", 0o644, b"* * * * *\n".to_vec()),
        // E1002 路径穿越
        FixtureEntry::regular("../escape.txt", 0o644, b"escaped\n".to_vec()),
        FixtureEntry::directory("release-1.0.0/bin/", 0o755),
        FixtureEntry::directory("release-1.0.0/lib/", 0o755),
        FixtureEntry::regular(
            "release-1.0.0/bin/app",
            0o4755, // E1005 setuid
            minimal_elf(),
        ),
        FixtureEntry::regular(
            "release-1.0.0/conf/config.toml",
            0o666, // E1005 全局可写
            b"version = \"1.0.0\"\n".to_vec(),
        ),
        // E1003 绝对符号链接目标
        FixtureEntry::symlink("release-1.0.0/lib/passwd", "/etc/passwd"),
        // E1003 相对目标穿越包根
        FixtureEntry::symlink("release-1.0.0/lib/escape", "../../../host"),
        // E1003 硬链接目标逃逸
        FixtureEntry::hardlink("release-1.0.0/bin/hostlink", "../../../etc/hosts"),
        // E1004 重复路径（规范化后与 config.toml 相同）
        FixtureEntry::regular(
            "release-1.0.0/./conf/config.toml",
            0o644,
            b"duplicate\n".to_vec(),
        ),
        // E1005 目录无执行位
        FixtureEntry::directory("release-1.0.0/noxdir/", 0o644),
    ];
    build_tar(&entries)
}

/// 修复后重新上传的 1.0.1 包：移除坏成员、修正权限，保留同名核心成员并更新内容。
pub fn fixed_tar() -> Vec<u8> {
    let entries = vec![
        FixtureEntry::directory("release-1.0.1/", 0o755),
        FixtureEntry::directory("release-1.0.1/bin/", 0o755),
        FixtureEntry::directory("release-1.0.1/lib/", 0o755),
        FixtureEntry::directory("release-1.0.1/conf/", 0o755),
        FixtureEntry::regular("release-1.0.1/bin/app", 0o755, minimal_elf()),
        FixtureEntry::regular(
            "release-1.0.1/conf/config.toml",
            0o644,
            b"version = \"1.0.1\"\n".to_vec(),
        ),
        FixtureEntry::regular(
            "release-1.0.1/CHANGELOG.md",
            0o644,
            b"# 1.0.1\n- fixed package structure\n".to_vec(),
        ),
        FixtureEntry::symlink("release-1.0.1/lib/libapp.so", "../bin/app"),
    ];
    build_tar(&entries)
}

/// 截断的损坏包：仅保留一个完整头加部分数据，触发 E2001。
pub fn truncated_tar() -> Vec<u8> {
    let entries = vec![FixtureEntry::regular(
        "release-1.0.0/short.txt",
        0o644,
        vec![0u8; 2000],
    )];
    let mut bytes = build_tar(&entries);
    bytes.truncate(BLOCK + 100);
    bytes
}

/// 部分修复包：沿用 1.0.0 目录，修正部分问题但保留一个绝对链接与重复成员，
/// 用于验证重新上传对比中的 modified 与 unresolved_findings。
pub fn partial_fix_tar() -> Vec<u8> {
    let entries = vec![
        FixtureEntry::directory("release-1.0.0/", 0o755),
        FixtureEntry::directory("release-1.0.0/bin/", 0o755),
        FixtureEntry::directory("release-1.0.0/lib/", 0o755),
        FixtureEntry::directory("release-1.0.0/conf/", 0o755),
        FixtureEntry::regular("release-1.0.0/bin/app", 0o755, minimal_elf()),
        FixtureEntry::regular(
            "release-1.0.0/conf/config.toml",
            0o644,
            b"version = \"1.0.0-hotfix\"\n".to_vec(),
        ),
        // 仍然存在的绝对链接：应在 diff 中作为 unresolved 出现
        FixtureEntry::symlink("release-1.0.0/lib/passwd", "/etc/passwd"),
        // 仍然重复的路径
        FixtureEntry::regular(
            "release-1.0.0/./conf/config.toml",
            0o644,
            b"duplicate hotfix\n".to_vec(),
        ),
        FixtureEntry::symlink("release-1.0.0/lib/libapp.so", "../bin/app"),
    ];
    build_tar(&entries)
}

/// 结束标记后追加脏数据，触发 E2001。
pub fn trailing_garbage_tar() -> Vec<u8> {
    let mut bytes = good_tar();
    let mut garbage = [0u8; BLOCK];
    garbage[0] = b'X';
    bytes.extend_from_slice(&garbage);
    bytes
}

/// 含 GNU 长路径与 PAX 超长路径成员的包，用于验证扩展头解析。
pub fn longname_tar() -> Vec<u8> {
    let long_dir = "release-1.0.0/".to_owned() + &"nested".repeat(20) + "/";
    let gnu_path = long_dir.clone() + "long-file-name.txt";
    let pax_path = "release-1.0.0/".to_owned() + &"very-long-segment".repeat(25) + ".dat";
    let entries = vec![
        FixtureEntry::directory("release-1.0.0/", 0o755),
        FixtureEntry::regular(&gnu_path, 0o644, b"gnu long name\n".to_vec()),
        FixtureEntry::regular(&pax_path, 0o644, b"pax long name\n".to_vec()),
    ];
    build_tar(&entries)
}
