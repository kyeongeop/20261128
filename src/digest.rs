//! SHA-256 helpers and digest normalization.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex_encode(Sha256::digest(bytes).as_ref())
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_encode(hasher.finalize().as_ref()))
}

/// Accepts `sha256:<hex>`, `sha256-<hex>`, or bare hex, in either case.
pub fn normalize_sha256(value: &str) -> Option<String> {
    let trimmed = value.trim().to_ascii_lowercase();
    let bare = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("sha256-"))
        .unwrap_or(&trimmed);
    if bare.len() == 64 && bare.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(bare.to_owned())
    } else {
        None
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{normalize_sha256, sha256_bytes};

    #[test]
    fn normalizes_common_sha256_spellings() {
        let hex = "ab".repeat(32);
        assert_eq!(normalize_sha256(&hex), Some(hex.clone()));
        assert_eq!(
            normalize_sha256(&format!("SHA256:{hex}")),
            Some(hex.clone())
        );
        assert_eq!(normalize_sha256(&format!("sha256-{hex}")), Some(hex));
        assert_eq!(normalize_sha256("sha256:not-hex"), None);
    }

    #[test]
    fn hashes_empty_input() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
