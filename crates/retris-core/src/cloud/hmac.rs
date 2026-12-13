//! Pure-Rust RFC 2104 HMAC-SHA256 request signing (TASK-023).

use crate::vuln::sha256::{sha256_bytes, sha256_hex};
use crate::{Error, ErrorKind, Result};

const BLOCK_SIZE: usize = 64;

/// Compute raw 32-byte RFC 2104 HMAC-SHA256 digest.
pub fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

/// Build canonical signing payload matching `@retris-cloud/contracts`.
pub fn canonical_sign_payload(
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    raw_body: &[u8],
) -> String {
    let body_hash = sha256_hex(raw_body);
    format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        timestamp,
        nonce,
        body_hash
    )
}

/// Decode a 64-char hex secret into 32 bytes and sign the canonical request payload.
pub fn sign_request_hmac(
    secret_hex: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<String> {
    if nonce.len() < 8 || nonce.len() > 128 {
        return Err(Error::new(
            ErrorKind::Usage,
            "nonce length must be between 8 and 128 characters",
        ));
    }
    let key = decode_hex_32(secret_hex)?;
    let canonical = canonical_sign_payload(method, path, timestamp, nonce, raw_body);
    let mac = hmac_sha256_bytes(&key, canonical.as_bytes());
    Ok(to_lower_hex(&mac))
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(
            ErrorKind::Usage,
            "secret_hex must be 64 hexadecimal characters",
        ));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[idx * 2])?;
        let lo = hex_val(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::new(ErrorKind::Usage, "invalid hex digit")),
    }
}

pub(crate) fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_test_case_1() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256_bytes(&key, b"Hi There");
        assert_eq!(
            to_lower_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn rfc4231_test_case_2_jefe() {
        let mac = hmac_sha256_bytes(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_lower_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rejects_invalid_secret_and_nonce() {
        assert!(
            sign_request_hmac("abc", "POST", "/v1/ingest/batch", 100, "nonce-1234", b"{}").is_err()
        );
        let valid_secret = "b".repeat(64);
        assert!(sign_request_hmac(
            &valid_secret,
            "POST",
            "/v1/ingest/batch",
            100,
            "short",
            b"{}"
        )
        .is_err());
        let sig = sign_request_hmac(
            &valid_secret,
            "POST",
            "/v1/ingest/batch",
            100,
            "nonce-12345678",
            b"{}",
        )
        .expect("valid signature");
        assert_eq!(sig.len(), 64);
    }
}
