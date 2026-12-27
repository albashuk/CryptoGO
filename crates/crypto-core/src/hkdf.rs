//! IETF RFC 5869 HKDF-SHA-256 (HMAC-based Extract-and-Expand Key Derivation Function).
//!
//! HKDF separates key derivation into two cryptographic stages:
//! 1. **HKDF-Extract** (RFC 5869 §2.2):
//!    `PRK = HMAC-SHA256(salt, IKM)`
//!    Concentrates raw, potentially non-uniform input keying material (`IKM`) into a
//!    fixed 32-byte pseudorandom key (`PRK`). If `salt` is empty, it defaults to 32 zero bytes.
//! 2. **HKDF-Expand** (RFC 5869 §2.3):
//!    `T(0) = ""`
//!    `T(i) = HMAC-SHA256(PRK, T(i-1) ‖ info ‖ byte(i))` for `i = 1..N`, where `N = ceil(L / 32)`
//!    `OKM = (T(1) ‖ T(2) ‖ ... ‖ T(N))[0..L]`

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bytes::bytes_to_hex;
use crate::hmac::{hmac_sha256, OUTPUT_SIZE};

/// Underlying hash output length `HashLen` in bytes (`32` for SHA-256).
pub const HASH_LEN: usize = OUTPUT_SIZE;

/// Maximum allowable OKM length (`255 × HashLen = 8160` bytes, RFC 5869 §2.3).
pub const MAX_OKM_LEN: usize = 255 * HASH_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HkdfError {
    OutputTooLong { requested: usize, max: usize },
}

impl fmt::Display for HkdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HkdfError::OutputTooLong { requested, max } => {
                write!(
                    f,
                    "requested OKM length {requested} exceeds RFC 5869 maximum of {max} bytes (255 × 32)"
                )
            }
        }
    }
}

impl std::error::Error for HkdfError {}

/// Step 1: `HKDF-Extract(salt, IKM) -> PRK` (RFC 5869 §2.2).
///
/// If `salt` is empty, substitutes a string of `HashLen` (32) zero bytes.
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    let default_salt = [0u8; HASH_LEN];
    let effective_salt = if salt.is_empty() {
        &default_salt[..]
    } else {
        salt
    };
    hmac_sha256(effective_salt, ikm)
}

/// Step 2: `HKDF-Expand(PRK, info, L) -> OKM` (RFC 5869 §2.3).
pub fn expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, HkdfError> {
    if length > MAX_OKM_LEN {
        return Err(HkdfError::OutputTooLong {
            requested: length,
            max: MAX_OKM_LEN,
        });
    }
    if length == 0 {
        return Ok(Vec::new());
    }

    let n = length.div_ceil(HASH_LEN);
    let mut okm = Vec::with_capacity(n * HASH_LEN);
    let mut prev: Vec<u8> = Vec::new();

    for counter in 1..=n {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter as u8);

        let block = hmac_sha256(prk, &msg);
        okm.extend_from_slice(&block);
        prev = block.to_vec();
    }

    okm.truncate(length);
    Ok(okm)
}

/// Convenience wrapper executing `HKDF-Extract` followed by `HKDF-Expand`.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, HkdfError> {
    let prk = extract(salt, ikm);
    expand(&prk, info, length)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HkdfExpandBlockTrace {
    pub counter: u8,
    pub prev_block_bytes: Vec<u8>,
    pub prev_block_hex: String,
    pub hmac_input_bytes: Vec<u8>,
    pub hmac_input_hex: String,
    pub output_block_bytes: Vec<u8>,
    pub output_block_hex: String,
    /// Number of bytes contributed from this block to the final truncated OKM (`1..=32`).
    pub used_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HkdfSha256Trace {
    pub salt_provided_bytes: Vec<u8>,
    pub salt_provided_hex: String,
    pub salt_was_empty: bool,
    pub effective_salt_bytes: Vec<u8>,
    pub effective_salt_hex: String,
    pub ikm_bytes: Vec<u8>,
    pub ikm_hex: String,
    pub info_bytes: Vec<u8>,
    pub info_hex: String,
    pub prk_bytes: Vec<u8>,
    pub prk_hex: String,
    pub requested_len: usize,
    pub block_count: usize,
    pub blocks: Vec<HkdfExpandBlockTrace>,
    pub okm_bytes: Vec<u8>,
    pub okm_hex: String,
}

/// Executes `HKDF-SHA256` and captures Extract + every Expand iteration `T(1)..T(N)`
/// for interactive visualization and live drill-down into `HMAC-SHA256`.
pub fn trace(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<HkdfSha256Trace, HkdfError> {
    if length > MAX_OKM_LEN {
        return Err(HkdfError::OutputTooLong {
            requested: length,
            max: MAX_OKM_LEN,
        });
    }

    let salt_was_empty = salt.is_empty();
    let effective_salt = if salt_was_empty {
        vec![0u8; HASH_LEN]
    } else {
        salt.to_vec()
    };

    let prk = hmac_sha256(&effective_salt, ikm);
    let block_count = if length == 0 {
        0
    } else {
        length.div_ceil(HASH_LEN)
    };

    let mut blocks = Vec::with_capacity(block_count);
    let mut okm = Vec::with_capacity(length);
    let mut prev_block: Vec<u8> = Vec::new();

    for i in 1..=block_count {
        let counter = i as u8;
        let mut hmac_input = Vec::with_capacity(prev_block.len() + info.len() + 1);
        hmac_input.extend_from_slice(&prev_block);
        hmac_input.extend_from_slice(info);
        hmac_input.push(counter);

        let t_i = hmac_sha256(&prk, &hmac_input);
        let remaining = length.saturating_sub(okm.len());
        let used_bytes = remaining.min(HASH_LEN);
        okm.extend_from_slice(&t_i[..used_bytes]);

        blocks.push(HkdfExpandBlockTrace {
            counter,
            prev_block_hex: bytes_to_hex(&prev_block),
            prev_block_bytes: prev_block,
            hmac_input_hex: bytes_to_hex(&hmac_input),
            hmac_input_bytes: hmac_input,
            output_block_bytes: t_i.to_vec(),
            output_block_hex: bytes_to_hex(&t_i),
            used_bytes,
        });

        prev_block = t_i.to_vec();
    }

    Ok(HkdfSha256Trace {
        salt_provided_bytes: salt.to_vec(),
        salt_provided_hex: bytes_to_hex(salt),
        salt_was_empty,
        effective_salt_hex: bytes_to_hex(&effective_salt),
        effective_salt_bytes: effective_salt,
        ikm_bytes: ikm.to_vec(),
        ikm_hex: bytes_to_hex(ikm),
        info_bytes: info.to_vec(),
        info_hex: bytes_to_hex(info),
        prk_bytes: prk.to_vec(),
        prk_hex: bytes_to_hex(&prk),
        requested_len: length,
        block_count,
        blocks,
        okm_hex: bytes_to_hex(&okm),
        okm_bytes: okm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::hex_to_bytes;

    #[derive(Deserialize)]
    struct VectorFile {
        vectors: Vec<TestVector>,
    }

    #[derive(Deserialize)]
    struct TestVector {
        name: String,
        ikm_hex: String,
        salt_hex: String,
        info_hex: String,
        length: usize,
        expected_prk_hex: String,
        expected_okm_hex: String,
    }

    #[test]
    fn matches_official_rfc_5869_vectors() {
        let raw_json = include_str!("../../../test-vectors/hkdf.json");
        let suite: VectorFile = serde_json::from_str(raw_json).expect("valid hkdf.json");
        assert!(!suite.vectors.is_empty());

        for vec in suite.vectors {
            let ikm = hex_to_bytes(&vec.ikm_hex).expect("valid ikm_hex");
            let salt = hex_to_bytes(&vec.salt_hex).expect("valid salt_hex");
            let info = hex_to_bytes(&vec.info_hex).expect("valid info_hex");

            let prk = extract(&salt, &ikm);
            assert_eq!(
                bytes_to_hex(&prk),
                vec.expected_prk_hex,
                "extract() PRK mismatch on {}",
                vec.name
            );

            let okm = hkdf_sha256(&salt, &ikm, &info, vec.length).expect("valid length");
            assert_eq!(
                bytes_to_hex(&okm),
                vec.expected_okm_hex,
                "hkdf_sha256() OKM mismatch on {}",
                vec.name
            );

            let traced = trace(&salt, &ikm, &info, vec.length).expect("valid trace");
            assert_eq!(
                traced.prk_hex, vec.expected_prk_hex,
                "trace() PRK mismatch on {}",
                vec.name
            );
            assert_eq!(
                traced.okm_hex, vec.expected_okm_hex,
                "trace() OKM mismatch on {}",
                vec.name
            );
            assert_eq!(traced.okm_bytes.len(), vec.length);
        }
    }

    #[test]
    fn enforces_max_okm_length_and_zero_length() {
        let zero = trace(b"salt", b"ikm", b"info", 0).expect("zero len allowed");
        assert_eq!(zero.block_count, 0);
        assert!(zero.blocks.is_empty());
        assert!(zero.okm_bytes.is_empty());

        let max = hkdf_sha256(b"salt", b"ikm", b"info", MAX_OKM_LEN).expect("max len allowed");
        assert_eq!(max.len(), MAX_OKM_LEN);

        let err = trace(b"salt", b"ikm", b"info", MAX_OKM_LEN + 1).unwrap_err();
        assert_eq!(
            err,
            HkdfError::OutputTooLong {
                requested: MAX_OKM_LEN + 1,
                max: MAX_OKM_LEN,
            }
        );
    }

    #[test]
    fn empty_salt_uses_32_zero_bytes() {
        let tr = trace(b"", b"secret", b"ctx", 32).expect("valid trace");
        assert!(tr.salt_was_empty);
        assert_eq!(tr.effective_salt_bytes, vec![0u8; 32]);
        assert_eq!(tr.block_count, 1);
        assert_eq!(tr.blocks[0].counter, 1);
        assert!(tr.blocks[0].prev_block_bytes.is_empty());
        assert_eq!(tr.blocks[0].used_bytes, 32);
    }
}
