//! IETF RFC 2104 / RFC 4231 HMAC-SHA-256 implementation and execution tracer.
//!
//! `HMAC-SHA256(K, m)` computes a 256-bit message authentication code in four stages:
//! 1. **Key Normalization** (RFC 2104 §2): derive a block-sized key `K'` (64 bytes).
//!    - If `|K| > 64`: hash `K` with `SHA-256` (32 bytes), then right-pad with 32 `0x00` bytes.
//!    - If `|K| ≤ 64`: right-pad `K` with `64 − |K|` `0x00` bytes.
//! 2. **Inner & Outer Key Pads** (RFC 2104 §2): XOR `K'` with `ipad` (`0x36` × 64) and
//!    `opad` (`0x5c` × 64) to produce two domain-separated 64-byte keys.
//! 3. **Inner Hash Pass**: `inner = SHA-256((K' ⊕ ipad) ‖ m)`.
//! 4. **Outer Hash Pass**: `MAC = SHA-256((K' ⊕ opad) ‖ inner)`.

use serde::{Deserialize, Serialize};

use crate::bytes::bytes_to_hex;
use crate::sha256::sha256;

/// SHA-256 compression block size `B` in bytes (512 bits).
pub const BLOCK_SIZE: usize = 64;

/// SHA-256 output digest size `L` in bytes (256 bits).
pub const OUTPUT_SIZE: usize = 32;

/// Inner padding byte `ipad` (`0x36` = `00110110₂`), repeated `B` times (RFC 2104 §2).
pub const IPAD_BYTE: u8 = 0x36;

/// Outer padding byte `opad` (`0x5c` = `01011100₂`), repeated `B` times (RFC 2104 §2).
pub const OPAD_BYTE: u8 = 0x5c;

/// Normalizes an arbitrary-length secret key `K` into the 64-byte block-sized key `K'`.
pub fn normalize_key(key: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        normalized[..OUTPUT_SIZE].copy_from_slice(&hashed);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    normalized
}

/// Computes `HMAC-SHA256(key, message)` according to RFC 2104 §2.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; OUTPUT_SIZE] {
    let k_prime = normalize_key(key);

    let mut ipad_key = [0u8; BLOCK_SIZE];
    let mut opad_key = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad_key[i] = k_prime[i] ^ IPAD_BYTE;
        opad_key[i] = k_prime[i] ^ OPAD_BYTE;
    }

    // Inner pass: SHA-256((K' ⊕ ipad) ‖ message)
    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&ipad_key);
    inner_input.extend_from_slice(message);
    let inner_hash = sha256(&inner_input);

    // Outer pass: SHA-256((K' ⊕ opad) ‖ inner_hash)
    let mut outer_input = [0u8; BLOCK_SIZE + OUTPUT_SIZE];
    outer_input[..BLOCK_SIZE].copy_from_slice(&opad_key);
    outer_input[BLOCK_SIZE..].copy_from_slice(&inner_hash);
    sha256(&outer_input)
}

/// Verifies an `HMAC-SHA256` tag in constant time to prevent timing side-channel leaks.
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], candidate_tag: &[u8; OUTPUT_SIZE]) -> bool {
    let computed = hmac_sha256(key, message);
    let mut diff = 0u8;
    for i in 0..OUTPUT_SIZE {
        diff |= computed[i] ^ candidate_tag[i];
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmacKeyTrace {
    pub original_key_bytes: Vec<u8>,
    pub original_key_hex: String,
    pub original_key_len: usize,
    pub was_hashed: bool,
    pub hashed_key_bytes: Option<Vec<u8>>,
    pub hashed_key_hex: Option<String>,
    pub zero_pad_bytes: usize,
    pub normalized_key_bytes: Vec<u8>,
    pub normalized_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmacSha256Trace {
    pub key_step: HmacKeyTrace,
    pub ipad_key_bytes: Vec<u8>,
    pub ipad_key_hex: String,
    pub opad_key_bytes: Vec<u8>,
    pub opad_key_hex: String,
    pub message_bytes: Vec<u8>,
    pub message_hex: String,
    pub inner_input_bytes: Vec<u8>,
    pub inner_input_hex: String,
    pub inner_hash_bytes: Vec<u8>,
    pub inner_hash_hex: String,
    pub outer_input_bytes: Vec<u8>,
    pub outer_input_hex: String,
    pub mac_bytes: Vec<u8>,
    pub mac_hex: String,
    /// Naive `SHA-256(K ‖ m)` digest for educational contrast against length-extension attacks.
    pub naive_prefix_mac_hex: String,
}

/// Executes `HMAC-SHA256` and captures every intermediate byte buffer for visualization
/// and live drill-down into `SHA-256`.
pub fn trace(key: &[u8], message: &[u8]) -> HmacSha256Trace {
    let was_hashed = key.len() > BLOCK_SIZE;
    let mut normalized = [0u8; BLOCK_SIZE];
    let (hashed_key_bytes, hashed_key_hex, zero_pad_bytes) = if was_hashed {
        let hashed = sha256(key);
        normalized[..OUTPUT_SIZE].copy_from_slice(&hashed);
        (
            Some(hashed.to_vec()),
            Some(bytes_to_hex(&hashed)),
            BLOCK_SIZE - OUTPUT_SIZE,
        )
    } else {
        normalized[..key.len()].copy_from_slice(key);
        (None, None, BLOCK_SIZE - key.len())
    };

    let key_step = HmacKeyTrace {
        original_key_bytes: key.to_vec(),
        original_key_hex: bytes_to_hex(key),
        original_key_len: key.len(),
        was_hashed,
        hashed_key_bytes,
        hashed_key_hex,
        zero_pad_bytes,
        normalized_key_bytes: normalized.to_vec(),
        normalized_key_hex: bytes_to_hex(&normalized),
    };

    let mut ipad_key = [0u8; BLOCK_SIZE];
    let mut opad_key = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad_key[i] = normalized[i] ^ IPAD_BYTE;
        opad_key[i] = normalized[i] ^ OPAD_BYTE;
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner_input.extend_from_slice(&ipad_key);
    inner_input.extend_from_slice(message);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + OUTPUT_SIZE);
    outer_input.extend_from_slice(&opad_key);
    outer_input.extend_from_slice(&inner_hash);
    let mac = sha256(&outer_input);

    let mut naive_input = Vec::with_capacity(key.len() + message.len());
    naive_input.extend_from_slice(key);
    naive_input.extend_from_slice(message);
    let naive_prefix_mac = sha256(&naive_input);

    HmacSha256Trace {
        key_step,
        ipad_key_bytes: ipad_key.to_vec(),
        ipad_key_hex: bytes_to_hex(&ipad_key),
        opad_key_bytes: opad_key.to_vec(),
        opad_key_hex: bytes_to_hex(&opad_key),
        message_bytes: message.to_vec(),
        message_hex: bytes_to_hex(message),
        inner_input_bytes: inner_input.clone(),
        inner_input_hex: bytes_to_hex(&inner_input),
        inner_hash_bytes: inner_hash.to_vec(),
        inner_hash_hex: bytes_to_hex(&inner_hash),
        outer_input_bytes: outer_input.clone(),
        outer_input_hex: bytes_to_hex(&outer_input),
        mac_bytes: mac.to_vec(),
        mac_hex: bytes_to_hex(&mac),
        naive_prefix_mac_hex: bytes_to_hex(&naive_prefix_mac),
    }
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
        key_utf8: Option<String>,
        key_hex: String,
        message_utf8: Option<String>,
        message_hex: String,
        expected_hex: String,
    }

    #[test]
    fn matches_official_rfc_4231_vectors() {
        let raw_json = include_str!("../../../test-vectors/hmac.json");
        let suite: VectorFile = serde_json::from_str(raw_json).expect("valid hmac.json");
        assert!(!suite.vectors.is_empty());

        for vec in suite.vectors {
            let key = hex_to_bytes(&vec.key_hex).expect("valid key_hex");
            let msg = hex_to_bytes(&vec.message_hex).expect("valid message_hex");
            if let Some(utf8) = &vec.key_utf8 {
                assert_eq!(utf8.as_bytes(), key.as_slice(), "key utf8 on {}", vec.name);
            }
            if let Some(utf8) = &vec.message_utf8 {
                assert_eq!(
                    utf8.as_bytes(),
                    msg.as_slice(),
                    "message utf8 on {}",
                    vec.name
                );
            }

            let direct = hmac_sha256(&key, &msg);
            assert_eq!(
                bytes_to_hex(&direct),
                vec.expected_hex,
                "hmac_sha256() mismatch on {}",
                vec.name
            );
            assert!(verify_hmac_sha256(&key, &msg, &direct));

            let traced = trace(&key, &msg);
            assert_eq!(
                traced.mac_hex, vec.expected_hex,
                "trace() mismatch on {}",
                vec.name
            );
        }
    }

    #[test]
    fn key_length_64_vs_65_boundary_hashing() {
        let key_64 = [0x42u8; 64];
        let tr64 = trace(&key_64, b"boundary");
        assert!(!tr64.key_step.was_hashed);
        assert!(tr64.key_step.hashed_key_bytes.is_none());
        assert_eq!(tr64.key_step.zero_pad_bytes, 0);
        assert_eq!(tr64.key_step.normalized_key_bytes, key_64);

        let key_65 = [0x42u8; 65];
        let tr65 = trace(&key_65, b"boundary");
        assert!(tr65.key_step.was_hashed);
        assert!(tr65.key_step.hashed_key_bytes.is_some());
        assert_eq!(tr65.key_step.zero_pad_bytes, 32);
        assert_eq!(tr65.outer_input_bytes.len(), 96);
    }

    #[test]
    fn verify_rejects_single_bit_tampering() {
        let key = b"secret-key";
        let msg = b"transfer=100";
        let mut tag = hmac_sha256(key, msg);
        assert!(verify_hmac_sha256(key, msg, &tag));
        tag[31] ^= 0x01;
        assert!(!verify_hmac_sha256(key, msg, &tag));
    }
}
