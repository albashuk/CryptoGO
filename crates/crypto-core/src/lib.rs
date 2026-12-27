//! Core cryptographic primitives and structured execution traces for CryptoGO.

pub mod bytes;
pub mod hkdf;
pub mod hmac;
pub mod sha256;

use serde::{Deserialize, Serialize};

pub use bytes::{bytes_to_hex, flip_bit, hex_to_bytes, HexError};

/// Result of a simple repeating-key XOR operation used to verify the core/WASM pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XorPreview {
    pub input_hex: String,
    pub key_hex: String,
    pub output_hex: String,
    pub input_len: usize,
}

/// Applies repeating-key XOR to `input` using `key`.
/// If `key` is empty, returns `input` unchanged.
pub fn xor_repeating(input: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return input.to_vec();
    }
    input
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

/// Computes a structured XOR preview for interactive smoke testing.
pub fn xor_preview(input: &[u8], key: &[u8]) -> XorPreview {
    let output = xor_repeating(input, key);
    XorPreview {
        input_hex: bytes_to_hex(input),
        key_hex: bytes_to_hex(key),
        output_hex: bytes_to_hex(&output),
        input_len: input.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_is_self_inverse() {
        let msg = b"Hello, CryptoGO!";
        let key = b"key";
        let cipher = xor_repeating(msg, key);
        assert_ne!(cipher, msg);
        assert_eq!(xor_repeating(&cipher, key), msg);
    }

    #[test]
    fn xor_with_empty_key_is_identity() {
        let msg = b"abc";
        assert_eq!(xor_repeating(msg, b""), msg);
    }

    #[test]
    fn xor_preview_formats_expected_hex() {
        let preview = xor_preview(b"A", &[0x01]);
        assert_eq!(preview.input_hex, "41");
        assert_eq!(preview.key_hex, "01");
        assert_eq!(preview.output_hex, "40");
        assert_eq!(preview.input_len, 1);
    }
}
