//! Core cryptographic primitives and structured execution traces for CryptoGO.

use serde::{Deserialize, Serialize};

/// Result of a simple repeating-key XOR operation used to verify the core/WASM pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XorPreview {
    pub input_hex: String,
    pub key_hex: String,
    pub output_hex: String,
    pub input_len: usize,
}

/// Encodes a byte slice as lowercase hexadecimal.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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
    fn hex_encoding_works() {
        assert_eq!(bytes_to_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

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
