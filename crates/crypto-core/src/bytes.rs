//! Byte, hexadecimal, and bit-manipulation helpers shared across protocols.

use core::fmt;

/// Error returned when decoding an invalid hexadecimal string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexError {
    OddLength(usize),
    InvalidChar { index: usize, ch: char },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexError::OddLength(len) => {
                write!(f, "hex input must have an even number of digits (got {len})")
            }
            HexError::InvalidChar { index, ch } => {
                write!(f, "invalid hex character '{ch}' at position {index}")
            }
        }
    }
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

/// Decodes a hexadecimal string into raw bytes, ignoring whitespace, underscores,
/// and an optional leading `0x` / `0X` prefix.
pub fn hex_to_bytes(input: &str) -> Result<Vec<u8>, HexError> {
    let trimmed = input.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    let mut digits = Vec::with_capacity(body.len());
    for (idx, ch) in body.char_indices() {
        if ch.is_ascii_whitespace() || ch == '_' {
            continue;
        }
        match ch.to_digit(16) {
            Some(val) => digits.push(val as u8),
            None => return Err(HexError::InvalidChar { index: idx, ch }),
        }
    }

    if digits.len() % 2 != 0 {
        return Err(HexError::OddLength(digits.len()));
    }

    Ok(digits
        .chunks_exact(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect())
}

/// Returns a copy of `bytes` with a single bit inverted using big-endian bit numbering
/// within each byte (`bit_index = 0` is the MSB `0x80` of `bytes[0]`).
/// If `bit_index` is out of range, returns `bytes` unchanged.
pub fn flip_bit(bytes: &[u8], bit_index: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let byte_idx = bit_index / 8;
    if byte_idx < out.len() {
        let mask = 1u8 << (7 - (bit_index % 8));
        out[byte_idx] ^= mask;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_formatting() {
        let raw = [0x00, 0x0f, 0xa5, 0xff];
        let hex = bytes_to_hex(&raw);
        assert_eq!(hex, "000fa5ff");
        assert_eq!(hex_to_bytes("0x00 0f_A5 FF").unwrap(), raw);
    }

    #[test]
    fn hex_rejects_odd_and_invalid_inputs() {
        assert_eq!(hex_to_bytes("abc"), Err(HexError::OddLength(3)));
        assert!(matches!(
            hex_to_bytes("0g"),
            Err(HexError::InvalidChar { index: 1, ch: 'g' })
        ));
    }

    #[test]
    fn flip_bit_uses_msb_first_numbering() {
        assert_eq!(flip_bit(&[0b0000_0000], 0), vec![0b1000_0000]);
        assert_eq!(flip_bit(&[0b0000_0000], 7), vec![0b0000_0001]);
        assert_eq!(flip_bit(&[0x61, 0x62], 8), vec![0x61, 0xe2]);
    }
}
