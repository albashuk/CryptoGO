//! NIST FIPS 180-4 SHA-256 implementation and step-by-step execution tracer.
//!
//! SHA-256 processes an arbitrary byte string in four stages:
//! 1. **Padding** (§5.1.1): append a `1` bit (`0x80`), zero bytes, and the 64-bit
//!    big-endian bit length so the total length is a multiple of 512 bits (64 bytes).
//! 2. **Message Schedule** (§6.2.2 step 1): expand each 16-word (512-bit) message block
//!    into 64 32-bit words `W[0..64]` using `small_sigma0` (`σ₀`) and `small_sigma1` (`σ₁`).
//! 3. **Compression** (§6.2.2 steps 2–3): update working variables `a..h` across 64 rounds
//!    using `big_sigma0` (`Σ₀`), `big_sigma1` (`Σ₁`), `ch` (`Ch`), `maj` (`Maj`), and `K[t]`.
//! 4. **Davies-Meyer Feed-Forward** (§6.2.2 step 4): add `[a..h]` modulo `2³²` back into
//!    the previous hash state `H[0..8]`.

use serde::{Deserialize, Serialize};

use crate::bytes::bytes_to_hex;

/// Initial hash state `H⁽⁰⁾`: first 32 bits of the fractional parts of the square roots
/// of the first 8 primes (`2, 3, 5, 7, 11, 13, 17, 19`).
pub const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Round constants `K[0..64]`: first 32 bits of the fractional parts of the cube roots
/// of the first 64 primes (`2..311`).
pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Bitwise "Choose" function `Ch(x, y, z)`: each bit of `x` selects the corresponding
/// bit from `y` (when `x_i == 1`) or from `z` (when `x_i == 0`).
#[inline]
pub const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

/// Bitwise "Majority" function `Maj(x, y, z)`: each output bit equals the majority vote
/// (`≥ 2` ones) among the corresponding bits of `x`, `y`, and `z`.
#[inline]
pub const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

/// Upper-case `Σ₀(x) = ROTR²(x) ⊕ ROTR¹³(x) ⊕ ROTR²²(x)` applied to state register `a`.
#[inline]
pub const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

/// Upper-case `Σ₁(x) = ROTR⁶(x) ⊕ ROTR¹¹(x) ⊕ ROTR²⁵(x)` applied to state register `e`.
#[inline]
pub const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

/// Lower-case `σ₀(x) = ROTR⁷(x) ⊕ ROTR¹⁸(x) ⊕ SHR³(x)` used in message schedule expansion.
#[inline]
pub const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

/// Lower-case `σ₁(x) = ROTR¹⁷(x) ⊕ ROTR¹⁹(x) ⊕ SHR¹⁰(x)` used in message schedule expansion.
#[inline]
pub const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Pads `message` according to FIPS 180-4 §5.1.1 so its length is a multiple of 64 bytes.
pub fn pad_message(message: &[u8]) -> Vec<u8> {
    let bit_len = (message.len() as u64) * 8;
    // Append 0x80, then pad with 0x00 until length ≡ 56 (mod 64), then 8-byte BE bit_len.
    let rem = (message.len() + 1) % 64;
    let zero_bytes = if rem <= 56 { 56 - rem } else { 64 + 56 - rem };

    let mut padded = Vec::with_capacity(message.len() + 1 + zero_bytes + 8);
    padded.extend_from_slice(message);
    padded.push(0x80);
    padded.resize(padded.len() + zero_bytes, 0x00);
    padded.extend_from_slice(&bit_len.to_be_bytes());
    padded
}

/// Expands a 64-byte (512-bit) padded block into 64 32-bit schedule words `W[0..64]`.
pub fn expand_message_schedule(block: &[u8; 64]) -> [u32; 64] {
    let mut w = [0u32; 64];
    for t in 0..16 {
        let offset = t * 4;
        w[t] = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for t in 16..64 {
        w[t] = small_sigma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(small_sigma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    w
}

/// Compresses a single 512-bit block into `state` in place (FIPS 180-4 §6.2.2).
pub fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let w = expand_message_schedule(block);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for t in 0..64 {
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let next = [a, b, c, d, e, f, g, h];
    for i in 0..8 {
        state[i] = state[i].wrapping_add(next[i]);
    }
}

/// Computes the 32-byte (256-bit) SHA-256 digest of `message`.
pub fn sha256(message: &[u8]) -> [u8; 32] {
    let padded = pad_message(message);
    let mut state = H0;

    for chunk in padded.chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        compress_block(&mut state, block);
    }

    let mut digest = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

// ---------------------------------------------------------------------------
// Structured Execution Trace for Interactive Visualization & Bit-Flip Diffing
// ---------------------------------------------------------------------------

/// Metadata and byte layout of the FIPS 180-4 padding stage.
/// Note: avoids `u64` fields so `serde-wasm-bindgen` maps all numbers to standard JS `number`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256PaddingTrace {
    pub message_len: usize,
    pub message_bit_len: usize,
    pub zero_pad_bytes: usize,
    pub total_padded_bytes: usize,
    pub block_count: usize,
    pub length_field_hex: String,
    pub padded_bytes: Vec<u8>,
}

/// Detailed view of a single message schedule word `W[t]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleWordTrace {
    pub index: usize,
    pub word: u32,
    /// Populated for `t >= 16`: `W[t - 16]`.
    pub w_t_16: Option<u32>,
    /// Populated for `t >= 16`: `W[t - 15]`.
    pub w_t_15: Option<u32>,
    /// Populated for `t >= 16`: `σ₀(W[t - 15])`.
    pub sigma0: Option<u32>,
    /// Populated for `t >= 16`: `W[t - 7]`.
    pub w_t_7: Option<u32>,
    /// Populated for `t >= 16`: `W[t - 2]`.
    pub w_t_2: Option<u32>,
    /// Populated for `t >= 16`: `σ₁(W[t - 2])`.
    pub sigma1: Option<u32>,
}

/// Snapshot of a single compression round (`t = 0..64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256RoundTrace {
    pub round: usize,
    pub input_state: [u32; 8],
    pub w: u32,
    pub k: u32,
    pub sigma1_e: u32,
    pub ch_efg: u32,
    pub t1: u32,
    pub sigma0_a: u32,
    pub maj_abc: u32,
    pub t2: u32,
    pub output_state: [u32; 8],
}

/// Full execution trace of one 512-bit message block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256BlockTrace {
    pub block_index: usize,
    pub block_bytes: Vec<u8>,
    pub initial_state: [u32; 8],
    pub schedule: Vec<ScheduleWordTrace>,
    pub rounds: Vec<Sha256RoundTrace>,
    pub compressed_state: [u32; 8],
    pub output_state: [u32; 8],
}

/// Complete deterministic SHA-256 execution trace across all stages and blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256Trace {
    pub padding: Sha256PaddingTrace,
    pub blocks: Vec<Sha256BlockTrace>,
    pub digest_words: [u32; 8],
    pub digest_bytes: Vec<u8>,
    pub digest_hex: String,
}

/// Executes SHA-256 on `message` while recording all intermediate stages for inspection.
pub fn trace(message: &[u8]) -> Sha256Trace {
    let padded = pad_message(message);
    let zero_pad_bytes = padded.len() - message.len() - 1 - 8;
    let length_field_hex = bytes_to_hex(&padded[padded.len() - 8..]);

    let padding = Sha256PaddingTrace {
        message_len: message.len(),
        message_bit_len: message.len() * 8,
        zero_pad_bytes,
        total_padded_bytes: padded.len(),
        block_count: padded.len() / 64,
        length_field_hex,
        padded_bytes: padded.clone(),
    };

    let mut state = H0;
    let mut blocks = Vec::with_capacity(padding.block_count);

    for (block_index, chunk) in padded.chunks_exact(64).enumerate() {
        let block_arr: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        let w = expand_message_schedule(block_arr);

        let mut schedule = Vec::with_capacity(64);
        for t in 0..64 {
            if t < 16 {
                schedule.push(ScheduleWordTrace {
                    index: t,
                    word: w[t],
                    w_t_16: None,
                    w_t_15: None,
                    sigma0: None,
                    w_t_7: None,
                    w_t_2: None,
                    sigma1: None,
                });
            } else {
                schedule.push(ScheduleWordTrace {
                    index: t,
                    word: w[t],
                    w_t_16: Some(w[t - 16]),
                    w_t_15: Some(w[t - 15]),
                    sigma0: Some(small_sigma0(w[t - 15])),
                    w_t_7: Some(w[t - 7]),
                    w_t_2: Some(w[t - 2]),
                    sigma1: Some(small_sigma1(w[t - 2])),
                });
            }
        }

        let initial_state = state;
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        let mut rounds = Vec::with_capacity(64);

        for t in 0..64 {
            let input_state = [a, b, c, d, e, f, g, h];
            let sigma1_e = big_sigma1(e);
            let ch_efg = ch(e, f, g);
            let t1 = h
                .wrapping_add(sigma1_e)
                .wrapping_add(ch_efg)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let sigma0_a = big_sigma0(a);
            let maj_abc = maj(a, b, c);
            let t2 = sigma0_a.wrapping_add(maj_abc);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            let output_state = [a, b, c, d, e, f, g, h];
            rounds.push(Sha256RoundTrace {
                round: t,
                input_state,
                w: w[t],
                k: K[t],
                sigma1_e,
                ch_efg,
                t1,
                sigma0_a,
                maj_abc,
                t2,
                output_state,
            });
        }

        let compressed_state = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            state[i] = initial_state[i].wrapping_add(compressed_state[i]);
        }

        blocks.push(Sha256BlockTrace {
            block_index,
            block_bytes: chunk.to_vec(),
            initial_state,
            schedule,
            rounds,
            compressed_state,
            output_state: state,
        });
    }

    let mut digest_bytes = Vec::with_capacity(32);
    for word in &state {
        digest_bytes.extend_from_slice(&word.to_be_bytes());
    }
    let digest_hex = bytes_to_hex(&digest_bytes);

    Sha256Trace {
        padding,
        blocks,
        digest_words: state,
        digest_bytes,
        digest_hex,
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
        input_utf8: Option<String>,
        input_hex: String,
        expected_hex: String,
    }

    #[test]
    fn matches_official_nist_fips_180_4_vectors() {
        let raw_json = include_str!("../../../test-vectors/sha256.json");
        let suite: VectorFile = serde_json::from_str(raw_json).expect("valid sha256.json");
        assert!(!suite.vectors.is_empty());

        for vec in suite.vectors {
            let bytes = hex_to_bytes(&vec.input_hex).expect("valid input_hex");
            if let Some(utf8) = &vec.input_utf8 {
                assert_eq!(utf8.as_bytes(), bytes.as_slice(), "vector {}", vec.name);
            }

            let direct = bytes_to_hex(&sha256(&bytes));
            assert_eq!(direct, vec.expected_hex, "sha256() mismatch on {}", vec.name);

            let traced = trace(&bytes);
            assert_eq!(
                traced.digest_hex, vec.expected_hex,
                "trace() mismatch on {}",
                vec.name
            );
        }
    }

    #[test]
    fn exact_64_byte_block_spills_into_two_blocks() {
        let msg = [b'a'; 64];
        let tr = trace(&msg);
        assert_eq!(tr.padding.block_count, 2);
        assert_eq!(tr.padding.total_padded_bytes, 128);
        assert_eq!(tr.padding.zero_pad_bytes, 55);
        assert_eq!(tr.blocks.len(), 2);
        assert_eq!(tr.blocks[0].rounds.len(), 64);
        assert_eq!(tr.blocks[1].rounds.len(), 64);
    }

    #[test]
    fn single_bit_flip_triggers_avalanche_effect() {
        let msg = b"CryptoGO";
        let flipped = crate::bytes::flip_bit(msg, 0);
        let d1 = sha256(msg);
        let d2 = sha256(&flipped);
        let changed_bits: u32 = d1
            .iter()
            .zip(d2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        // Expect roughly ~128 bits changed; enforce wide deterministic sanity bound.
        assert!(
            (90..=166).contains(&changed_bits),
            "unexpected avalanche bit count: {changed_bits}"
        );
    }
}
