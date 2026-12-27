export interface Sha256Preset {
  label: string;
  description: string;
  mode: 'utf8' | 'hex';
  value: string;
}

export const FIPS_180_4_PDF_URL = 'https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf';

/** First 64 prime numbers used to derive H⁽⁰⁾ (first 8 square roots) and K[0..63] (64 cube roots). */
export const FIRST_64_PRIMES: readonly number[] = [
  2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
  59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
  137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
  227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311,
];

export const SHA256_PRESETS: Sha256Preset[] = [
  {
    label: 'NIST "abc"',
    description: 'FIPS 180-4 canonical 24-bit single-block vector',
    mode: 'utf8',
    value: 'abc',
  },
  {
    label: 'Empty ""',
    description: '0-bit input (hashes purely the 0x80 marker + zero padding)',
    mode: 'utf8',
    value: '',
  },
  {
    label: '"CryptoGO"',
    description: '8-byte ASCII input (great for single-bit avalanche testing)',
    mode: 'utf8',
    value: 'CryptoGO',
  },
  {
    label: '56B (2 Blocks)',
    description: '448-bit NIST message forcing padding spillover into Block 2',
    mode: 'utf8',
    value: 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
  },
  {
    label: '130B (3 Blocks)',
    description: 'Multi-block message: two full 64-byte raw blocks plus a third padded block',
    mode: 'utf8',
    value:
      'SHA-256 chains 64-byte blocks via Merkle-Damgard: Block 1 output H(1) becomes IV for Block 2, and H(2) becomes IV for Block 3!!!!',
  },
];

export const PAD_RUST_SNIPPET = `pub fn pad_message(message: &[u8]) -> Vec<u8> {
    let bit_len = (message.len() as u64) * 8;
    // Append 0x80, pad with 0x00 until length ≡ 56 (mod 64), then 8-byte BE bit_len.
    let rem = (message.len() + 1) % 64;
    let zero_bytes = if rem <= 56 { 56 - rem } else { 64 + 56 - rem };

    let mut padded = Vec::with_capacity(message.len() + 1 + zero_bytes + 8);
    padded.extend_from_slice(message);
    padded.push(0x80);
    padded.resize(padded.len() + zero_bytes, 0x00);
    padded.extend_from_slice(&bit_len.to_be_bytes());
    padded
}`;

export const SCHEDULE_RUST_SNIPPET = `pub const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

pub const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

pub fn expand_message_schedule(block: &[u8; 64]) -> [u32; 64] {
    let mut w = [0u32; 64];
    for t in 0..16 {
        let i = t * 4;
        w[t] = u32::from_be_bytes([block[i], block[i + 1], block[i + 2], block[i + 3]]);
    }
    for t in 16..64 {
        w[t] = small_sigma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(small_sigma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    w
}`;

export const COMPRESS_RUST_SNIPPET = `// Initial hash state H⁽⁰⁾ = frac(√2..√19), round constants K = frac(∛2..∛311)
pub const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

pub const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

pub const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

pub const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

// Inside compress_block for round t in 0..64:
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
a = t1.wrapping_add(t2);`;

export const FEED_FORWARD_RUST_SNIPPET = `// Davies-Meyer feed-forward after round 63:
let compressed = [a, b, c, d, e, f, g, h];
for i in 0..8 {
    state[i] = state[i].wrapping_add(compressed[i]);
}
// For multi-block messages, \`state\` carries directly into the next 64-byte block.`;
