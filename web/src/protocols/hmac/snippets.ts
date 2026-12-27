export const RFC_2104_URL = 'https://www.rfc-editor.org/rfc/rfc2104';
export const RFC_4231_URL = 'https://www.rfc-editor.org/rfc/rfc4231';
export const RFC_5869_URL = 'https://www.rfc-editor.org/rfc/rfc5869';

export interface HmacPreset {
  id: string;
  label: string;
  badge: string;
  keyMode: 'utf8' | 'hex';
  keyValue: string;
  msgMode: 'utf8' | 'hex';
  msgValue: string;
  note: string;
}

export const HMAC_PRESETS: HmacPreset[] = [
  {
    id: 'rfc4231-tc2',
    label: 'RFC 4231 TC 2 ("Jefe")',
    badge: '4B key',
    keyMode: 'utf8',
    keyValue: 'Jefe',
    msgMode: 'utf8',
    msgValue: 'what do ya want for nothing?',
    note: 'Classic short UTF-8 key (padded with 60 zero bytes to 64 B).',
  },
  {
    id: 'rfc4231-tc1',
    label: 'RFC 4231 TC 1',
    badge: '20B hex key',
    keyMode: 'hex',
    keyValue: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
    msgMode: 'utf8',
    msgValue: 'Hi There',
    note: 'Standard 20-byte key vector from RFC 4231 §4.2.',
  },
  {
    id: 'rfc4231-tc6',
    label: 'RFC 4231 TC 6 (Long Key)',
    badge: '131B → SHA-256(K)',
    keyMode: 'hex',
    keyValue: 'aa'.repeat(131),
    msgMode: 'utf8',
    msgValue: 'Test Using Larger Than Block-Size Key - Hash Key First',
    note: 'Key exceeds 64-byte SHA-256 block size — triggers Key Hash pass in Stage 1.',
  },
  {
    id: 'rfc4231-tc7',
    label: 'RFC 4231 TC 7 (Long Key + Msg)',
    badge: '131B + 152B',
    keyMode: 'hex',
    keyValue: 'aa'.repeat(131),
    msgMode: 'utf8',
    msgValue:
      'This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.',
    note: 'Both key and message exceed 64 B — exercises multi-block inner SHA-256.',
  },
  {
    id: 'boundary-64b',
    label: 'Exact 64-Byte Key Boundary',
    badge: '|K| = 64B (no hash)',
    keyMode: 'utf8',
    keyValue: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    msgMode: 'utf8',
    msgValue: 'Add 1 byte to key to trigger SHA-256(K)!',
    note: 'Exactly 64 B fits in one block without hashing; typing 1 extra char flips to Path B.',
  },
];

export interface HkdfPreset {
  id: string;
  label: string;
  badge: string;
  ikmMode: 'utf8' | 'hex';
  ikmValue: string;
  saltMode: 'utf8' | 'hex';
  saltValue: string;
  infoMode: 'utf8' | 'hex';
  infoValue: string;
  length: number;
  note: string;
}

export const HKDF_PRESETS: HkdfPreset[] = [
  {
    id: 'rfc5869-a1',
    label: 'RFC 5869 A.1 (Basic)',
    badge: 'L = 42B · 2 blocks',
    ikmMode: 'hex',
    ikmValue: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
    saltMode: 'hex',
    saltValue: '000102030405060708090a0b0c',
    infoMode: 'hex',
    infoValue: 'f0f1f2f3f4f5f6f7f8f9',
    length: 42,
    note: 'Canonical RFC 5869 Appendix A.1 vector with 2 expand blocks (T(2) truncated to 10 B).',
  },
  {
    id: 'rfc5869-a2',
    label: 'RFC 5869 A.2 (Long)',
    badge: 'L = 82B · 3 blocks',
    ikmMode: 'hex',
    ikmValue:
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f',
    saltMode: 'hex',
    saltValue:
      '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf',
    infoMode: 'hex',
    infoValue:
      'b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
    length: 82,
    note: '80-byte salt triggers HMAC key hashing inside HKDF-Extract; expands to 3 blocks.',
  },
  {
    id: 'rfc5869-a3',
    label: 'RFC 5869 A.3 (Empty Salt/Info)',
    badge: 'salt = ∅ → 32×0x00',
    ikmMode: 'hex',
    ikmValue: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
    saltMode: 'hex',
    saltValue: '',
    infoMode: 'hex',
    infoValue: '',
    length: 42,
    note: 'Demonstrates the RFC 5869 §2.2 default: empty salt becomes 32 zero bytes.',
  },
  {
    id: 'tls-context',
    label: 'Session Key Derivation (UTF-8)',
    badge: 'L = 64B · 2 keys',
    ikmMode: 'utf8',
    ikmValue: 'shared-dh-secret-demo',
    saltMode: 'utf8',
    saltValue: 'handshake-transcript-salt',
    infoMode: 'utf8',
    infoValue: 'tls13 client write key',
    length: 64,
    note: 'Readable example showing context binding: flip a bit in info and watch PRK stay unchanged while OKM avalanches.',
  },
];

export const HMAC_KEY_NORM_RUST_SNIPPET = `pub const BLOCK_SIZE: usize = 64;
pub const OUTPUT_SIZE: usize = 32;

pub fn normalize_key(key: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        normalized[..OUTPUT_SIZE].copy_from_slice(&hashed);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    normalized
}`;

export const HMAC_PADS_RUST_SNIPPET = `pub const IPAD_BYTE: u8 = 0x36; // 00110110₂
pub const OPAD_BYTE: u8 = 0x5c; // 01011100₂  (Hamming distance = 4 bits/byte)

let mut ipad_key = [0u8; BLOCK_SIZE];
let mut opad_key = [0u8; BLOCK_SIZE];
for i in 0..BLOCK_SIZE {
    ipad_key[i] = k_prime[i] ^ IPAD_BYTE;
    opad_key[i] = k_prime[i] ^ OPAD_BYTE;
}`;

export const HMAC_INNER_RUST_SNIPPET = `// Inner pass: SHA-256((K' ⊕ ipad) ‖ message)
let mut inner_input = Vec::with_capacity(BLOCK_SIZE + message.len());
inner_input.extend_from_slice(&ipad_key);
inner_input.extend_from_slice(message);
let inner_hash = sha256(&inner_input);`;

export const HMAC_OUTER_RUST_SNIPPET = `// Outer pass: SHA-256((K' ⊕ opad) ‖ inner_hash)
let mut outer_input = [0u8; BLOCK_SIZE + OUTPUT_SIZE];
outer_input[..BLOCK_SIZE].copy_from_slice(&opad_key);
outer_input[BLOCK_SIZE..].copy_from_slice(&inner_hash);
let mac = sha256(&outer_input);

// Constant-time tag verification (prevents timing attacks)
pub fn verify_hmac_sha256(key: &[u8], msg: &[u8], tag: &[u8; 32]) -> bool {
    let computed = hmac_sha256(key, msg);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= computed[i] ^ tag[i];
    }
    diff == 0
}`;

export const HKDF_EXTRACT_RUST_SNIPPET = `/// Step 1: HKDF-Extract(salt, IKM) -> PRK (RFC 5869 §2.2)
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    let default_salt = [0u8; HASH_LEN];
    let effective_salt = if salt.is_empty() {
        &default_salt[..]
    } else {
        salt
    };
    hmac_sha256(effective_salt, ikm)
}`;

export const HKDF_EXPAND_RUST_SNIPPET = `/// Step 2: HKDF-Expand(PRK, info, L) -> OKM (RFC 5869 §2.3)
pub fn expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, HkdfError> {
    if length > 255 * HASH_LEN {
        return Err(HkdfError::OutputTooLong { requested: length, max: 255 * HASH_LEN });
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
}`;
