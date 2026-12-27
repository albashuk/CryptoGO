export interface GlossaryTerm {
  id: string;
  symbol?: string;
  title: string;
  formula?: string;
  summary: string;
}

export const GLOSSARY_TERMS: Record<string, GlossaryTerm> = {
  xor: {
    id: 'xor',
    symbol: '⊕',
    title: 'Exclusive OR (XOR)',
    formula: '0⊕0 = 0 · 0⊕1 = 1 · 1⊕0 = 1 · 1⊕1 = 0',
    summary:
      'Outputs 1 when two bits differ and 0 when they match. Perfectly balanced and self-inverse ((x ⊕ k) ⊕ k = x), so flipping any input bit always flips the output bit.',
  },
  add32: {
    id: 'add32',
    symbol: '⊞',
    title: 'Addition Modulo 2³²',
    formula: '(x + y) mod 2³²  (wrapping u32 addition)',
    summary:
      'Adds two 32-bit unsigned integers and discards any carry overflow past bit 31. Introduces non-linearity alongside XOR because carry bits ripple from right (LSB) to left (MSB).',
  },
  rotr: {
    id: 'rotr',
    symbol: 'ROTRⁿ',
    title: 'Circular Right Rotation',
    formula: 'ROTRⁿ(x) = (x ≫ n) | (x ≪ (32 − n))',
    summary:
      'Shifts bits right by n positions and wraps the n bits falling off the right end back into the top (left) positions. Preserves every bit without information loss.',
  },
  shr: {
    id: 'shr',
    symbol: 'SHRⁿ',
    title: 'Logical Right Shift',
    formula: 'SHRⁿ(x) = x ≫ n  (fills top n bits with 0)',
    summary:
      'Shifts bits right by n positions, discarding the rightmost n bits and inserting zeros at the most-significant end. Breaks pure rotational symmetry in σ₀ and σ₁.',
  },
  'big-endian': {
    id: 'big-endian',
    symbol: 'BE',
    title: 'Big-Endian Byte & Bit Order',
    formula: '[0x61, 0x62, 0x63, 0x80] → 0x61626380',
    summary:
      'Most significant byte (and bit) comes first. SHA-256 parses every 4-byte chunk and the 64-bit message length in big-endian order.',
  },
  'padding-10star': {
    id: 'padding-10star',
    symbol: '10*‖L',
    title: 'Merkle–Damgård Strengthening (Padding)',
    formula: 'M ‖ 1 ‖ 0ᵏ ‖ len₆₄(M),  total ≡ 0 (mod 512 bits)',
    summary:
      'Always appends a single 1-bit (0x80), zero bits, and the 64-bit bit-length of M. Even if M is already 512 bits, padding is added so distinct messages can never produce identical padded blocks.',
  },
  ch: {
    id: 'ch',
    symbol: 'Ch',
    title: 'Choose Function Ch(e, f, g)',
    formula: 'Ch(e, f, g) = (e ∧ f) ⊕ (¬e ∧ g)',
    summary:
      'Bitwise multiplexer: at each of the 32 bit positions, if bit eᵢ = 1 it picks bit fᵢ; if eᵢ = 0 it picks bit gᵢ.',
  },
  maj: {
    id: 'maj',
    symbol: 'Maj',
    title: 'Majority Function Maj(a, b, c)',
    formula: 'Maj(a, b, c) = (a ∧ b) ⊕ (a ∧ c) ⊕ (b ∧ c)',
    summary:
      'Bitwise vote across registers a, b, and c: at each bit position, outputs 1 if at least two of the three input bits are 1, otherwise 0.',
  },
  'big-sigma0': {
    id: 'big-sigma0',
    symbol: 'Σ₀',
    title: 'Compression Diffusion Σ₀(a)',
    formula: 'Σ₀(a) = ROTR²(a) ⊕ ROTR¹³(a) ⊕ ROTR²²(a)',
    summary:
      'Spreads each bit of register a across three distant positions inside T₂ during every compression round.',
  },
  'big-sigma1': {
    id: 'big-sigma1',
    symbol: 'Σ₁',
    title: 'Compression Diffusion Σ₁(e)',
    formula: 'Σ₁(e) = ROTR⁶(e) ⊕ ROTR¹¹(e) ⊕ ROTR²⁵(e)',
    summary:
      'Spreads each bit of register e across three distant positions inside T₁ before mixing with Ch(e,f,g), Kₜ, and Wₜ.',
  },
  'small-sigma0': {
    id: 'small-sigma0',
    symbol: 'σ₀',
    title: 'Schedule Expansion σ₀(x)',
    formula: 'σ₀(x) = ROTR⁷(x) ⊕ ROTR¹⁸(x) ⊕ SHR³(x)',
    summary:
      'Mixes word W[t−15] using two rotations and one right shift so a 1-bit change rapidly diffuses across expanded schedule words W[16..63].',
  },
  'small-sigma1': {
    id: 'small-sigma1',
    symbol: 'σ₁',
    title: 'Schedule Expansion σ₁(x)',
    formula: 'σ₁(x) = ROTR¹⁷(x) ⊕ ROTR¹⁹(x) ⊕ SHR¹⁰(x)',
    summary:
      'Mixes word W[t−2] using two rotations and one right shift during message schedule recurrence.',
  },
  'iv-h0': {
    id: 'iv-h0',
    symbol: 'H⁰',
    title: 'Initial Hash Value (IV)',
    formula: 'frac(√2), frac(√3), frac(√5), …, frac(√19)',
    summary:
      '"Nothing-up-my-sleeve" 256-bit starting state derived from the fractional parts of the square roots of the first 8 prime numbers.',
  },
  'round-constants-k': {
    id: 'round-constants-k',
    symbol: 'Kₜ',
    title: 'Round Constants K[0..63]',
    formula: '⌊frac(∛primeₜ) · 2³²⌋  for primes 2..311',
    summary:
      '64 "nothing-up-my-sleeve" constants derived from cube roots of the first 64 primes. Injecting a distinct Kₜ per round breaks slide/symmetry attacks between rounds.',
  },
  'davies-meyer': {
    id: 'davies-meyer',
    symbol: 'DM',
    title: 'Davies–Meyer Feed-Forward',
    formula: 'Hⁱ = Hⁱ⁻¹ ⊞ Compress(Hⁱ⁻¹, Blockᵢ)',
    summary:
      'Adds the block’s starting state Hⁱ⁻¹ back into the round-63 registers [a₆₃..h₆₃]. Prevents an attacker who chooses M₂ from inverting rounds backward in a Meet-in-the-Middle attack.',
  },
  avalanche: {
    id: 'avalanche',
    symbol: 'Δ≈50%',
    title: 'Avalanche Effect',
    formula: 'Flipping 1 input bit flips ~128 of 256 output bits (50%)',
    summary:
      'A tiny 1-bit change in the input cascades nonlinearly through the schedule and rounds until every output bit independently flips with 50% probability.',
  },
  'merkle-damgard': {
    id: 'merkle-damgard',
    symbol: 'MD',
    title: 'Merkle–Damgård Construction',
    formula: 'Hⁱ = f(Hⁱ⁻¹, Blockᵢ)  for i = 1..N',
    summary:
      'Processes arbitrary-length padded messages sequentially in 64-byte blocks, chaining each block’s 256-bit output state Hⁱ as the IV for the next block.',
  },
  mac: {
    id: 'mac',
    symbol: 'MAC',
    title: 'Message Authentication Code',
    formula: 'Tag = MAC(K, m)',
    summary:
      'A short symmetric authentication tag computed with a shared secret key K. Guarantees both message integrity and sender authenticity, unlike an unkeyed hash.',
  },
  hmac: {
    id: 'hmac',
    symbol: 'HMAC',
    title: 'Hash-Based Message Authentication Code',
    formula: 'HMAC(K, m) = H((K′ ⊕ opad) ‖ H((K′ ⊕ ipad) ‖ m))',
    summary:
      'RFC 2104 nested keyed hash construction. Wrapping an inner keyed hash inside an outer keyed hash prevents Merkle–Damgård length-extension attacks.',
  },
  ipad: {
    id: 'ipad',
    symbol: '0x36',
    title: 'Inner Pad Constant (ipad)',
    formula: '0x36 = 00110110₂ repeated 64 times (B bytes)',
    summary:
      'XORed with the block-sized key K′ to derive the inner SHA-256 pass key. Differs from opad (0x5c) in 4 bits per byte (256 of 512 bits total).',
  },
  opad: {
    id: 'opad',
    symbol: '0x5c',
    title: 'Outer Pad Constant (opad)',
    formula: '0x5c = 01011100₂ repeated 64 times (B bytes)',
    summary:
      'XORed with the block-sized key K′ to derive the outer SHA-256 pass key, ensuring domain separation between the inner and outer hash invocations.',
  },
  'length-extension': {
    id: 'length-extension',
    symbol: 'H(K‖m‖p‖e)',
    title: 'Length-Extension Attack',
    formula: 'Given H(K ‖ m) and |K‖m|, forge H(K ‖ m ‖ pad ‖ extra)',
    summary:
      'Because SHA-256 outputs its full internal Merkle–Damgård state Hᴺ directly, an attacker who sees SHA-256(K ‖ m) can resume compression with chosen extra blocks without knowing K. HMAC blocks this by hiding the inner state inside an outer keyed hash.',
  },
  'constant-time': {
    id: 'constant-time',
    symbol: 'CT ==',
    title: 'Constant-Time Comparison',
    formula: 'diff |= computed[i] ⊕ candidate[i]  for all i',
    summary:
      'Compares every byte of two MAC tags without early exit. Standard byte-by-byte equality stops at the first mismatch, leaking timing information that lets an attacker forge tags one byte at a time.',
  },
  hkdf: {
    id: 'hkdf',
    symbol: 'HKDF',
    title: 'HMAC-Based Extract-and-Expand KDF',
    formula: 'PRK = Extract(salt, IKM);  OKM = Expand(PRK, info, L)',
    summary:
      'RFC 5869 key derivation function separating entropy concentration (Extract) from variable-length, context-bound key stretching (Expand). Used across TLS 1.3, Signal, and Noise.',
  },
  ikm: {
    id: 'ikm',
    symbol: 'IKM',
    title: 'Input Keying Material',
    summary:
      'Raw secret source entropy (such as a Diffie–Hellman or ML-KEM shared secret) that may have structural bias and should not be used directly as a symmetric key without extraction.',
  },
  salt: {
    id: 'salt',
    symbol: 'salt',
    title: 'HKDF Salt',
    formula: 'Used as HMAC key in PRK = HMAC(salt, IKM)',
    summary:
      'An optional non-secret random value that strengthens HKDF-Extract and isolates keys derived from similar secrets. If omitted or empty, RFC 5869 substitutes HashLen (32) zero bytes.',
  },
  prk: {
    id: 'prk',
    symbol: 'PRK',
    title: 'Pseudorandom Key',
    formula: 'PRK = HMAC-SHA256(salt, IKM)  (32 bytes)',
    summary:
      'A fixed-length, uniformly pseudorandom 256-bit key produced by HKDF-Extract, suitable as the secret key for one or more HKDF-Expand calls.',
  },
  info: {
    id: 'info',
    symbol: 'info',
    title: 'Context & Application Info',
    formula: 'T(i) = HMAC(PRK, T(i−1) ‖ info ‖ byte(i))',
    summary:
      'Optional domain-separation label binding derived keys to a specific protocol, version, cipher suite, or direction (e.g., "tls13 key" vs "tls13 iv") so keys cannot collide across contexts.',
  },
  okm: {
    id: 'okm',
    symbol: 'OKM',
    title: 'Output Keying Material',
    formula: 'OKM = (T(1) ‖ T(2) ‖ … ‖ T(N))[0..L]',
    summary:
      'The final L bytes of cryptographically strong key material produced by HKDF-Expand, ready to be sliced into encryption keys, IVs, and MAC keys.',
  },
};
