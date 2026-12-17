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
    symbol: 'H⁽⁰⁾',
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
    formula: 'H⁽ⁱ⁾ = H⁽ⁱ⁻¹⁾ ⊞ Compress(H⁽ⁱ⁻¹⁾, M⁽ⁱ⁾)',
    summary:
      'Adds the block’s starting state H⁽ⁱ⁻¹⁾ back into the round-63 registers [a..h]. Without this feed-forward addition, anyone knowing W[0..63] could invert all 64 rounds backward!',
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
    formula: 'H⁽ⁱ⁾ = f(H⁽ⁱ⁻¹⁾, Blockᵢ)  for i = 1..N',
    summary:
      'Processes arbitrary-length padded messages sequentially in 512-bit blocks, chaining each block’s 256-bit output state as the IV for the next block.',
  },
};
