/**
 * Bitwise formatting, unsigned 32-bit arithmetic, and differential (Trace A ⊕ Trace B)
 * helpers shared across cryptographic protocol visualizers.
 */

export function toU32(value: number): number {
  return value >>> 0;
}

export function xorU32(a: number, b: number): number {
  return (a ^ b) >>> 0;
}

export function addMod32(...values: number[]): number {
  let sum = 0;
  for (const v of values) {
    sum = (sum + (v >>> 0)) >>> 0;
  }
  return sum;
}

export function rotr32(x: number, n: number): number {
  const u = x >>> 0;
  const shift = n & 31;
  if (shift === 0) return u;
  return ((u >>> shift) | (u << (32 - shift))) >>> 0;
}

export function shr32(x: number, n: number): number {
  return (x >>> 0) >>> (n & 31);
}

/** Fast O(1) Hamming weight (number of 1-bits) of an unsigned 32-bit integer. */
export function popcount32(x: number): number {
  let v = x >>> 0;
  v = v - ((v >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

export function formatHex32(word: number): string {
  return (word >>> 0).toString(16).padStart(8, '0');
}

export function formatHex32Grouped(word: number): string {
  const hex = formatHex32(word);
  return `${hex.slice(0, 4)}_${hex.slice(4)}`;
}

export function formatByteHex(byte: number): string {
  return (byte & 0xff).toString(16).padStart(2, '0');
}

export function bytesToHex(bytes: Uint8Array | readonly number[]): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += formatByteHex(bytes[i]);
  }
  return out;
}

/** Returns 32 bits ordered MSB (bit 31) down to LSB (bit 0). */
export function wordToBits32(word: number): number[] {
  const u = word >>> 0;
  const bits = new Array<number>(32);
  for (let i = 0; i < 32; i += 1) {
    bits[i] = (u >>> (31 - i)) & 1;
  }
  return bits;
}

/** Returns 8 bits ordered MSB (bit 7) down to LSB (bit 0). */
export function byteToBits8(byte: number): number[] {
  const b = byte & 0xff;
  const bits = new Array<number>(8);
  for (let i = 0; i < 8; i += 1) {
    bits[i] = (b >>> (7 - i)) & 1;
  }
  return bits;
}

/** Counts differing bits across two byte arrays over their overlapping prefix (plus any extra length). */
export function countDiffBitsBytes(
  a: Uint8Array | readonly number[],
  b: Uint8Array | readonly number[],
): number {
  const minLen = Math.min(a.length, b.length);
  let diff = 0;
  for (let i = 0; i < minLen; i += 1) {
    diff += popcount32((a[i] ^ b[i]) & 0xff);
  }
  diff += Math.abs(a.length - b.length) * 8;
  return diff;
}

/**
 * Returns a copy of `bytes` with every bit index in `flips` inverted
 * (MSB-first within each byte, matching `crypto_core::flip_bit`).
 */
export function applyBitFlips(
  bytes: Uint8Array | readonly number[],
  flips: ReadonlySet<number>,
): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[i] = bytes[i] & 0xff;
  }
  const maxBits = bytes.length * 8;
  for (const bitIdx of flips) {
    if (bitIdx >= 0 && bitIdx < maxBits) {
      const byteIdx = Math.floor(bitIdx / 8);
      const bitMask = 1 << (7 - (bitIdx % 8));
      out[byteIdx] ^= bitMask;
    }
  }
  return out;
}

/**
 * Computes the exact set of differing bit indices (MSB-first) between two equal-length byte buffers.
 */
export function computeDiffBitSet(
  a: Uint8Array | readonly number[],
  b: Uint8Array | readonly number[],
): Set<number> {
  const flips = new Set<number>();
  const len = Math.min(a.length, b.length);
  for (let byteIdx = 0; byteIdx < len; byteIdx += 1) {
    const x = (a[byteIdx] ^ b[byteIdx]) & 0xff;
    if (x === 0) continue;
    for (let bitOffset = 0; bitOffset < 8; bitOffset += 1) {
      if ((x >>> (7 - bitOffset)) & 1) {
        flips.add(byteIdx * 8 + bitOffset);
      }
    }
  }
  return flips;
}

/**
 * Serializes a multi-bit flip set into URL params:
 * - Compact comma-separated `flips=0,7,15` when <= 12 bits are flipped
 * - Compact XOR mask `diffHex=...` when > 12 bits are flipped (e.g., cross-protocol avalanche drill-down)
 */
export function serializeFlipsParams(
  flips: ReadonlySet<number>,
  byteLen: number,
): { flips: string | null; diffHex: string | null } {
  const valid: number[] = [];
  const maxBits = byteLen * 8;
  for (const bit of flips) {
    if (bit >= 0 && bit < maxBits) {
      valid.push(bit);
    }
  }
  if (valid.length === 0) {
    return { flips: null, diffHex: null };
  }
  valid.sort((a, b) => a - b);
  if (valid.length <= 12) {
    return { flips: valid.join(','), diffHex: null };
  }
  const highestByte = Math.floor(valid[valid.length - 1] / 8);
  const mask = new Uint8Array(highestByte + 1);
  for (const bit of valid) {
    mask[Math.floor(bit / 8)] |= 1 << (7 - (bit % 8));
  }
  return { flips: null, diffHex: bytesToHex(mask) };
}

/**
 * Parses URL params (`flips`, `diffHex`, or legacy `flip`) into a Set of flipped bit indices.
 */
export function parseFlipsParams(params: Record<string, string>): Set<number> {
  const result = new Set<number>();
  if (params.diffHex) {
    const cleaned = params.diffHex.replace(/^0x/i, '').replace(/[\s_]+/g, '');
    if (cleaned.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(cleaned)) {
      const byteCount = cleaned.length / 2;
      for (let byteIdx = 0; byteIdx < byteCount; byteIdx += 1) {
        const maskByte = Number.parseInt(cleaned.slice(byteIdx * 2, byteIdx * 2 + 2), 16);
        if (maskByte === 0) continue;
        for (let bitOffset = 0; bitOffset < 8; bitOffset += 1) {
          if ((maskByte >>> (7 - bitOffset)) & 1) {
            result.add(byteIdx * 8 + bitOffset);
          }
        }
      }
      return result;
    }
  }

  const rawList = params.flips ?? params.flip;
  if (rawList) {
    for (const token of rawList.split(',')) {
      const trimmed = token.trim();
      if (!trimmed) continue;
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isNaN(parsed) && parsed >= 0) {
        result.add(parsed);
      }
    }
  }
  return result;
}

/** Clamps a flip set to `[0, maxBits)` and returns a new Set only if anything was removed. */
export function clampFlipsToLength(flips: ReadonlySet<number>, byteLen: number): Set<number> {
  const maxBits = byteLen * 8;
  const next = new Set<number>();
  for (const bit of flips) {
    if (bit >= 0 && bit < maxBits) {
      next.add(bit);
    }
  }
  return next;
}
