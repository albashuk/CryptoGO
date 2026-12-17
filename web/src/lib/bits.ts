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
