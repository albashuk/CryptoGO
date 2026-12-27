import init, {
  decode_hex,
  engine_version,
  flip_bit_bytes,
  hkdf_sha256_trace,
  hmac_sha256_trace,
  sha256_trace,
  xor_preview_utf8,
} from '../wasm/crypto_wasm';

export interface XorPreview {
  input_hex: string;
  key_hex: string;
  output_hex: string;
  input_len: number;
}

export interface Sha256PaddingTrace {
  message_len: number;
  message_bit_len: number;
  zero_pad_bytes: number;
  total_padded_bytes: number;
  block_count: number;
  length_field_hex: string;
  padded_bytes: number[];
}

export interface ScheduleWordTrace {
  index: number;
  word: number;
  w_t_16: number | null;
  w_t_15: number | null;
  sigma0: number | null;
  w_t_7: number | null;
  w_t_2: number | null;
  sigma1: number | null;
}

export interface Sha256RoundTrace {
  round: number;
  input_state: number[];
  w: number;
  k: number;
  sigma1_e: number;
  ch_efg: number;
  t1: number;
  sigma0_a: number;
  maj_abc: number;
  t2: number;
  output_state: number[];
}

export interface Sha256BlockTrace {
  block_index: number;
  block_bytes: number[];
  initial_state: number[];
  schedule: ScheduleWordTrace[];
  rounds: Sha256RoundTrace[];
  compressed_state: number[];
  output_state: number[];
}

export interface Sha256Trace {
  padding: Sha256PaddingTrace;
  blocks: Sha256BlockTrace[];
  digest_words: number[];
  digest_bytes: number[];
  digest_hex: string;
}

export interface HmacKeyTrace {
  original_key_bytes: number[];
  original_key_hex: string;
  original_key_len: number;
  was_hashed: boolean;
  hashed_key_bytes: number[] | null;
  hashed_key_hex: string | null;
  zero_pad_bytes: number;
  normalized_key_bytes: number[];
  normalized_key_hex: string;
}

export interface HmacSha256Trace {
  key_step: HmacKeyTrace;
  ipad_key_bytes: number[];
  ipad_key_hex: string;
  opad_key_bytes: number[];
  opad_key_hex: string;
  message_bytes: number[];
  message_hex: string;
  inner_input_bytes: number[];
  inner_input_hex: string;
  inner_hash_bytes: number[];
  inner_hash_hex: string;
  outer_input_bytes: number[];
  outer_input_hex: string;
  mac_bytes: number[];
  mac_hex: string;
  naive_prefix_mac_hex: string;
}

export interface HkdfExpandBlockTrace {
  counter: number;
  prev_block_bytes: number[];
  prev_block_hex: string;
  hmac_input_bytes: number[];
  hmac_input_hex: string;
  output_block_bytes: number[];
  output_block_hex: string;
  used_bytes: number;
}

export interface HkdfSha256Trace {
  salt_provided_bytes: number[];
  salt_provided_hex: string;
  salt_was_empty: boolean;
  effective_salt_bytes: number[];
  effective_salt_hex: string;
  ikm_bytes: number[];
  ikm_hex: string;
  info_bytes: number[];
  info_hex: string;
  prk_bytes: number[];
  prk_hex: string;
  requested_len: number;
  block_count: number;
  blocks: HkdfExpandBlockTrace[];
  okm_bytes: number[];
  okm_hex: string;
}

let initPromise: Promise<void> | null = null;

export function ensureWasmReady(): Promise<void> {
  if (!initPromise) {
    initPromise = init().then(() => undefined);
  }
  return initPromise;
}

export async function getEngineVersion(): Promise<string> {
  await ensureWasmReady();
  return engine_version();
}

export async function computeXorPreview(message: string, key: string): Promise<XorPreview> {
  await ensureWasmReady();
  return xor_preview_utf8(message, key) as XorPreview;
}

export async function decodeHexBytes(hex: string): Promise<Uint8Array> {
  await ensureWasmReady();
  return decode_hex(hex);
}

export async function flipBitInBytes(bytes: Uint8Array, bitIndex: number): Promise<Uint8Array> {
  await ensureWasmReady();
  return flip_bit_bytes(bytes, bitIndex);
}

export async function computeSha256Trace(bytes: Uint8Array): Promise<Sha256Trace> {
  await ensureWasmReady();
  return sha256_trace(bytes) as Sha256Trace;
}

export async function computeHmacSha256Trace(
  key: Uint8Array,
  message: Uint8Array,
): Promise<HmacSha256Trace> {
  await ensureWasmReady();
  return hmac_sha256_trace(key, message) as HmacSha256Trace;
}

export async function computeHkdfSha256Trace(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<HkdfSha256Trace> {
  await ensureWasmReady();
  return hkdf_sha256_trace(salt, ikm, info, length) as HkdfSha256Trace;
}
