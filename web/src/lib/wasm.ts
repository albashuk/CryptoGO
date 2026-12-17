import init, {
  decode_hex,
  engine_version,
  flip_bit_bytes,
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
