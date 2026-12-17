import init, { engine_version, xor_preview_utf8 } from '../wasm/crypto_wasm';

export interface XorPreview {
  input_hex: string;
  key_hex: string;
  output_hex: string;
  input_len: number;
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
