//! WebAssembly bindings for `crypto-core`.

use wasm_bindgen::prelude::*;

/// Returns the crate version to verify that the WASM module loaded cleanly.
#[wasm_bindgen]
pub fn engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Computes a repeating-key XOR preview for UTF-8 text inputs.
#[wasm_bindgen]
pub fn xor_preview_utf8(message: &str, key: &str) -> Result<JsValue, JsValue> {
    let preview = crypto_core::xor_preview(message.as_bytes(), key.as_bytes());
    serde_wasm_bindgen::to_value(&preview).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Decodes a hexadecimal string (ignoring spaces, underscores, and `0x` prefix) into raw bytes.
#[wasm_bindgen]
pub fn decode_hex(input: &str) -> Result<Vec<u8>, JsValue> {
    crypto_core::hex_to_bytes(input).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Returns a copy of `bytes` with `bit_index` inverted (MSB-first within each byte).
#[wasm_bindgen]
pub fn flip_bit_bytes(bytes: &[u8], bit_index: usize) -> Vec<u8> {
    crypto_core::flip_bit(bytes, bit_index)
}

/// Executes NIST FIPS 180-4 SHA-256 and returns the full stage-by-stage execution trace.
#[wasm_bindgen]
pub fn sha256_trace(message: &[u8]) -> Result<JsValue, JsValue> {
    let trace = crypto_core::sha256::trace(message);
    serde_wasm_bindgen::to_value(&trace).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Executes RFC 2104 HMAC-SHA-256 and returns key normalization, pads, inner/outer passes, and tag.
#[wasm_bindgen]
pub fn hmac_sha256_trace(key: &[u8], message: &[u8]) -> Result<JsValue, JsValue> {
    let trace = crypto_core::hmac::trace(key, message);
    serde_wasm_bindgen::to_value(&trace).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Executes RFC 5869 HKDF-SHA-256 (Extract + Expand) and returns the full execution trace.
#[wasm_bindgen]
pub fn hkdf_sha256_trace(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<JsValue, JsValue> {
    let trace = crypto_core::hkdf::trace(salt, ikm, info, length)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_wasm_bindgen::to_value(&trace).map_err(|err| JsValue::from_str(&err.to_string()))
}
