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
