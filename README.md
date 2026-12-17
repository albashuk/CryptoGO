# CryptoGO

An interactive visual playground and readable reference library for modern cryptography — from hashing and symmetric encryption to classical public-key systems and post-quantum NIST standards (`SLH-DSA`, `ML-KEM`, `ML-DSA`).

CryptoGO runs entirely in the browser via **Rust + WebAssembly** and is designed for both live university lectures and self-paced exploration.

## Goals

- **Interactive Block & Step Visualization**: Break complex cryptographic specifications into color-coded stages, animated dataflows, and step-by-step round inspectors.
- **Avalanche & Bit-Flip Inspection**: Flip any input bit and trace how changes propagate across rounds, state matrices, and hash trees in real time.
- **Composable Drill-Down**: Click any sub-primitive inside a composite protocol (e.g., `WOTS+` inside `SLH-DSA`, or `SHA-256` inside `HMAC`) to inspect it with live intermediate inputs, then return to the exact spot in the parent protocol.
- **Progressive Theory & Readable Code**: Hover tooltips explain operators and notation inline; collapsible panels provide deeper theory and links to clean, test-vector-verified implementations.

## Architecture

- `crates/` — Clean, dependency-light Rust implementations of cryptographic primitives and execution tracers, verified against official NIST/IETF test vectors and compiled to WebAssembly (`wasm32`).
- `web/` — Interactive TypeScript + React frontend consuming the WASM core, deployed as a static site on GitHub Pages.
- `python/` *(planned)* — Textbook Python reference implementations validated against the same shared test vectors.

## Roadmap

See [ROADMAP.md](./ROADMAP.md) for the full dependency-ordered protocol curriculum and platform milestones.

## License

Released under the [MIT License](./LICENSE).
