# CryptoGO

An interactive visual playground and readable reference library for modern cryptography — from hashing and symmetric encryption to classical public-key systems and post-quantum NIST standards (`SLH-DSA`, `ML-KEM`, `ML-DSA`).

CryptoGO runs entirely in the browser via **Rust + WebAssembly** and is designed for both live university lectures and self-paced exploration.

## Goals

- **Interactive Block & Step Visualization**: Break complex cryptographic specifications into color-coded stages, animated dataflows, and step-by-step round inspectors.
- **Avalanche & Bit-Flip Inspection**: Flip any input bit and trace how changes propagate across rounds, state matrices, and hash trees in real time.
- **Composable Drill-Down**: Click any sub-primitive inside a composite protocol (e.g., `WOTS+` inside `SLH-DSA`, or `SHA-256` inside `HMAC`) to inspect it with live intermediate inputs, then return to the exact spot in the parent protocol.
- **Progressive Theory & Readable Code**: Hover tooltips explain operators and notation inline; collapsible panels provide deeper theory and links to clean, test-vector-verified implementations.

## Architecture

- `crates/crypto-core` — Pure, dependency-light Rust implementations of cryptographic primitives and execution tracers, verified against official NIST/IETF test vectors.
- `crates/crypto-wasm` — Thin `wasm-bindgen` layer compiling `crypto-core` to WebAssembly (`wasm32-unknown-unknown`).
- `web/` — Interactive TypeScript + React + Tailwind frontend consuming the WASM module, deployed as a static site on GitHub Pages.
- `python/` *(planned)* — Textbook Python reference implementations validated against the same shared test vectors.

## Local Development

Prerequisites: [Rust](https://rustup.rs/) (with the `wasm32-unknown-unknown` target), [`wasm-pack`](https://rustwasm.github.io/wasm-pack/), and Node.js 22+.

```bash
# 1. Run Rust unit tests
cargo test --workspace

# 2. Build the WebAssembly package into web/src/wasm
cd web
npm install
npm run wasm:build

# 3. Start the local dev server
npm run dev
```

## Environments

- **Production** (`main` branch): automatically tested and deployed to the GitHub Pages root (`/`). Protocols marked `wip` are hidden in production builds.
- **Staging Preview** (`dev` branch): automatically deployed to `/dev/` with work-in-progress protocols enabled for testing prior to merging into `main`.

## Roadmap

See [ROADMAP.md](./ROADMAP.md) for the full dependency-ordered protocol curriculum and platform milestones.

## License

Released under the [MIT License](./LICENSE).
