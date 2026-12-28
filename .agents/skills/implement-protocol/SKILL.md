---
name: implement-protocol
description: >-
  End-to-end workflow for designing, implementing, testing, and integrating a new
  cryptographic primitive or protocol in CryptoGO across the Rust core, WebAssembly
  bindings, interactive React visualizer, glossary, and roadmap. Use whenever adding
  or upgrading a cryptographic protocol module.
---

# Implement a Cryptographic Protocol in CryptoGO

Follow this workflow whenever adding a new cryptographic primitive or composite protocol to CryptoGO so every module stays mathematically verified, pedagogically clear, and visually consistent.

---

## 1. Dependency & Specification Audit

1. **Check Topological Readiness**:
   - Inspect [ROADMAP.md](../../../ROADMAP.md) and [registry.ts](../../../web/src/protocols/registry.ts).
   - Confirm that every upstream dependency listed in `dependencies` is already implemented. Never duplicate an existing sub-primitive inside a composite view — wire clickable sub-blocks to `drillDown(...)` instead.
2. **Collect Verified Standards, References & Test Vectors**:
   - Identify the authoritative primary specification (NIST FIPS, NIST SP, IETF RFC, or foundational paper) plus a concise overview (e.g., Wikipedia) and **verify every URL is live** before adding it to `references` in [registry.ts](../../../web/src/protocols/registry.ts). Never guess or fabricate reference URLs.
   - Prepare canonical test vectors covering standard cases and structural edge cases (e.g., empty input, single-byte input, exact block-boundary spillover, multi-block chaining, invalid tag/signature rejection).

---

## 2. Pedagogical & Visualization Design

Before writing frontend code, define how the protocol breaks down visually:

1. **Header, Protocol Blueprint & Live Calculator**:
   - Start with the protocol title, clickable verified reference links, and a compact `<ProtocolBlueprint />` summarizing each stage (`input → output` in one line) as a 10-second bird's-eye map and jump-to-stage navigation.
   - Directly below the blueprint, render the interactive calculator: reactive inputs (supporting both `UTF-8` and raw `Hex` modes whenever binary inputs or parent-protocol drill-downs apply), curated one-click specification presets, and the live reactive output panel.
2. **Stage-by-Stage Visual Pipeline & Glass-Box Sub-Operations**:
   - Decompose the algorithm into 2–5 logical visual stages (scrollable top-to-bottom or step-by-step with playback controls for multi-round loops).
   - Highlight active registers, data paths, and algebraic sub-blocks by semantic color, and make non-trivial sub-operations inspectable on demand down to their elementary inputs/bits so no internal black boxes remain.
   - Cross-link coupled stages when one stage produces values consumed by another (e.g., jumping between a key/schedule table and the round consuming it).
3. **Iterated / Multi-Chunk Pipelines** *(when a protocol loops over `N` blocks, chunks, chains, or layers)*:
   - Never duplicate full stage layouts `N` times vertically. Render a compact standalone interactive chain/layer selector **above the first stage affected by the selected iteration** (never nested inside double frames or wedged mid-pipeline) showing explicit state carry-over (`State[i] → State[i+1]`), and place any inter-iteration handoff or final-output banner cleanly **below** the last stage card so all stage cards end uniformly with `<ExplainPanel>`.
4. **Differential / Avalanche Mode (`Trace A ⊕ Trace B`)**:
   - Support universal multi-bit input inversion (via shared `<BitFlipGrid />`, showing original → modified hex/ASCII in each byte header) by running the deterministic Rust `trace()` twice.
   - Avoid solid red/amber floods on byte/nibble digests (where 95%+ of bytes change during ~50% bit avalanche); instead use `<ByteDiffGrid />` (calm hex chips with an 8-segment `A ⊕ B` micro-bit-bar along the bottom edge in `amber`) and `<AvalancheFlowBar />` to show exact stage-by-stage bit propagation cleanly.
   - For variable-length clickable bit/byte grids, paginate cleanly (e.g., 16 bytes/page) with always-visible navigation buttons and keyboard `←`/`→` support; never display hints pointing to hidden controls.
5. **Composable Sub-Block Drill-Down** *(for composite protocols)*:
   - Clicking an embedded sub-primitive block (e.g., `SHA-256` inside `HMAC`, or `WOTS+` inside `SLH-DSA`) calls `drillDown({ protocolId, contextLabel, params })` via `<SubBlockCard />` with the exact live intermediate bytes **and** propagates any active differential mask (`flips` / `diffHex`) into the child protocol.
6. **Self-Contained Progressive Disclosure**:
   - Wrap operators and domain notation in `<Term id="...">` tooltips (adding any new terms to [terms.ts](../../../web/src/glossary/terms.ts)).
   - Attach a collapsed `<ExplainPanel>` (with clickable `specRef`/`specUrl` and clean Rust snippet) to each major stage. Read together in order, the panels must form a complete, self-contained explanation with **zero unexplained magic constants or hidden state origins** — always explain where initial values/constants come from, and justify non-obvious security steps with the *concrete attack* they prevent.

*(When working interactively with a maintainer, align briefly on the stage breakdown before implementing complex custom visualizations.)*

---

## 3. Shared Test Vectors & Pure Rust Core (`crates/crypto-core`)

1. **Create `test-vectors/<id>.json`**:
   - Store language-agnostic JSON test vectors at the repository root so both Rust (`cargo test`) and future Python reference implementations (`python/`) validate against identical inputs and expected outputs.
2. **Implement `crates/crypto-core/src/<module>.rs`**:
   - Keep core mathematical functions pure, self-contained, and documented with specification section numbers so students can read the source directly as executable textbook code.
   - Provide both a clean direct function (e.g., `pub fn sha256(msg: &[u8]) -> [u8; 32]`) and a deterministic tracer (`pub fn trace(...) -> <Protocol>Trace`).
   - **WASM Serialization Conventions**:
     - Avoid `u64` and `i64` fields in structs serialized across `serde-wasm-bindgen` (they map to JS `BigInt`, breaking standard JS `number` math and `JSON.stringify`). Prefer `u32`, `usize`, `Vec<u8>`, or hex `String` fields.
     - Accept `&[u8]` rather than `&str` for byte-oriented primitives so raw non-UTF-8 bytes from parent protocol drill-downs work seamlessly.
3. **Verify Rust Unit Tests**:
   ```bash
   cargo test --workspace
   ```
   Ensure tests verify both the direct implementation and `trace()` output against `test-vectors/<id>.json`.

---

## 4. WebAssembly Bindings (`crates/crypto-wasm` & `web/src/lib/wasm.ts`)

1. Expose a `#[wasm_bindgen]` wrapper in [crates/crypto-wasm/src/lib.rs](../../../crates/crypto-wasm/src/lib.rs) returning `serde_wasm_bindgen::to_value(&trace)`.
2. Compile the WebAssembly package into `web/src/wasm`:
   ```bash
   wasm-pack build crates/crypto-wasm --target web --out-dir ../../web/src/wasm --release
   ```
3. Add matching TypeScript interfaces and an `async` wrapper (calling `await ensureWasmReady()`) in [web/src/lib/wasm.ts](../../../web/src/lib/wasm.ts).

---

## 5. Interactive Frontend Implementation (`web/src/protocols/<id>/`)

1. **Directory Structure**:
   - `web/src/protocols/<id>/<Protocol>View.tsx` — main interactive playground component accepting `{ params, onUpdateParams, onDrillDown? }`.
   - `web/src/protocols/<id>/snippets.ts` — presets and clean Rust code excerpts displayed inside `<ExplainPanel>`.
2. **Shared Primitives & Bitwise Safety**:
   - Use unsigned 32-bit helpers in [bits.ts](../../../web/src/lib/bits.ts) (`>>> 0`, `xorU32`, `popcount32`, `rotr32`) — never rely on raw JS bitwise operators without unsigned coercion.
   - Reuse [ProtocolBlueprint.tsx](../../../web/src/components/ui/ProtocolBlueprint.tsx), [Term.tsx](../../../web/src/components/ui/Term.tsx), [ExplainPanel.tsx](../../../web/src/components/ui/ExplainPanel.tsx) (passing `specUrl`), and [Word32View.tsx](../../../web/src/components/ui/Word32View.tsx).
   - For high-column sparklines or bit bars (e.g., 32 or 64 columns), use `flex` with `flex-1` children rather than non-standard Tailwind `grid-cols-*` classes.
   - Use consistent **`Stage 1..N`** naming across the blueprint and stage cards, and render mathematical indices cleanly with HTML `<sup>`/`<sub>` (via `ReactNode` labels) rather than mixing Unicode superscript parentheses with dynamic ASCII digits or raw underscores (`K_0`).
3. **URL Deep-Link State Sync**:
   - Sync meaningful view state (input mode, input value, active round/step, flipped bit index) via `onUpdateParams(...)` so `Share State Link` reproduces the exact state and parent drill-downs pre-populate inputs cleanly.

---

## 6. Registry, Roadmap & Atomic Commit Checklist

1. **Register & Route**:
   - Update `status` in [registry.ts](../../../web/src/protocols/registry.ts):
     - Use `'wip'` during incomplete multi-session work (visible on `localhost` and `/dev/` staging, hidden on production).
     - Switch to `'beta'` or `'stable'` once complete and verified.
   - Mount `<ProtocolView />` in [App.tsx](../../../web/src/App.tsx).
2. **Sync `ROADMAP.md`**:
   - Check off `[x]` in the phase table and move the node ID into `class ... stable` (or `wip`) in the Mermaid dependency diagram in [ROADMAP.md](../../../ROADMAP.md).
3. **Final Build Verification**:
   ```bash
   cargo test --workspace
   wasm-pack build crates/crypto-wasm --target web --out-dir ../../web/src/wasm --release
   VITE_BASE_PATH=/CryptoGO/ VITE_APP_ENV=production npm --prefix web run build
   VITE_BASE_PATH=/CryptoGO/dev/ VITE_APP_ENV=staging npm --prefix web run build
   ```
4. **Atomic Commits**:
   - Commit changes in clean, logical units rather than a single monolithic commit:
     1. Rust core implementation + `test-vectors/<id>.json` + unit tests
     2. WASM bindings + TypeScript bridge types
     3. New shared UI primitives or glossary terms (if any)
     4. Protocol playground UI + registry wiring
     5. `ROADMAP.md` (and any workflow skill refinements discovered during implementation)
