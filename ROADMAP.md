# CryptoGO Roadmap

This roadmap tracks both the **cryptographic curriculum** and the **engineering platform milestones** for CryptoGO.

Protocols are ordered strictly bottom-up by dependency: every composite scheme is implemented only after its underlying building blocks are available as interactive, reusable primitives.

---

## Part 1: Cryptographic Protocol Track

### Dependency Graph

An arrow `A --> B` indicates that `B` embeds `A` as a clickable sub-block supporting live-context drill-down.

**Status legend:** Emerald = Implemented (`stable`) · Amber = In Progress / Beta (`wip` / `beta`) · Slate = Planned (`planned`)

```mermaid
flowchart TD
    classDef stable fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#ecfdf5
    classDef wip fill:#78350f,stroke:#fbbf24,stroke-width:2px,stroke-dasharray:5 3,color:#fef3c7
    classDef planned fill:#1e293b,stroke:#475569,stroke-width:1.5px,color:#cbd5e1

    subgraph P1["Phase 1: Hashing & MAC"]
        SHA256["1.1 SHA-256 (FIPS 180-4)"]
        HMAC["1.2 HMAC & HKDF"]
        SHA3["1.3 SHA-3 / SHAKE256 (FIPS 202)"]
    end

    subgraph P2["Phase 2: Symmetric Encryption & AEAD"]
        OTP["2.1 One-Time Pad & Stream XOR"]
        AES["2.2 AES (FIPS 197)"]
        MODES["2.3 Modes (ECB, CTR) + Encrypt-then-MAC"]
        AEAD["2.4 AEAD: AES-GCM & ChaCha20-Poly1305"]
    end

    subgraph P3["Phase 3: Classical Public-Key"]
        DH["3.1 Diffie-Hellman (DH)"]
        RSA["3.2 RSA (OAEP / PSS)"]
        ECC["3.3 Elliptic Curves: ECDH & ECDSA"]
    end

    subgraph P4["Phase 4: Hash-Based PQC"]
        LAMPORT["4.1 Lamport OTS"]
        WOTS["4.2 WOTS+"]
        MERKLE["4.3 Merkle Trees"]
        XMSS["4.4 XMSS (Stateful, RFC 8391)"]
        FORS["4.5 FORS (Few-Time)"]
        SLH["4.6 SLH-DSA (Stateless, FIPS 205)"]
    end

    subgraph P5["Phase 5: Lattice-Based PQC"]
        LWE["5.1 LWE / Module-LWE"]
        NTT["5.2 Polynomial Rings & NTT"]
        MLKEM["5.3 ML-KEM (FIPS 203)"]
        MLDSA["5.4 ML-DSA (FIPS 204)"]
    end

    subgraph P6["Phase 6: Real-World Synthesis"]
        TLS["6.1 Hybrid TLS 1.3 Handshake"]
    end

    SHA256 --> HMAC
    OTP --> MODES
    AES --> MODES
    HMAC --> MODES
    MODES --> AEAD
    OTP --> AEAD

    SHA256 --> RSA
    SHA256 --> ECC
    DH --> ECC

    SHA256 --> LAMPORT
    SHA256 --> WOTS
    SHA3 --> WOTS
    SHA256 --> MERKLE
    SHA3 --> MERKLE
    LAMPORT -. "evolution" .-> WOTS
    WOTS --> XMSS
    MERKLE --> XMSS
    SHA256 --> FORS
    SHA3 --> FORS
    MERKLE --> FORS
    HMAC --> SLH
    XMSS --> SLH
    FORS --> SLH

    LWE --> MLKEM
    NTT --> MLKEM
    SHA3 --> MLKEM
    LWE --> MLDSA
    NTT --> MLDSA
    SHA3 --> MLDSA

    ECC --> TLS
    MLKEM --> TLS
    MLDSA --> TLS
    HMAC --> TLS
    AEAD --> TLS

    class SHA256 stable
    class HMAC,SHA3,OTP,AES,MODES,AEAD,DH,RSA,ECC,LAMPORT,WOTS,MERKLE,XMSS,FORS,SLH,LWE,NTT,MLKEM,MLDSA,TLS planned
```

### Phase 1: Hashing & Message Authentication

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[x]` | **1.1** | **SHA-256** (FIPS 180-4) | None | Padding, message schedule (`W0..W63`), 64 compression rounds (`Ch`, `Maj`, `Σ0`, `Σ1`), and 1-bit avalanche propagation. |
| `[ ]` | **1.2** | **HMAC** (RFC 2104) & **HKDF** (RFC 5869) | `1.1` | Length-extension pitfall of naive `H(k \|\| m)`, inner/outer `ipad`/`opad` padding, `SHA-256` drill-down, and key extraction/expansion. |
| `[ ]` | **1.3** | **SHA-3 / Keccak & SHAKE256** (FIPS 202) | None | Sponge absorb/squeeze phases, 5x5x64 state cube (`θ, ρ, π, χ, ι`), and XOF output generation required by PQC standards. |

### Phase 2: Symmetric Encryption & AEAD

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **2.1** | **One-Time Pad (OTP)** & Stream XOR | None | Keystream XOR intuition and interactive two-time pad failure (`C1 ⊕ C2 = P1 ⊕ P2`). |
| `[ ]` | **2.2** | **AES-128 / AES-256** (FIPS 197) | None | 4x4 byte state matrix across `SubBytes` (S-Box), `ShiftRows`, `MixColumns` over `GF(2^8)`, `AddRoundKey`, and key schedule. |
| `[ ]` | **2.3** | **Modes (`ECB`, `CBC`, `CTR`) & Encrypt-then-MAC** | `2.1`, `2.2`, `1.2` | `ECB` pattern leakage, `CTR` keystream generation, unauthenticated bit-flipping tampering, and `AES-CTR + HMAC`. |
| `[ ]` | **2.4** | **AEAD: ChaCha20-Poly1305 & AES-GCM** | `2.1`, `2.3` | Modern deployed authenticated encryption: ARX quarter-rounds (ChaCha20) and counter-mode + GHASH/Poly1305 authentication tags. |

### Phase 3: Classical Public-Key Cryptography

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **3.1** | **Diffie-Hellman (DH)** | None | Modular exponentiation exchange (`g^(ab) mod p`), passive eavesdropping resistance, and active MITM attack. |
| `[ ]` | **3.2** | **RSA** (KeyGen, OAEP / PSS intuition) | `1.1` | Key generation, why deterministic textbook RSA fails, and padding motivation. |
| `[ ]` | **3.3** | **Elliptic Curves: ECDH & ECDSA** *(+ Ed25519 notes)* | `3.1`, `1.1` | Point addition & scalar multiplication (`Q = d·G`), ECDH shared secret, and catastrophic ECDSA nonce-reuse key recovery. |

### Phase 4: Post-Quantum Hash-Based Signatures (Path to FIPS 205)

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **4.1** | **Lamport OTS** | `1.1` | Purest hash-based one-time signature: revealing 1 of 2 secrets per digest bit, illustrating key size and one-time reuse limits. |
| `[ ]` | **4.2** | **WOTS+** (Winternitz OTS+) | `1.1`, `1.3` | Hash chains of length `w` (time-vs-size trade-off) and checksum chains preventing forward forgery. |
| `[ ]` | **4.3** | **Merkle Trees** | `1.1`, `1.3` | Aggregating `2^h` leaves into one root and verifying `O(log N)` authentication paths. |
| `[ ]` | **4.4** | **XMSS** (RFC 8391) *(+ `LMS / HSS` comparison)* | `4.2`, `4.3` | Combining `WOTS+` leaves under a Merkle tree with `ADRS` domain separation, stateful leaf-index tracking, and architectural comparison with `LMS / HSS` (RFC 8554). |
| `[ ]` | **4.5** | **FORS** (Forest of Random Subsets) | `1.1`, `1.3`, `4.3` | Few-time signature across `k` small Merkle trees enabling stateless signing. |
| `[ ]` | **4.6** | **SLH-DSA** (FIPS 205 / SPHINCS+) | `1.1`, `1.2`, `1.3`, `4.2`, `4.4`, `4.5` | Full hypertree + `FORS` composition with live drill-down into `XMSS`, `WOTS+`, and underlying hash invocations. |

### Phase 5: Post-Quantum Lattice-Based Standards (Path to FIPS 203 & 204)

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **5.1** | **LWE / Module-LWE Intuition** | None | Small-parameter noisy linear systems (`A·s + e mod q`), contrasting noiseless Gaussian elimination vs. noisy decoding. |
| `[ ]` | **5.2** | **Polynomial Rings & NTT** | None | Butterfly circuit visualization for fast polynomial multiplication in `Z_q[X]/(X^256 + 1)`. |
| `[ ]` | **5.3** | **ML-KEM** (FIPS 203 / Kyber) | `1.3`, `5.1`, `5.2` | `KeyGen`, `Encaps`, `Decaps`, coefficient compression, and Fujisaki-Okamoto transform. |
| `[ ]` | **5.4** | **ML-DSA** (FIPS 204 / Dilithium) | `1.3`, `5.1`, `5.2` | Fiat-Shamir with Aborts (interactive rejection-sampling loop showing why unsafe candidates are discarded) and `MakeHint` / `UseHint`. |

### Phase 6: Real-World Synthesis

| Status | ID | Protocol / Primitive | Dependencies | Visualization Focus |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **6.1** | **Hybrid TLS 1.3 Handshake** (`X25519 + ML-KEM-768`) | `1.2`, `2.4`, `3.3`, `5.3`, `5.4` | End-to-end handshake combining hybrid key exchange, `HKDF` key schedule, certificate signatures, and `AEAD` record protection. |

---

## Part 2: Platform & Engineering Milestones

| Status | Area | Milestone | Purpose |
| :---: | :--- | :--- | :--- |
| `[x]` | **Deployment & Environments** | Dual GitHub Pages deployment (`main` -> `/` production, `dev` -> `/dev/` staging preview) + protocol visibility flags (`stable` \| `beta` \| `wip`) | Keep production stable for students while iterating safely on in-progress protocols locally and on `/dev/`. |
| `[x]` | **Core Engine** | Rust -> WASM `ProtocolTrace` snapshots + automatic `Trace A ⊕ Trace B` differential highlighter | Fast client-side execution and universal bit-flip / avalanche inspection across all protocols. |
| `[~]` | **Navigation** | Live Context Stack (`Parent -> Child -> Back`) with state preservation and smooth transitions | Seamless drill-down from high-level schemes into sub-primitives pre-filled with live intermediate values *(core stack ready; composite drill-down validated next in `1.2 HMAC`)*. |
| `[x]` | **Contributor Tooling** | Reusable protocol workflow skill (`.agents/skills/implement-protocol/`) & shared NIST/RFC JSON test-vector suite | Consistent, repeatable workflow for adding new protocols with verified test coverage. |
| `[ ]` | **Python Reference Track** | Readable standalone implementations in `python/` validated against the same JSON test vectors + `[Rust \| Python]` code switcher in UI drawers | Accessible textbook-style code alongside high-performance Rust implementations. |
| `[ ]` | **Internationalization (i18n)** | Decoupled UI strings and glossary dictionary with an `EN / UA` language switcher | English-first repository with native Ukrainian UI support for lectures. |
| `[~]` | **Lecture & Classroom UX** | Shareable URL deep-links (`Share State Link`) + high-contrast light/dark theme toggle | Direct links from lecture slides into specific protocol states *(deep-links live; projector theme toggle pending)*. |
| `[ ]` | **Interactive Lectures Tab** | Dedicated structured lecture modules with inline "Try This State" cards pushing pre-configured protocol states onto the Context Stack + self-check micro-questions | Turns the protocol library into a guided course where students jump directly from a lecture concept into a live experiment and return to the exact paragraph in one click. |
| `[ ]` | **Threat Models & Attacks Tab** | Dedicated catalog of attacker models with interactive "Play the Attacker" sandboxes and a live `Vulnerable ↔ Defended` countermeasure toggle | Teaches formal threat modeling by letting students actively break naive constructions and immediately verify how standard defenses block the exact same attack. |

---

## Part 3: Planned Threat Models & Attack Labs

Each interactive lab in the **Threat Models & Attacks** tab follows a 3-step loop (**Attacker Capability → Interactive Break → Live Defense Toggle**) and cross-links directly to the relevant protocol playgrounds.

| Status | Threat / Attack | Attacker Model | Vulnerable Target | Interactive Defense |
| :---: | :--- | :--- | :--- | :--- |
| `[ ]` | **Length-Extension Attack** | Chosen-Message Forgery | Naive `SHA-256(key \|\| msg)` MAC (`1.1`) | Switch to `HMAC-SHA256` (`1.2`) or Sponge `SHA-3` (`1.3`) |
| `[ ]` | **Two-Time Pad / Nonce Reuse** | Passive Eavesdropper | Reused keystream in `OTP` / `CTR` (`2.1`, `2.3`) | Fresh per-message random/counter nonce (`2.3`, `2.4`) |
| `[ ]` | **ECB Pattern Leakage & CTR Bit-Flipping** | Passive + Active Malleability | `AES-ECB` / unauthenticated `AES-CTR` (`2.2`, `2.3`) | Authenticated Encryption: `Encrypt-then-MAC` or `AEAD` (`2.3`, `2.4`) |
| `[ ]` | **Man-in-the-Middle (MITM)** | Active Network Attacker | Unauthenticated `Diffie-Hellman` (`3.1`) | Authenticated key exchange via signatures / certificates (`3.3`, `6.1`) |
| `[ ]` | **ECDSA Nonce Reuse Key Recovery** | Passive Signature Observer | Reused signing nonce `k` in `ECDSA` (`3.3`) | Deterministic RFC 6979 nonces / `Ed25519` (`3.3`) |
| `[ ]` | **Stateful Signature Leaf Reuse** | Fault / VM Snapshot Replay | Signing twice with the same leaf index in `XMSS` (`4.4`) | Stateless `FORS` + `SLH-DSA` (`4.5`, `4.6`) |
| `[ ]` | **Quantum Threat (Shor & Grover)** | Quantum Adversary | Classical `DH`, `RSA`, `ECDSA` (`3.1`–`3.3`) | Post-quantum `SLH-DSA`, `ML-KEM`, `ML-DSA` & hybrid `TLS 1.3` (`4.6`, `5.3`, `5.4`, `6.1`) |
