import { SHOW_WIP_PROTOCOLS } from '../config/env';

export type ProtocolStatus = 'stable' | 'beta' | 'wip' | 'planned';
export type PhaseId = 1 | 2 | 3 | 4 | 5 | 6;

export interface PhaseMeta {
  id: PhaseId;
  label: string;
  title: string;
  accent: string;
}

export interface ProtocolReference {
  label: string;
  url: string;
  kind: 'spec' | 'wikipedia' | 'paper';
}

export interface ProtocolMeta {
  id: string;
  code: string;
  name: string;
  standard?: string;
  phase: PhaseId;
  status: ProtocolStatus;
  dependencies: string[];
  conceptualDeps?: string[];
  summary: string;
  references?: ProtocolReference[];
}

export const PHASES: PhaseMeta[] = [
  { id: 1, label: 'Phase 1', title: 'Hashing & MAC', accent: 'text-sky-300' },
  { id: 2, label: 'Phase 2', title: 'Symmetric Encryption & AEAD', accent: 'text-teal-300' },
  { id: 3, label: 'Phase 3', title: 'Classical Public-Key', accent: 'text-indigo-300' },
  { id: 4, label: 'Phase 4', title: 'Hash-Based PQC (FIPS 205 Path)', accent: 'text-emerald-300' },
  { id: 5, label: 'Phase 5', title: 'Lattice-Based PQC (FIPS 203 & 204)', accent: 'text-violet-300' },
  { id: 6, label: 'Phase 6', title: 'Real-World Synthesis', accent: 'text-amber-300' },
];

export const PROTOCOLS: ProtocolMeta[] = [
  // Phase 1
  {
    id: 'sha256',
    code: '1.1',
    name: 'SHA-256',
    standard: 'FIPS 180-4',
    phase: 1,
    status: 'stable',
    dependencies: [],
    summary: 'Padding, message schedule (W0..W63), 64 compression rounds, and 1-bit avalanche propagation.',
    references: [
      {
        label: 'NIST FIPS 180-4 (PDF)',
        url: 'https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf',
        kind: 'spec',
      },
      {
        label: 'NIST CSRC Page',
        url: 'https://csrc.nist.gov/pubs/fips/180-4/upd1/final',
        kind: 'spec',
      },
      {
        label: 'Wikipedia: SHA-2',
        url: 'https://en.wikipedia.org/wiki/SHA-2',
        kind: 'wikipedia',
      },
    ],
  },
  {
    id: 'hmac',
    code: '1.2',
    name: 'HMAC & HKDF',
    standard: 'RFC 2104 / 5869',
    phase: 1,
    status: 'stable',
    dependencies: ['sha256'],
    summary: 'Keyed message authentication avoiding length-extension attacks, plus extract-and-expand key derivation.',
    references: [
      {
        label: 'IETF RFC 2104 (HMAC)',
        url: 'https://www.rfc-editor.org/rfc/rfc2104',
        kind: 'spec',
      },
      {
        label: 'IETF RFC 4231 (Vectors)',
        url: 'https://www.rfc-editor.org/rfc/rfc4231',
        kind: 'spec',
      },
      {
        label: 'IETF RFC 5869 (HKDF)',
        url: 'https://www.rfc-editor.org/rfc/rfc5869',
        kind: 'spec',
      },
      {
        label: 'Wikipedia: HMAC',
        url: 'https://en.wikipedia.org/wiki/HMAC',
        kind: 'wikipedia',
      },
      {
        label: 'Wikipedia: HKDF',
        url: 'https://en.wikipedia.org/wiki/HKDF',
        kind: 'wikipedia',
      },
    ],
  },
  {
    id: 'sha3',
    code: '1.3',
    name: 'SHA-3 / SHAKE256',
    standard: 'FIPS 202',
    phase: 1,
    status: 'planned',
    dependencies: [],
    summary: 'Keccak sponge absorb/squeeze construction over a 5×5×64 state cube and extendable-output functions.',
  },

  // Phase 2
  {
    id: 'otp',
    code: '2.1',
    name: 'One-Time Pad & Stream XOR',
    phase: 2,
    status: 'planned',
    dependencies: [],
    summary: 'Information-theoretic keystream XOR intuition and interactive two-time pad failure.',
  },
  {
    id: 'aes',
    code: '2.2',
    name: 'AES-128 / 256',
    standard: 'FIPS 197',
    phase: 2,
    status: 'planned',
    dependencies: [],
    summary: '4×4 byte state matrix across SubBytes, ShiftRows, MixColumns over GF(2⁸), and AddRoundKey.',
  },
  {
    id: 'modes',
    code: '2.3',
    name: 'Modes & Encrypt-then-MAC',
    standard: 'ECB / CBC / CTR',
    phase: 2,
    status: 'planned',
    dependencies: ['otp', 'aes', 'hmac'],
    summary: 'ECB pattern leakage, CTR keystream generation, unauthenticated tampering, and AES-CTR + HMAC.',
  },
  {
    id: 'aead',
    code: '2.4',
    name: 'AES-GCM & ChaCha20-Poly1305',
    standard: 'AEAD',
    phase: 2,
    status: 'planned',
    dependencies: ['modes', 'otp'],
    summary: 'Modern authenticated encryption combining counter/ARX streams with polynomial authentication tags.',
  },

  // Phase 3
  {
    id: 'dh',
    code: '3.1',
    name: 'Diffie-Hellman',
    phase: 3,
    status: 'planned',
    dependencies: [],
    summary: 'Modular exponentiation key exchange, passive eavesdropping resistance, and active MITM.',
  },
  {
    id: 'rsa',
    code: '3.2',
    name: 'RSA',
    standard: 'OAEP / PSS',
    phase: 3,
    status: 'planned',
    dependencies: ['sha256'],
    summary: 'Key generation, textbook RSA vulnerabilities, and why cryptographic padding is mandatory.',
  },
  {
    id: 'ecc',
    code: '3.3',
    name: 'Elliptic Curves: ECDH & ECDSA',
    standard: '+ Ed25519 notes',
    phase: 3,
    status: 'planned',
    dependencies: ['sha256', 'dh'],
    summary: 'Point addition, scalar multiplication Q = d·G, and catastrophic ECDSA nonce-reuse key recovery.',
  },

  // Phase 4
  {
    id: 'lamport',
    code: '4.1',
    name: 'Lamport OTS',
    phase: 4,
    status: 'planned',
    dependencies: ['sha256'],
    summary: 'One-time hash-based signature revealing 1 of 2 secrets per digest bit.',
  },
  {
    id: 'wots-plus',
    code: '4.2',
    name: 'WOTS+',
    standard: 'Winternitz OTS+',
    phase: 4,
    status: 'planned',
    dependencies: ['sha256', 'sha3'],
    conceptualDeps: ['lamport'],
    summary: 'Compact hash chains of length w with checksum chains preventing forward forgery.',
  },
  {
    id: 'merkle',
    code: '4.3',
    name: 'Merkle Trees',
    phase: 4,
    status: 'planned',
    dependencies: ['sha256', 'sha3'],
    summary: 'Aggregating 2ʰ leaves into one root and verifying O(log N) authentication paths.',
  },
  {
    id: 'xmss',
    code: '4.4',
    name: 'XMSS',
    standard: 'RFC 8391 (+ LMS/HSS)',
    phase: 4,
    status: 'planned',
    dependencies: ['wots-plus', 'merkle'],
    summary: 'Stateful hash-based signatures combining WOTS+ leaves, Merkle trees, and ADRS domain separation.',
  },
  {
    id: 'fors',
    code: '4.5',
    name: 'FORS',
    standard: 'Few-Time Signature',
    phase: 4,
    status: 'planned',
    dependencies: ['sha256', 'sha3', 'merkle'],
    summary: 'Forest of Random Subsets: k small Merkle trees enabling stateless hash-based signing.',
  },
  {
    id: 'slh-dsa',
    code: '4.6',
    name: 'SLH-DSA',
    standard: 'FIPS 205 (SPHINCS+)',
    phase: 4,
    status: 'planned',
    dependencies: ['hmac', 'xmss', 'fors'],
    summary: 'Stateless hash-based hypertree + FORS composition with live drill-down into every sub-block.',
  },

  // Phase 5
  {
    id: 'lwe',
    code: '5.1',
    name: 'LWE / Module-LWE',
    phase: 5,
    status: 'planned',
    dependencies: [],
    summary: 'Small-parameter noisy linear systems (A·s + e mod q) illustrating quantum-hard lattice decoding.',
  },
  {
    id: 'ntt',
    code: '5.2',
    name: 'Polynomial Rings & NTT',
    standard: 'Z_q[X]/(X²⁵⁶ + 1)',
    phase: 5,
    status: 'planned',
    dependencies: [],
    summary: 'Number Theoretic Transform butterfly circuit accelerating polynomial multiplication to O(n log n).',
  },
  {
    id: 'ml-kem',
    code: '5.3',
    name: 'ML-KEM',
    standard: 'FIPS 203 (Kyber)',
    phase: 5,
    status: 'planned',
    dependencies: ['lwe', 'ntt', 'sha3'],
    summary: 'Module-lattice key encapsulation: KeyGen, Encaps, Decaps, compression, and Fujisaki-Okamoto.',
  },
  {
    id: 'ml-dsa',
    code: '5.4',
    name: 'ML-DSA',
    standard: 'FIPS 204 (Dilithium)',
    phase: 5,
    status: 'planned',
    dependencies: ['lwe', 'ntt', 'sha3'],
    summary: 'Fiat-Shamir with Aborts (interactive rejection sampling loop) and MakeHint / UseHint.',
  },

  // Phase 6
  {
    id: 'tls-1-3',
    code: '6.1',
    name: 'Hybrid TLS 1.3 Handshake',
    standard: 'X25519 + ML-KEM-768',
    phase: 6,
    status: 'planned',
    dependencies: ['ecc', 'ml-kem', 'ml-dsa', 'hmac', 'aead'],
    summary: 'End-to-end post-quantum hybrid handshake combining key exchange, HKDF, signatures, and AEAD.',
  },
];

export const PROTOCOL_BY_ID: ReadonlyMap<string, ProtocolMeta> = new Map(
  PROTOCOLS.map((protocol) => [protocol.id, protocol]),
);

/**
 * Resolves the effective visible status of a protocol for the current build environment.
 * Work-in-progress protocols appear as `planned` (non-interactive) in production builds.
 */
export function getEffectiveStatus(protocol: ProtocolMeta): ProtocolStatus {
  if (protocol.status === 'wip' && !SHOW_WIP_PROTOCOLS) {
    return 'planned';
  }
  return protocol.status;
}

export function isProtocolOpenable(protocol: ProtocolMeta): boolean {
  const effective = getEffectiveStatus(protocol);
  return effective === 'stable' || effective === 'beta' || effective === 'wip';
}

export function getProgressStats() {
  let implemented = 0;
  let inProgress = 0;
  for (const protocol of PROTOCOLS) {
    const status = getEffectiveStatus(protocol);
    if (status === 'stable') implemented += 1;
    else if (status === 'beta' || status === 'wip') inProgress += 1;
  }
  return {
    total: PROTOCOLS.length,
    implemented,
    inProgress,
    planned: PROTOCOLS.length - implemented - inProgress,
  };
}
